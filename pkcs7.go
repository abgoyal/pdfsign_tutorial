// =============================================================================
// PKCS#7 Signature Creation
// =============================================================================
//
// This file contains shared code for creating PKCS#7 (CMS) digital signatures.
// It is used by all three PDF signing tools in this repository.
//
// PKCS#7 (also known as CMS - Cryptographic Message Syntax) is the standard
// format for digital signatures. The structure is:
//
//   ContentInfo
//   └── SignedData
//       ├── version
//       ├── digestAlgorithms (SHA-256)
//       ├── encapContentInfo (empty for detached signature)
//       ├── certificates (signer's certificate + chain)
//       └── signerInfos
//           └── SignerInfo
//               ├── version
//               ├── signerIdentifier (issuer + serial)
//               ├── digestAlgorithm (SHA-256)
//               ├── signedAttrs (content-type, signing-time, message-digest)
//               ├── signatureAlgorithm (RSA with SHA-256)
//               └── signature (the actual RSA signature)
//
// Key point: We sign the ATTRIBUTES, not the data directly!
// The message-digest attribute contains the hash of the original data.
//
// =============================================================================

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"time"
)

// timeNow is a variable for testing (allows mocking)
var timeNow = time.Now

// Size of signature placeholder in hex characters (8KB binary = 16KB hex)
const signaturePlaceholderSize = 16384

// ASN.1 Object Identifiers used in PKCS#7
var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
)

// ASN.1 structure definitions for PKCS#7

type pkcs7Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type issuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type signerInfo struct {
	Version            int
	SignerIdentifier   issuerAndSerialNumber
	DigestAlgorithm    algorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm algorithmIdentifier
	Signature          []byte
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms []algorithmIdentifier `asn1:"set"`
	EncapContentInfo contentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

// createPKCS7Signature creates a PKCS#7 detached signature.
//
// Parameters:
//   - data: the bytes to sign (will be hashed with SHA-256)
//   - key: RSA private key for signing
//   - certs: certificate chain (first cert is the signer, rest are the chain)
//
// Returns the DER-encoded PKCS#7 signature.
func createPKCS7Signature(data []byte, key *rsa.PrivateKey, certs []*x509.Certificate) []byte {
	if len(certs) == 0 {
		panic("at least one certificate required")
	}

	signerCert := certs[0]

	// Step 1: Hash the data
	hash := crypto.SHA256.New()
	hash.Write(data)
	dataDigest := hash.Sum(nil)

	// Step 2: Create signed attributes
	// These attributes are signed along with the data hash.
	// Required attributes:
	//   - contentType: what type of data is signed (always "data" for PDF)
	//   - signingTime: when the signature was created
	//   - messageDigest: the hash of the signed data
	signingTime := timeNow().UTC()
	signedAttrs := []pkcs7Attribute{
		{Type: oidContentType, Values: []asn1.RawValue{{FullBytes: mustMarshal(oidData)}}},
		{Type: oidSigningTime, Values: []asn1.RawValue{{FullBytes: mustMarshal(signingTime)}}},
		{Type: oidMessageDigest, Values: []asn1.RawValue{{FullBytes: mustMarshal(dataDigest)}}},
	}

	// Step 3: Sign the attributes
	// Per RFC 5652, when signing, attributes must be DER-encoded as SET (0x31).
	// Go's asn1.Marshal produces SEQUENCE (0x30), so we change the tag.
	attrsBytes, _ := asn1.Marshal(signedAttrs)
	attrsBytes[0] = 0x31 // SET tag for hashing

	attrHash := crypto.SHA256.New()
	attrHash.Write(attrsBytes)
	signature, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, attrHash.Sum(nil))

	// Step 4: Build SignerInfo
	// When embedding in SignerInfo, attributes use implicit context tag [0].
	attrsBytes[0] = 0xa0

	si := signerInfo{
		Version: 1,
		SignerIdentifier: issuerAndSerialNumber{
			Issuer:       asn1.RawValue{FullBytes: signerCert.RawIssuer},
			SerialNumber: signerCert.SerialNumber,
		},
		DigestAlgorithm:    algorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.RawValue{Tag: asn1.TagNull}},
		SignedAttrs:        asn1.RawValue{FullBytes: attrsBytes},
		SignatureAlgorithm: algorithmIdentifier{Algorithm: oidRSAWithSHA256, Parameters: asn1.RawValue{Tag: asn1.TagNull}},
		Signature:          signature,
	}

	// Step 5: Build certificate chain bytes
	// All certificates are concatenated inside the context-specific tag [0]
	var allCertsBytes []byte
	for _, cert := range certs {
		certBytes, _ := asn1.Marshal(asn1.RawValue{FullBytes: cert.Raw})
		allCertsBytes = append(allCertsBytes, certBytes...)
	}

	certsWrapped, _ := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        0,
		IsCompound: true,
		Bytes:      allCertsBytes,
	})

	// Step 6: Build SignedData
	sd := signedData{
		Version:          1,
		DigestAlgorithms: []algorithmIdentifier{{Algorithm: oidSHA256, Parameters: asn1.RawValue{Tag: asn1.TagNull}}},
		EncapContentInfo: contentInfo{ContentType: oidData},
		Certificates:     asn1.RawValue{FullBytes: certsWrapped},
		SignerInfos:      []signerInfo{si},
	}

	// Step 7: Wrap in ContentInfo
	sdBytes, _ := asn1.Marshal(sd)
	ci := contentInfo{
		ContentType: oidSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdBytes,
		},
	}

	result, _ := asn1.Marshal(ci)
	return result
}

func mustMarshal(v interface{}) []byte {
	b, _ := asn1.Marshal(v)
	return b
}
