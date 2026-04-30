// =============================================================================
// CAdES Signature Creation (ETSI.CAdES.detached)
// =============================================================================
//
// CAdES (CMS Advanced Electronic Signatures) extends PKCS#7/CMS with additional
// signed attributes for long-term validation and compliance with EU regulations.
//
// The key difference from basic PKCS#7 is the ESS signing-certificate-v2 attribute
// (RFC 5035), which cryptographically binds the signing certificate to the signature.
//
// CAdES-B (Baseline) structure:
//
//   ContentInfo
//   └── SignedData
//       ├── version (3 for CAdES with signed attrs)
//       ├── digestAlgorithms (SHA-256)
//       ├── encapContentInfo (empty for detached signature)
//       ├── certificates (signer's certificate + chain)
//       └── signerInfos
//           └── SignerInfo
//               ├── version (1)
//               ├── signerIdentifier (issuer + serial)
//               ├── digestAlgorithm (SHA-256)
//               ├── signedAttrs:
//               │   ├── content-type
//               │   ├── signing-time
//               │   ├── message-digest
//               │   └── signing-certificate-v2  <-- KEY ADDITION for CAdES
//               ├── signatureAlgorithm (RSA with SHA-256)
//               └── signature
//
// =============================================================================

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
)

// Additional OIDs for CAdES
var (
	// ESS signing-certificate-v2 attribute (RFC 5035)
	// This attribute binds the signing certificate to the signature
	oidSigningCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
)

// =============================================================================
// ASN.1 Structures for CAdES signing-certificate-v2
// =============================================================================

// ESSCertIDv2 identifies a certificate by hash
//
//	ESSCertIDv2 ::= SEQUENCE {
//	   hashAlgorithm  AlgorithmIdentifier DEFAULT {algorithm id-sha256},
//	   certHash       Hash,
//	   issuerSerial   IssuerSerial OPTIONAL
//	}
type essCertIDv2 struct {
	HashAlgorithm algorithmIdentifier `asn1:"optional"`
	CertHash      []byte
	IssuerSerial  issuerSerial `asn1:"optional"`
}

// IssuerSerial identifies a certificate by issuer and serial number
//
//	IssuerSerial ::= SEQUENCE {
//	   issuer         GeneralNames,
//	   serialNumber   CertificateSerialNumber
//	}
type issuerSerial struct {
	Issuer       generalNames
	SerialNumber asn1.RawValue
}

// GeneralNames for the issuer (we use directoryName)
type generalNames struct {
	Name asn1.RawValue `asn1:"tag:4"` // directoryName [4]
}

// SigningCertificateV2 is the main structure
//
//	SigningCertificateV2 ::= SEQUENCE {
//	   certs    SEQUENCE OF ESSCertIDv2,
//	   policies SEQUENCE OF PolicyInformation OPTIONAL
//	}
type signingCertificateV2 struct {
	Certs []essCertIDv2
}

// =============================================================================
// CAdES Signature Creation
// =============================================================================

// createCAdESSignature creates a CAdES-B (baseline) detached signature.
//
// The main difference from basic PKCS#7 is the signing-certificate-v2 attribute,
// which includes a hash of the signing certificate. This provides:
//
//   - Certificate binding: Prevents substitution attacks
//   - Long-term validation: Certificate reference survives revocation
//   - EU eIDAS compliance: Required for qualified electronic signatures
//
// Parameters:
//   - data: the bytes to sign (will be hashed with SHA-256)
//   - key: RSA private key for signing
//   - certs: certificate chain (first cert is the signer, rest are the chain)
//
// Returns the DER-encoded CAdES signature.
func createCAdESSignature(data []byte, key *rsa.PrivateKey, certs []*x509.Certificate) []byte {
	if len(certs) == 0 {
		panic("at least one certificate required")
	}

	signerCert := certs[0]

	// Step 1: Hash the data
	hash := crypto.SHA256.New()
	hash.Write(data)
	dataDigest := hash.Sum(nil)

	// Step 2: Create the signing-certificate-v2 attribute
	// This is what makes it CAdES instead of plain PKCS#7
	signingCertAttr := createSigningCertificateV2(signerCert)

	// Step 3: Create signed attributes including signing-certificate-v2
	signingTime := mustMarshalTime()
	signedAttrs := []pkcs7Attribute{
		{Type: oidContentType, Values: []asn1.RawValue{{FullBytes: mustMarshal(oidData)}}},
		{Type: oidSigningTime, Values: []asn1.RawValue{{FullBytes: signingTime}}},
		{Type: oidMessageDigest, Values: []asn1.RawValue{{FullBytes: mustMarshal(dataDigest)}}},
		{Type: oidSigningCertificateV2, Values: []asn1.RawValue{{FullBytes: signingCertAttr}}},
	}

	// Step 4: Sign the attributes
	// Per RFC 5652, when signing, attributes must be DER-encoded as SET (0x31)
	attrsBytes, _ := asn1.Marshal(signedAttrs)
	attrsBytes[0] = 0x31 // SET tag for hashing

	attrHash := crypto.SHA256.New()
	attrHash.Write(attrsBytes)
	signature, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, attrHash.Sum(nil))

	// Step 5: Build SignerInfo
	// When embedding in SignerInfo, attributes use implicit context tag [0]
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

	// Step 6: Build certificate chain bytes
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

	// Step 7: Build SignedData
	// Note: Version should be 3 when signed attributes are present
	sd := signedData{
		Version:          3,
		DigestAlgorithms: []algorithmIdentifier{{Algorithm: oidSHA256, Parameters: asn1.RawValue{Tag: asn1.TagNull}}},
		EncapContentInfo: contentInfo{ContentType: oidData},
		Certificates:     asn1.RawValue{FullBytes: certsWrapped},
		SignerInfos:      []signerInfo{si},
	}

	// Step 8: Wrap in ContentInfo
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

// createSigningCertificateV2 creates the ESS signing-certificate-v2 attribute value.
//
// This attribute contains:
//   - Hash of the signing certificate (SHA-256)
//   - Issuer and serial number reference
//
// This binds the certificate to the signature, preventing certificate substitution.
func createSigningCertificateV2(cert *x509.Certificate) []byte {
	// Hash the certificate
	certHash := sha256.Sum256(cert.Raw)

	// Create the serial number as a RawValue (INTEGER)
	serialBytes, _ := asn1.Marshal(cert.SerialNumber)

	// Build ESSCertIDv2
	// Note: When using SHA-256, hashAlgorithm can be omitted (it's the default)
	// but we include it explicitly for clarity
	essCertID := essCertIDv2{
		HashAlgorithm: algorithmIdentifier{
			Algorithm:  oidSHA256,
			Parameters: asn1.RawValue{Tag: asn1.TagNull},
		},
		CertHash: certHash[:],
		IssuerSerial: issuerSerial{
			Issuer: generalNames{
				Name: asn1.RawValue{FullBytes: cert.RawIssuer},
			},
			SerialNumber: asn1.RawValue{FullBytes: serialBytes},
		},
	}

	// Build SigningCertificateV2
	signingCert := signingCertificateV2{
		Certs: []essCertIDv2{essCertID},
	}

	result, _ := asn1.Marshal(signingCert)
	return result
}

// mustMarshalTime marshals the current UTC time
func mustMarshalTime() []byte {
	// Use UTCTime format for dates before 2050
	now := timeNow().UTC()
	b, _ := asn1.Marshal(now)
	return b
}
