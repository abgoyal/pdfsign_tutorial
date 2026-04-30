# PDF Digital Signature Tutorial

This repository demonstrates how PDF digital signatures work with educational Go programs.

## Table of Contents

1. [Quick Start](#quick-start)
2. [Complete Walkthrough](#complete-walkthrough)
3. [What is a PDF Digital Signature?](#what-is-a-pdf-digital-signature)
4. [Signature Types: CAdES vs PKCS#7](#signature-types-cades-vs-pkcs7)
5. [The ByteRange Concept](#the-byterange-concept)
6. [PDF Structure for Signatures](#pdf-structure-for-signatures)
7. [CAdES/PKCS#7 Signature Structure](#cadespkcs7-signature-structure)
8. [Two Signing Methods](#two-signing-methods)
9. [Implementation Details](#implementation-details)
10. [Verification](#verification)
11. [Files](#files)
12. [Using Real Certificates](#using-real-certificates)

---

## Quick Start

```bash
# Build the tools
make build

# Create and sign a new PDF (self-signed certificate, CAdES signature)
./build/pdfsign-demo
pdfsig -nocert signed_document.pdf

# Sign an existing PDF (self-signed certificate, CAdES signature)
./build/pdfsign bare.pdf output.pdf
pdfsig -nocert output.pdf

# Sign with PKCS#7 instead of CAdES (legacy format)
./build/pdfsign -subfilter pkcs7 bare.pdf output.pdf

# Sign with CA-issued certificate
make certs                    # Generate CA + signer certs in workdir/
./build/pdfsign-cert -cert workdir/signer-cert.pem -key workdir/signer-key.pem \
    -chain workdir/ca-cert.pem bare.pdf signed.pdf
pdfsig -nocert signed.pdf

# Run complete test suite
make test
```

**Note:** All tools default to CAdES signatures (`/ETSI.CAdES.detached`). Use `-subfilter pkcs7` for legacy PKCS#7 signatures (`/adbe.pkcs7.detached`).

---

## Complete Walkthrough

### Prerequisites

```bash
# Required tools
sudo apt install poppler-utils    # For pdfsig verification
sudo apt install libnss3-tools    # For certificate trust management (certutil)
sudo apt install openssl          # For certificate generation

# Go modules
go mod tidy
```

### Walkthrough 1: Create and Sign a New PDF (`pdfsign-demo`)

This demonstrates creating a PDF from scratch with an embedded signature.

```bash
# Step 1: Build and run the signing program
$ make build
$ ./build/pdfsign-demo

=== PDF Digital Signature Tutorial ===

Step 1: Generating signing certificate...
         Created self-signed certificate for: PDF Signing Demo

Step 2: Creating PDF with signature placeholder...
         PDF size: 17505 bytes

Step 3: Locating signature placeholders...
         ByteRange placeholder at offset: 767
         Contents placeholder: bytes 817 to 17203

Step 4: Calculating ByteRange...
         ByteRange: [0 817 17203 302]
         Signing 817 + 302 = 1119 bytes (excluding signature)

Step 5: Writing ByteRange values into PDF...
         ByteRange updated in PDF

Step 6: Extracting bytes to sign...
         Part 1: bytes 0-816 (817 bytes)
         Part 2: bytes 17203-17504 (302 bytes)
         Total data to sign: 1119 bytes

Step 7: Creating CAdES signature...
         Signature size: 1515 bytes

Step 8: Inserting signature into PDF...
         Signature hex: 2714 characters
         Padded to: 16384 characters

Step 9: Writing signed PDF to signed_document.pdf...
         Final PDF size: 17505 bytes

=== Done! ===

Verify with: pdfsig -nocert signed_document.pdf
```

```bash
# Step 2: Verify the signature
$ pdfsig -nocert signed_document.pdf

Digital Signature Info of: signed_document.pdf
Signature #1:
  - Signer Certificate Common Name: PDF Signing Demo
  - Signer full Distinguished Name: CN=PDF Signing Demo,O=Tutorial Example
  - Signing Time: Dec 28 2025 16:54:14
  - Signing Hash Algorithm: SHA-256
  - Signature Type: ETSI.CAdES.detached
  - Signed Ranges: [0 - 817], [17203 - 17505]
  - Total document signed
  - Signature Validation: Signature is Valid.
```

### Walkthrough 2: Sign an Existing PDF (`pdfsign`)

This demonstrates signing any PDF using incremental updates (without modifying the original content).

```bash
# Step 1: View the original PDF
$ pdfinfo bare.pdf
Title:
Creator:
Producer:
CreationDate:
Pages:          1
File size:      578 bytes

# Step 2: Sign the PDF
$ ./build/pdfsign bare.pdf signed_bare.pdf

=== PDF Signing Tool (Incremental Update) ===

Step 1: Reading bare.pdf...
         PDF version: 1.7
         Objects: 5
         Root: 1 0 R
         Pages: 2 0 R
         Size: 578 bytes

Step 2: Generating signing certificate...
         Certificate: PDF Signer

Step 3: Adding signature via incremental update...
         Added signature dictionary and field
         Updated Catalog with AcroForm
         New PDF size: 17545 bytes

Step 4: Calculating ByteRange...
         ByteRange: [0 725 17111 434]

Step 5: Writing ByteRange values...

Step 6: Extracting bytes to sign...
         Signing 1159 bytes

Step 7: Creating CAdES signature...
         Signature: 1438 bytes

Step 8: Inserting signature...

Step 9: Writing signed_bare.pdf...
         Final size: 17545 bytes

=== Done! ===

Verify with: pdfsig -nocert signed_bare.pdf
```

```bash
# Step 3: Verify the signature
$ pdfsig -nocert signed_bare.pdf

Digital Signature Info of: signed_bare.pdf
Signature #1:
  - Signer Certificate Common Name: PDF Signer
  - Signer full Distinguished Name: CN=PDF Signer,O=Test
  - Signing Time: Dec 28 2025 16:54:22
  - Signing Hash Algorithm: SHA-256
  - Signature Type: ETSI.CAdES.detached
  - Signed Ranges: [0 - 725], [17111 - 17545]
  - Total document signed
  - Signature Validation: Signature is Valid.
```

### Walkthrough 3: Create CA and Sign with Real Certificate

This demonstrates production-style signing with a proper certificate chain.

```bash
# Step 1: Generate CA and signer certificates
$ make certs

Generating CA key...
Generating CA certificate...
Generating signer key...
Generating signer certificate...
Generating PKCS#12 bundle...
Done. Certificates in workdir/

# Generated files:
#   workdir/ca-key.pem       - CA private key (KEEP SECRET!)
#   workdir/ca-cert.pem      - CA certificate (share with users)
#   workdir/signer-key.pem   - Signer private key (KEEP SECRET!)
#   workdir/signer-cert.pem  - Signer certificate
#   workdir/signer.p12       - PKCS#12 bundle (password: changeit)
```

```bash
# Step 2: Inspect the generated certificates
$ openssl x509 -in workdir/ca-cert.pem -noout -subject -issuer -dates
subject=CN = Test CA, O = Test, C = US
issuer=CN = Test CA, O = Test, C = US
notBefore=Dec 31 11:00:00 2025 GMT
notAfter=Dec 29 11:00:00 2035 GMT

$ openssl x509 -in workdir/signer-cert.pem -noout -subject -issuer -dates
subject=CN = Document Signer, O = Test, C = US
issuer=CN = Test CA, O = Test, C = US
notBefore=Dec 31 11:00:00 2025 GMT
notAfter=Dec 31 11:00:00 2026 GMT
```

```bash
# Step 3: Sign a PDF using PEM files
$ ./build/pdfsign-cert \
    -cert workdir/signer-cert.pem \
    -key workdir/signer-key.pem \
    -chain workdir/ca-cert.pem \
    bare.pdf workdir/signed_with_ca.pdf

Loading certificate from: workdir/signer-cert.pem
Loading private key from: workdir/signer-key.pem
Loading certificate chain from: workdir/ca-cert.pem
Certificate Subject: Document Signer
Certificate Issuer: Test CA
Valid: 2025-12-31 to 2026-12-31
Chain certificates: 1

Reading: bare.pdf

Signed PDF written to: workdir/signed_with_ca.pdf
Verify with: pdfsig -nocert workdir/signed_with_ca.pdf
```

```bash
# Step 4: Alternatively, sign using PKCS#12 bundle
$ ./build/pdfsign-cert \
    -p12 workdir/signer.p12 \
    -password changeit \
    bare.pdf workdir/signed_with_p12.pdf

Loading certificate from PKCS#12: workdir/signer.p12
Certificate Subject: Document Signer
Certificate Issuer: Test CA
...
```

```bash
# Step 5: Verify signature (without CA trust)
$ pdfsig -nocert workdir/signed_with_ca.pdf

Digital Signature Info of: workdir/signed_with_ca.pdf
Signature #1:
  - Signer Certificate Common Name: Document Signer
  - Signer full Distinguished Name: C=US,O=Test,CN=Document Signer
  - Signing Time: Dec 31 2025 11:00:00
  - Signing Hash Algorithm: SHA-256
  - Signature Type: ETSI.CAdES.detached
  - Signed Ranges: [0 - 725], [17111 - 17545]
  - Total document signed
  - Signature Validation: Signature is Valid.
```

```bash
# Step 6: Set up NSS database to trust the CA
$ make nssdb

NSS database created at workdir/nssdb/
CA certificate imported as trusted

Verify with trust: pdfsig -nssdir sql:workdir/nssdb <signed.pdf>
```

```bash
# Step 7: Verify with full certificate trust
$ pdfsig -nssdir sql:workdir/nssdb workdir/signed_with_ca.pdf

Digital Signature Info of: workdir/signed_with_ca.pdf
Signature #1:
  - Signer Certificate Common Name: Document Signer
  - Signer full Distinguished Name: C=US,O=Test,CN=Document Signer
  - Signing Time: Dec 31 2025 11:00:00
  - Signing Hash Algorithm: SHA-256
  - Signature Type: ETSI.CAdES.detached
  - Signed Ranges: [0 - 725], [17111 - 17545]
  - Total document signed
  - Signature Validation: Signature is Valid.
  - Certificate Validation: Certificate is Trusted.    <-- NOW TRUSTED!
```

```bash
# Step 8: List trusted certificates in NSS database
$ certutil -d sql:workdir/nssdb -L

Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Test CA                                                      CT,C,C
```

### Walkthrough 4: Manual Certificate Creation (without script)

If you prefer to create certificates manually:

```bash
# 1. Create CA private key (4096 bits for security)
openssl genrsa -out ca-key.pem 4096

# 2. Create CA certificate (self-signed, valid 10 years)
openssl req -new -x509 -days 3650 \
    -key ca-key.pem \
    -out ca-cert.pem \
    -subj "/CN=My Organization CA/O=My Organization/C=US"

# 3. Create signer private key (2048 bits is sufficient)
openssl genrsa -out signer-key.pem 2048

# 4. Create Certificate Signing Request (CSR)
openssl req -new \
    -key signer-key.pem \
    -out signer.csr \
    -subj "/CN=Document Signer/O=My Organization/C=US/emailAddress=signer@example.com"

# 5. Sign CSR with CA to create signer certificate (valid 1 year)
openssl x509 -req -days 365 \
    -in signer.csr \
    -CA ca-cert.pem \
    -CAkey ca-key.pem \
    -CAcreateserial \
    -out signer-cert.pem

# 6. (Optional) Create PKCS#12 bundle
openssl pkcs12 -export \
    -out signer.p12 \
    -inkey signer-key.pem \
    -in signer-cert.pem \
    -certfile ca-cert.pem \
    -passout pass:changeit

# 7. Clean up intermediate files
rm -f signer.csr ca-cert.srl
```

---

## What is a PDF Digital Signature?

A PDF digital signature is NOT an image of a handwritten signature. It is cryptographic proof that:

- **Authentication**: The signer possesses a specific private key
- **Integrity**: The document has not been modified since signing
- **Non-repudiation**: The signer cannot deny having signed

PDF signatures use **PKCS#7/CMS** (Cryptographic Message Syntax), the same standard used for S/MIME email signatures.

---

## Signature Types: CAdES vs PKCS#7

This toolkit supports two signature formats, controlled by the `-subfilter` flag:

### CAdES (default): `/ETSI.CAdES.detached`

**CAdES** (CMS Advanced Electronic Signatures) is the modern standard defined by ETSI. It extends basic PKCS#7 with additional attributes for long-term validation and EU compliance.

```bash
# CAdES signature (default)
./build/pdfsign bare.pdf output.pdf
./build/pdfsign -subfilter cades bare.pdf output.pdf
```

**Key addition:** The `signing-certificate-v2` attribute (RFC 5035) which:
- Contains a SHA-256 hash of the signing certificate
- Includes issuer and serial number reference
- Cryptographically binds the certificate to the signature
- Prevents certificate substitution attacks
- Required for EU eIDAS compliance

### PKCS#7 (legacy): `/adbe.pkcs7.detached`

Basic **PKCS#7** detached signature. Widely supported but lacks the certificate binding of CAdES.

```bash
# PKCS#7 signature (legacy)
./build/pdfsign -subfilter pkcs7 bare.pdf output.pdf
```

### When to use which?

| Format | Use Case |
|--------|----------|
| **CAdES** (default) | Modern applications, EU compliance, long-term archival |
| **PKCS#7** | Legacy system compatibility, older PDF readers |

Both formats are cryptographically valid and will show "Signature is Valid" in pdfsig.

---

## The ByteRange Concept

The most important concept in PDF signing is the **ByteRange**.

### The Problem

You cannot sign data that includes the signature itself (chicken-and-egg problem).

### The Solution

The signature covers everything EXCEPT the signature bytes themselves:

```
ByteRange = [0, offset1, offset2, length2]

|<------ signed ------>|<-- NOT signed -->|<---- signed ---->|
+--------------------------------------------------------------+
|    PDF content       |  <signature hex> |   rest of PDF    |
+--------------------------------------------------------------+
0                   offset1            offset2              EOF
```

Example: `/ByteRange [0 817 17203 302]` means:
- Sign bytes 0-816 (817 bytes) - everything before `<`
- Sign bytes 17203-17504 (302 bytes) - everything after `>`
- Skip bytes 817-17202 - the hex signature inside `<...>`

---

## PDF Structure for Signatures

```
Document Catalog (/Type /Catalog)
├── /Pages → Page tree
└── /AcroForm → Interactive form
    └── /Fields
        └── Signature Field Widget (/FT /Sig)
            └── /V → Signature Dictionary
                ├── /Filter /Adobe.PPKLite
                ├── /SubFilter /ETSI.CAdES.detached  (or /adbe.pkcs7.detached)
                ├── /ByteRange [0 X Y Z]
                └── /Contents <hex-encoded CAdES/PKCS#7>
```

---

## CAdES/PKCS#7 Signature Structure

```
ContentInfo (OID: signedData)
└── SignedData
    ├── version: 3 (CAdES) or 1 (PKCS#7)
    ├── digestAlgorithms: [SHA-256]
    ├── encapContentInfo: (empty - detached signature)
    ├── certificates: [signer's certificate + chain]
    └── signerInfos
        └── SignerInfo
            ├── signerIdentifier: issuer + serial
            ├── digestAlgorithm: SHA-256
            ├── signedAttrs:
            │   ├── contentType: data
            │   ├── signingTime: timestamp
            │   ├── messageDigest: SHA-256(PDF bytes)
            │   └── signing-certificate-v2: [CAdES only]
            │       ├── certHash: SHA-256(certificate)
            │       └── issuerSerial: issuer + serial
            ├── signatureAlgorithm: RSA-SHA256
            └── signature: RSA(SHA-256(signedAttrs))
```

**Key Point**: We sign the ATTRIBUTES, not the PDF directly. The `messageDigest` attribute contains the hash of the PDF data.

**CAdES addition**: The `signing-certificate-v2` attribute binds the signing certificate to the signature, preventing substitution attacks.

---

## Two Signing Methods

### Method 1: New PDF (demo.go)

Creates a PDF from scratch with signature infrastructure built-in:

1. Create PDF with signature placeholder (zeros in `/Contents`)
2. Calculate ByteRange (positions excluding signature)
3. Write actual ByteRange values
4. Hash bytes specified by ByteRange
5. Create PKCS#7 signature
6. Insert hex-encoded signature

### Method 2: Existing PDF (sign.go)

Signs any PDF using **incremental updates** - appending without modifying:

```
+---------------------------+
| Original PDF content      |
| Original xref             |
| Original trailer          |
| %%EOF                     |
+---------------------------+  ← Original file ends here
| New signature objects     |  ← Incremental update
| New xref (partial)        |
| New trailer (/Prev=old)   |
| %%EOF                     |
+---------------------------+
```

Incremental updates are crucial because:
- Original content stays byte-for-byte identical
- Multiple signatures can be added sequentially
- Each signature covers all previous content

---

## Implementation Details

### Go Slice Gotcha

When extracting ByteRange parts, use 3-index slice to prevent buffer corruption:

```go
// WRONG - append may overwrite pdfBytes!
part1 := pdfBytes[0:817]
combined := append(part1, part2...)

// CORRECT - limits capacity
part1 := pdfBytes[0:817:817]
combined := append(part1, part2...)
```

### ASN.1 Tag Manipulation

Per RFC 5652, signed attributes must be:
- DER-encoded as SET (0x31) when hashing
- Embedded with implicit context tag [0] (0xa0) in SignerInfo

```go
attrsBytes, _ := asn1.Marshal(signedAttrs)
attrsBytes[0] = 0x31  // SET tag for hashing
// ... create RSA signature ...
attrsBytes[0] = 0xa0  // Context tag for embedding
```

### Certificate Wrapping

Certificates in SignedData use context-specific tag [0]:

```go
certsBytes, _ := asn1.Marshal(asn1.RawValue{
    Class:      asn1.ClassContextSpecific,  // Class 2, not 0!
    Tag:        0,
    IsCompound: true,
    Bytes:      certBytes,
})
```

---

## Verification

PDF signatures can be verified at two levels:

1. **Signature validity** - cryptographic proof the document wasn't modified
2. **Certificate trust** - the signer's identity is verified by a trusted CA

```bash
# Signature-only verification (ignores certificate trust)
pdfsig -nocert signed_document.pdf
# Result: "Signature is Valid" (or Invalid)

# Full verification without trusted CA
pdfsig signed_document.pdf
# Result: "Signature is Valid" + "Certificate issuer isn't Trusted"

# Full verification with trusted CA (requires NSS database setup)
pdfsig -nssdir sql:/path/to/nssdb signed_document.pdf
# Result: "Signature is Valid" + "Certificate is Trusted"
```

Example output with trusted CA:
```
Digital Signature Info of: signed_document.pdf
Signature #1:
  - Signer Certificate Common Name: Document Signer
  - Signing Time: Dec 28 2025 17:15:00
  - Signing Hash Algorithm: SHA-256
  - Signature Type: ETSI.CAdES.detached
  - Signed Ranges: [0 - 817], [17203 - 17505]
  - Total document signed
  - Signature Validation: Signature is Valid.
  - Certificate Validation: Certificate is Trusted.
```

See [Walkthrough 3](#walkthrough-3-create-ca-and-sign-with-real-certificate) for NSS database setup.

---

## Files

| File | Description |
|------|-------------|
| `demo.go` | Tutorial: Create and sign a PDF from scratch |
| `sign.go` | Tutorial: Sign any existing PDF using incremental updates |
| `signcert.go` | Production: Sign PDF with external certificate (PEM or PKCS#12) |
| `pkcs7.go` | PKCS#7 (CMS) signature creation |
| `cades.go` | CAdES signature creation (extends PKCS#7 with signing-certificate-v2) |
| `Makefile` | Build system (`make build`, `make test`, `make certs`, `make nssdb`, `make clean`) |
| `walkthrough.sh` | Complete test script that exercises all tools |
| `bare.pdf` | Sample unsigned PDF for testing |
| `PDF_SIGNING.md` | This documentation |

---

## Using Real Certificates

The tutorial programs generate self-signed certificates for demonstration. For production use, you need certificates from a trusted Certificate Authority (CA).

### Types of Certificates for PDF Signing

| Type | Use Case | Trust Level |
|------|----------|-------------|
| **Self-signed** | Testing, internal documents | Not trusted by default |
| **Organization CA** | Internal corporate documents | Trusted within organization |
| **Public CA** | Documents shared externally | Trusted by Adobe/browsers |
| **Qualified (eIDAS)** | Legal documents in EU | Legally equivalent to handwritten |

### Where to Obtain Certificates

#### Commercial Certificate Authorities

These issue certificates trusted by Adobe Reader and other PDF software:

| Provider | Product | Notes |
|----------|---------|-------|
| **DigiCert** | Document Signing Certificate | Widely trusted, ~$300-500/year |
| **GlobalSign** | AATL Document Signing | On Adobe Approved Trust List |
| **Sectigo** | Document Signing Certificate | Budget-friendly option |
| **SSL.com** | Document Signing | Various tiers available |
| **Entrust** | Document Signing | Enterprise-focused |

Look for certificates on the **Adobe Approved Trust List (AATL)** - these are automatically trusted by Adobe Reader without manual configuration.

#### Free/Low-Cost Options

- **Let's Encrypt**: Does NOT issue document signing certificates (only TLS)
- **Some government CAs**: Country-specific (e.g., India's CCA, Estonia's SK ID)
- **Corporate PKI**: If your organization has an internal CA

#### Creating Your Own CA (for internal use)

```bash
# Create a CA private key
openssl genrsa -out ca-key.pem 4096

# Create CA certificate (valid 10 years)
openssl req -new -x509 -days 3650 -key ca-key.pem -out ca-cert.pem \
    -subj "/CN=My Organization CA/O=My Organization"

# Create signer private key
openssl genrsa -out signer-key.pem 2048

# Create certificate signing request
openssl req -new -key signer-key.pem -out signer.csr \
    -subj "/CN=Document Signer/O=My Organization"

# Sign with CA (valid 1 year)
openssl x509 -req -days 365 -in signer.csr -CA ca-cert.pem -CAkey ca-key.pem \
    -CAcreateserial -out signer-cert.pem

# (Optional) Create PKCS#12 bundle for easy transport
openssl pkcs12 -export -out signer.p12 -inkey signer-key.pem -in signer-cert.pem \
    -certfile ca-cert.pem -passout pass:changeit
```

### Certificate File Formats

| Format | Extension | Description |
|--------|-----------|-------------|
| **PEM** | `.pem`, `.crt` | Base64-encoded, human-readable |
| **DER** | `.der`, `.cer` | Binary encoded |
| **PKCS#12** | `.p12`, `.pfx` | Bundle with private key + cert chain, password-protected |

### Using a Real Certificate with sign.go

Replace the `generateCertificate()` function with `loadCertificate()`:

```go
import (
    "crypto/x509"
    "encoding/pem"
    "os"
    // ... other imports
)

// loadCertificate loads a certificate and private key from PEM files
func loadCertificate(certPath, keyPath string) (*rsa.PrivateKey, *x509.Certificate) {
    // Load private key
    keyPEM, err := os.ReadFile(keyPath)
    if err != nil {
        panic(fmt.Sprintf("Failed to read private key: %v", err))
    }

    keyBlock, _ := pem.Decode(keyPEM)
    if keyBlock == nil {
        panic("Failed to decode private key PEM")
    }

    // Try PKCS#8 first, then PKCS#1
    var privateKey *rsa.PrivateKey
    if key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
        privateKey = key.(*rsa.PrivateKey)
    } else if key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
        privateKey = key
    } else {
        panic("Failed to parse private key")
    }

    // Load certificate
    certPEM, err := os.ReadFile(certPath)
    if err != nil {
        panic(fmt.Sprintf("Failed to read certificate: %v", err))
    }

    certBlock, _ := pem.Decode(certPEM)
    if certBlock == nil {
        panic("Failed to decode certificate PEM")
    }

    certificate, err := x509.ParseCertificate(certBlock.Bytes)
    if err != nil {
        panic(fmt.Sprintf("Failed to parse certificate: %v", err))
    }

    return privateKey, certificate
}

// loadFromPKCS12 loads from a .p12/.pfx file
func loadFromPKCS12(p12Path, password string) (*rsa.PrivateKey, *x509.Certificate) {
    p12Data, err := os.ReadFile(p12Path)
    if err != nil {
        panic(fmt.Sprintf("Failed to read PKCS#12 file: %v", err))
    }

    // Note: Requires "golang.org/x/crypto/pkcs12"
    privateKey, certificate, err := pkcs12.Decode(p12Data, password)
    if err != nil {
        panic(fmt.Sprintf("Failed to decode PKCS#12: %v", err))
    }

    return privateKey.(*rsa.PrivateKey), certificate
}
```

Then in `main()`:

```go
// Instead of:
// privateKey, certificate := generateCertificate()

// Use PEM files:
privateKey, certificate := loadCertificate("signer-cert.pem", "signer-key.pem")

// Or use PKCS#12:
// privateKey, certificate := loadFromPKCS12("signer.p12", "changeit")
```

### Including the Certificate Chain

For certificates signed by a CA, you should include the full chain. Modify `createPKCS7Signature()`:

```go
// Load intermediate/root certificates
chainPEM, _ := os.ReadFile("ca-cert.pem")
chainBlock, _ := pem.Decode(chainPEM)
caCert, _ := x509.ParseCertificate(chainBlock.Bytes)

// In buildSignedData, include all certificates:
allCerts := []*x509.Certificate{certificate, caCert}

var certsBytes []byte
for _, cert := range allCerts {
    certBytes, _ := asn1.Marshal(asn1.RawValue{FullBytes: cert.Raw})
    certsBytes = append(certsBytes, certBytes...)
}

certsWrapped, _ := asn1.Marshal(asn1.RawValue{
    Class:      asn1.ClassContextSpecific,
    Tag:        0,
    IsCompound: true,
    Bytes:      certsBytes,
})
```

### Making pdfsig Trust Your CA

For internal CAs, add them to an NSS database:

```bash
# Create NSS database
mkdir -p ~/.pki/nssdb
certutil -d sql:$HOME/.pki/nssdb -N --empty-password

# Import your CA certificate
certutil -d sql:$HOME/.pki/nssdb -A -t "CT,C,C" -n "My Organization CA" \
    -i ca-cert.pem

# Verify (should now show valid certificate)
pdfsig -nssdir sql:$HOME/.pki/nssdb signed_document.pdf
```

### Hardware Security Modules (HSM)

For high-security applications, private keys should be stored in HSMs:

- **USB Tokens**: YubiKey, SafeNet eToken (PKCS#11 interface)
- **Cloud HSM**: AWS CloudHSM, Azure Dedicated HSM, Google Cloud HSM
- **Network HSM**: Thales Luna, Entrust nShield

HSM integration requires PKCS#11 or vendor-specific APIs - beyond the scope of this tutorial.

---

## References

- [PDF 32000-1:2008](https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/PDF32000_2008.pdf) - PDF Specification
- [RFC 5652](https://tools.ietf.org/html/rfc5652) - Cryptographic Message Syntax (CMS)
- [ETSI EN 319 142](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.01.01_60/en_31914201v010101p.pdf) - PAdES Standard
- [Adobe Approved Trust List](https://helpx.adobe.com/acrobat/kb/approved-trust-list1.html) - List of trusted CAs
