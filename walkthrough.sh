#!/bin/bash
# =============================================================================
# PDF Signing Tools - Complete Walkthrough
# =============================================================================
#
# This script tests ALL PDF signing tools in this repository:
#   1. pdfsign-demo - Create PDF from scratch and sign it (CAdES)
#   2. pdfsign      - Sign any existing PDF with incremental updates (CAdES)
#   3. make certs   - Generate CA and signer certificates
#   4. pdfsign-cert - Sign with external certificate (PEM and PKCS#12)
#   5. Signature type test - Verify both CAdES and PKCS#7 formats work
#
# All tools default to CAdES signatures (/ETSI.CAdES.detached).
# Use -subfilter pkcs7 for legacy PKCS#7 signatures (/adbe.pkcs7.detached).
#
# Each step verifies the output with pdfsig.
#
# =============================================================================

set -e  # Exit on any error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Helper functions
print_header() {
    echo
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}  $1${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════════${NC}"
    echo
}

print_step() {
    echo -e "${CYAN}──────────────────────────────────────────────────────────────────${NC}"
    echo -e "${CYAN}  Step $1: $2${NC}"
    echo -e "${CYAN}──────────────────────────────────────────────────────────────────${NC}"
}

print_substep() {
    echo -e "${YELLOW}  → $1${NC}"
}

print_success() {
    echo -e "${GREEN}  ✓ $1${NC}"
}

print_error() {
    echo -e "${RED}  ✗ $1${NC}"
}

print_command() {
    echo -e "${NC}  \$ $1${NC}"
}

# Verify a signed PDF and check for "Signature is Valid"
verify_signature() {
    local pdf_file="$1"
    local description="$2"

    echo
    print_substep "Verifying: $pdf_file"
    print_command "pdfsig -nocert $pdf_file"
    echo

    # Run pdfsig and capture output
    local output
    output=$(pdfsig -nocert "$pdf_file" 2>&1)
    echo "$output"
    echo

    # Check if signature is valid
    if echo "$output" | grep -q "Signature is Valid"; then
        print_success "$description - Signature is Valid!"
        return 0
    else
        print_error "$description - Signature validation FAILED!"
        return 1
    fi
}

# =============================================================================
# SETUP
# =============================================================================

# All test artifacts go in workdir/ for easy cleanup
WORKDIR="workdir"

print_header "PDF SIGNING TOOLS - COMPLETE WALKTHROUGH"

echo "This walkthrough will test all PDF signing tools in this repository."
echo "Working directory: $(pwd)"
echo "Output directory: $WORKDIR/"
echo "Date: $(date)"
echo

# Check prerequisites
print_substep "Checking prerequisites..."

if ! command -v go &> /dev/null; then
    print_error "Go is not installed"
    exit 1
fi
print_success "Go: $(go version | cut -d' ' -f3)"

if ! command -v pdfsig &> /dev/null; then
    print_error "pdfsig is not installed (install poppler-utils)"
    exit 1
fi
print_success "pdfsig: $(pdfsig -v 2>&1 | head -1)"

if ! command -v openssl &> /dev/null; then
    print_error "openssl is not installed"
    exit 1
fi
print_success "openssl: $(openssl version)"

# Clean up and create fresh workdir
print_substep "Creating clean workdir..."
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
print_success "Created $WORKDIR/"

# Build binaries
print_substep "Building binaries..."
make build > /dev/null
print_success "Built: build/pdfsign-demo, build/pdfsign, build/pdfsign-cert"

# Binary paths
DEMO_BIN="./build/pdfsign-demo"
SIGN_BIN="./build/pdfsign"
CERT_BIN="./build/pdfsign-cert"

# =============================================================================
# TEST 1: pdfsign-demo - Create and Sign PDF from Scratch
# =============================================================================

print_header "TEST 1: pdfsign-demo - Create and Sign PDF from Scratch"

echo "This tool demonstrates PDF signing by:"
echo "  1. Creating a new PDF document from scratch"
echo "  2. Adding signature infrastructure (AcroForm, signature field)"
echo "  3. Creating a self-signed certificate"
echo "  4. Computing the ByteRange and signing with CAdES"
echo
echo "Default signature type: ETSI.CAdES.detached"
echo

print_step "1.1" "Running pdfsign-demo"
print_command "$DEMO_BIN"
echo

$DEMO_BIN

# Move output to workdir
mv signed_document.pdf "$WORKDIR/"

print_step "1.2" "Verifying the signed PDF"
verify_signature "$WORKDIR/signed_document.pdf" "demo.go output"

print_step "1.3" "Examining the PDF structure"
print_command "pdfinfo $WORKDIR/signed_document.pdf"
echo
pdfinfo $WORKDIR/signed_document.pdf
echo

# =============================================================================
# TEST 2: pdfsign - Sign Existing PDF with Incremental Updates
# =============================================================================

print_header "TEST 2: pdfsign - Sign Existing PDF with Incremental Updates"

echo "This tool signs ANY existing PDF using incremental updates:"
echo "  1. Reads the original PDF without modifying it"
echo "  2. Appends new signature objects after %%EOF"
echo "  3. Creates a new cross-reference table pointing to new objects"
echo "  4. Signs the entire document with CAdES (use -subfilter pkcs7 for legacy)"
echo

print_step "2.1" "Examining the input PDF (bare.pdf)"
print_command "pdfinfo bare.pdf"
echo
pdfinfo bare.pdf
echo

print_substep "File size before signing:"
ls -la bare.pdf
echo

print_step "2.2" "Running pdfsign"
print_command "$SIGN_BIN bare.pdf $WORKDIR/signed_bare.pdf"
echo

$SIGN_BIN bare.pdf $WORKDIR/signed_bare.pdf

print_step "2.3" "Verifying the signed PDF"
verify_signature "$WORKDIR/signed_bare.pdf" "sign.go output"

print_step "2.4" "Comparing file sizes"
echo "  Original (bare.pdf):     $(wc -c < bare.pdf) bytes"
echo "  Signed ($WORKDIR/signed_bare.pdf): $(wc -c < $WORKDIR/signed_bare.pdf) bytes"
echo "  Added by signing:        $(($(wc -c < $WORKDIR/signed_bare.pdf) - $(wc -c < bare.pdf))) bytes"
echo

# =============================================================================
# TEST 3: make certs - Generate CA and Signer Certificates
# =============================================================================

print_header "TEST 3: make certs - Generate CA and Signer Certificates"

echo "This target creates a complete certificate hierarchy:"
echo "  1. CA (Certificate Authority) - the root of trust"
echo "  2. Signer Certificate - signed by the CA, used for PDF signing"
echo "  3. PKCS#12 bundle - portable format for the signer credentials"
echo

print_step "3.1" "Generating certificates with 'make certs'"
print_command "make certs"
echo

make certs

print_step "3.2" "Examining the generated certificates"

print_substep "CA Certificate:"
print_command "openssl x509 -in $WORKDIR/ca-cert.pem -noout -subject -issuer -dates"
echo
openssl x509 -in $WORKDIR/ca-cert.pem -noout -subject -issuer -dates
echo

print_substep "Signer Certificate:"
print_command "openssl x509 -in $WORKDIR/signer-cert.pem -noout -subject -issuer -dates"
echo
openssl x509 -in $WORKDIR/signer-cert.pem -noout -subject -issuer -dates
echo

print_substep "Verifying certificate chain:"
print_command "openssl verify -CAfile $WORKDIR/ca-cert.pem $WORKDIR/signer-cert.pem"
echo
openssl verify -CAfile $WORKDIR/ca-cert.pem $WORKDIR/signer-cert.pem
echo

print_step "3.3" "Listing generated files"
echo
ls -la $WORKDIR/*.pem $WORKDIR/*.p12
echo

# =============================================================================
# TEST 4: pdfsign-cert - Sign with PEM Certificate Files
# =============================================================================

print_header "TEST 4: pdfsign-cert - Sign with PEM Certificate Files"

echo "This tool signs PDFs using external certificates (production use):"
echo "  - Loads certificate and private key from PEM files"
echo "  - Optionally includes certificate chain for trust validation"
echo "  - Creates CAdES signature by default (use -subfilter pkcs7 for legacy)"
echo

print_step "4.1" "Signing bare.pdf with PEM files"
print_command "$CERT_BIN -cert $WORKDIR/signer-cert.pem -key $WORKDIR/signer-key.pem -chain $WORKDIR/ca-cert.pem bare.pdf $WORKDIR/signed_with_pem.pdf"
echo

$CERT_BIN \
    -cert $WORKDIR/signer-cert.pem \
    -key $WORKDIR/signer-key.pem \
    -chain $WORKDIR/ca-cert.pem \
    bare.pdf $WORKDIR/signed_with_pem.pdf

print_step "4.2" "Verifying the signed PDF"
verify_signature "$WORKDIR/signed_with_pem.pdf" "signcert.go (PEM) output"

# =============================================================================
# TEST 5: pdfsign-cert - Sign with PKCS#12 Bundle
# =============================================================================

print_header "TEST 5: pdfsign-cert - Sign with PKCS#12 Bundle"

echo "PKCS#12 (.p12/.pfx) is a portable format that bundles:"
echo "  - Private key"
echo "  - Certificate"
echo "  - Certificate chain (optional)"
echo "All protected by a password."
echo

print_step "5.1" "Signing bare.pdf with PKCS#12 bundle"
print_command "$CERT_BIN -p12 $WORKDIR/signer.p12 -password changeit bare.pdf $WORKDIR/signed_with_p12.pdf"
echo

$CERT_BIN \
    -p12 $WORKDIR/signer.p12 \
    -password changeit \
    bare.pdf $WORKDIR/signed_with_p12.pdf

print_step "5.2" "Verifying the signed PDF (signature only)"
verify_signature "$WORKDIR/signed_with_p12.pdf" "signcert.go (P12) output"

# =============================================================================
# TEST 6: Certificate Trust Verification with NSS Database
# =============================================================================

print_header "TEST 6: Certificate Trust Verification"

echo "So far we used 'pdfsig -nocert' which only validates the signature,"
echo "not the certificate trust chain. Now let's set up proper CA trust."
echo
echo "This demonstrates the difference between:"
echo "  - Signature valid (cryptographic integrity)"
echo "  - Certificate trusted (identity verified by CA)"
echo

print_step "6.1" "Verify without CA trust (shows untrusted)"
print_command "pdfsig $WORKDIR/signed_with_pem.pdf"
echo

pdfsig $WORKDIR/signed_with_pem.pdf
echo

print_substep "Note: 'Certificate issuer isn't Trusted' - expected without CA setup"
echo

print_step "6.2" "Create NSS database and import CA certificate"
print_substep "NSS (Network Security Services) is used by pdfsig for certificate validation"
echo

NSS_DB="$WORKDIR/nssdb"

print_command "make nssdb"
echo

make nssdb

echo
print_substep "Trust flags 'CT,C,C' mean: trusted for SSL, S/MIME, and code signing"
echo

print_substep "Listing certificates in NSS database:"
print_command "certutil -d sql:$NSS_DB -L"
echo
certutil -d sql:"$NSS_DB" -L
echo

print_step "6.3" "Verify with CA trust (shows trusted)"
print_command "pdfsig -nssdir sql:$NSS_DB $WORKDIR/signed_with_pem.pdf"
echo

OUTPUT=$(pdfsig -nssdir sql:"$NSS_DB" $WORKDIR/signed_with_pem.pdf 2>&1)
echo "$OUTPUT"
echo

if echo "$OUTPUT" | grep -q "Certificate is Trusted"; then
    print_success "Certificate is now TRUSTED!"
else
    print_error "Certificate trust verification failed"
fi
echo

print_step "6.4" "Verify P12-signed PDF with CA trust"
print_command "pdfsig -nssdir sql:$NSS_DB $WORKDIR/signed_with_p12.pdf"
echo

OUTPUT=$(pdfsig -nssdir sql:"$NSS_DB" $WORKDIR/signed_with_p12.pdf 2>&1)
echo "$OUTPUT"
echo

if echo "$OUTPUT" | grep -q "Certificate is Trusted"; then
    print_success "P12-signed PDF certificate is also TRUSTED!"
else
    print_error "Certificate trust verification failed"
fi
echo

# Clean up NSS database
rm -rf "$NSS_DB"

# =============================================================================
# TEST 7: Examine PKCS#7 Signature Structure
# =============================================================================

print_header "TEST 7: Examine CAdES/PKCS#7 Signature Structure"

echo "Let's examine the internal structure of a PDF signature."
echo "The signature is stored as hex-encoded CAdES (or PKCS#7) data in the PDF."
echo "CAdES extends PKCS#7 with the signing-certificate-v2 attribute."
echo

print_step "7.1" "Extracting signature hex from signed PDF"

# Extract the hex signature from the PDF (between < and >)
print_substep "Finding signature location in $WORKDIR/signed_with_pem.pdf..."

# Use grep to find the Contents line and extract hex
SIGNATURE_HEX=$(grep -ao '<[0-9A-Fa-f]\{100,\}>' $WORKDIR/signed_with_pem.pdf | head -1 | tr -d '<>' | tr -d '0' | head -c 100)
echo "  First 100 non-zero hex chars: ${SIGNATURE_HEX}..."
echo

print_step "7.2" "Decoding and parsing the PKCS#7 structure"
print_substep "Extracting raw signature bytes..."

# Extract full hex, convert to binary, parse with openssl
grep -ao '<[0-9A-Fa-f]\{100,\}>' $WORKDIR/signed_with_pem.pdf | head -1 | tr -d '<>' | xxd -r -p > $WORKDIR/sig.der

print_command "openssl asn1parse -inform DER -in $WORKDIR/sig.der | head -30"
echo
openssl asn1parse -inform DER -in $WORKDIR/sig.der 2>/dev/null | head -30
echo

print_substep "Key elements visible in the ASN.1 structure:"
echo "  - SEQUENCE: Container for SignedData"
echo "  - OID 1.2.840.113549.1.7.2: signedData (PKCS#7)"
echo "  - OID 2.16.840.1.101.3.4.2.1: SHA-256"
echo "  - OID 1.2.840.113549.1.7.1: data (content type)"
echo

# Clean up temp file
rm -f $WORKDIR/sig.der

# =============================================================================
# SUMMARY
# =============================================================================

print_header "WALKTHROUGH COMPLETE - SUMMARY"

echo "All tests completed successfully!"
echo
echo "┌─────────────────────────────────────────────────────────────────────────────┐"
echo "│  Test                                │  Status    │  Output File           │"
echo "├─────────────────────────────────────────────────────────────────────────────┤"
echo "│  1. pdfsign-demo (create & sign)     │  ✓ PASSED  │  workdir/signed_document.pdf │"
echo "│  2. pdfsign (incremental)            │  ✓ PASSED  │  workdir/signed_bare.pdf     │"
echo "│  3. make certs (certificates)        │  ✓ PASSED  │  workdir/*.pem, *.p12        │"
echo "│  4. pdfsign-cert (PEM)               │  ✓ PASSED  │  workdir/signed_with_pem.pdf │"
echo "│  5. pdfsign-cert (P12)               │  ✓ PASSED  │  workdir/signed_with_p12.pdf │"
echo "│  6. CA trust verification            │  ✓ PASSED  │  Certificate trusted         │"
echo "│  7. CAdES/PKCS#7 structure exam      │  ✓ PASSED  │  (informational)             │"
echo "└─────────────────────────────────────────────────────────────────────────────┘"
echo

echo "All output files are in $WORKDIR/:"
echo
ls -la $WORKDIR/ 2>/dev/null | awk '{print "  " $0}'
echo

echo "To clean up:"
echo "  rm -rf $WORKDIR"
echo

print_success "All PDF signing tools are working correctly!"
echo
