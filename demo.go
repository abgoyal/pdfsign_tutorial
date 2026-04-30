// =============================================================================
// PDF Digital Signature Tutorial - Part 1: Creating and Signing a PDF
// =============================================================================
//
// This program demonstrates how PDF digital signatures work by:
//   1. Creating a minimal PDF with a signature placeholder
//   2. Signing the PDF with a self-signed certificate
//
// Run with: ./build/pdfsign-demo (after make build)
//        or: go run demo.go pkcs7.go cades.go
//
// Options:
//   -subfilter string   Signature type: 'pkcs7' or 'cades' (default: cades)
//
// The output can be verified with: pdfsig -nocert signed_document.pdf
//
// =============================================================================
// BACKGROUND: What is a PDF Digital Signature?
// =============================================================================
//
// A PDF digital signature provides:
//   - Authentication: Proves who signed the document
//   - Integrity: Detects if the document was modified after signing
//   - Non-repudiation: The signer cannot deny having signed
//
// PDF signatures use PKCS#7 (CMS) format, the same standard used for S/MIME
// email signatures. The signature is "detached" - meaning the signed data
// is not embedded in the signature itself.
//
// =============================================================================
// KEY CONCEPT: The ByteRange
// =============================================================================
//
// The most important concept in PDF signing is the ByteRange. It specifies
// which bytes of the PDF are signed. The signature itself cannot be part of
// the signed data (chicken-and-egg problem), so ByteRange defines two ranges
// that exclude the signature:
//
//     [0, offset1, offset2, length2]
//
//     |<-- signed -->|<-- NOT signed -->|<-- signed -->|
//     +--------------------------------------------------+
//     |  PDF content | <signature hex>  | rest of PDF  |
//     +--------------------------------------------------+
//     0           offset1            offset2         EOF
//
// The signature is stored as a hex string in /Contents, and ByteRange
// tells validators exactly which bytes to hash for verification.
//
// =============================================================================

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

// =============================================================================
// CONFIGURATION
// =============================================================================

const (
	// ByteRange placeholder - must be fixed length so we can overwrite it.
	// Format: [start1 length1 start2 length2] with 10-digit numbers.
	byteRangePlaceholder = "[0 0000000000 0000000000 0000000000]"
)

// =============================================================================
// MAIN
// =============================================================================

func main() {
	// Parse command line flags
	subfilter := flag.String("subfilter", "cades", "Signature type: 'pkcs7' or 'cades' (default: cades)")
	flag.Parse()

	// Validate subfilter
	useCAdES := true
	switch *subfilter {
	case "cades", "CADES", "CAdES":
		useCAdES = true
	case "pkcs7", "PKCS7":
		useCAdES = false
	default:
		fmt.Fprintf(os.Stderr, "Error: invalid subfilter '%s'. Use 'pkcs7' or 'cades'\n", *subfilter)
		os.Exit(1)
	}

	fmt.Println("=== PDF Digital Signature Tutorial ===")
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 1: Generate a signing certificate
	// -------------------------------------------------------------------------
	fmt.Println("Step 1: Generating signing certificate...")
	privateKey, certificate := generateCertificate()
	fmt.Printf("         Created self-signed certificate for: %s\n", certificate.Subject.CommonName)
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 2: Create a PDF with signature placeholder
	// -------------------------------------------------------------------------
	fmt.Println("Step 2: Creating PDF with signature placeholder...")
	pdfBytes := createPDFWithSignaturePlaceholder(useCAdES)
	fmt.Printf("         PDF size: %d bytes\n", len(pdfBytes))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 3: Locate the signature placeholders
	// -------------------------------------------------------------------------
	fmt.Println("Step 3: Locating signature placeholders...")
	byteRangeOffset, contentsStart, contentsEnd := findPlaceholders(pdfBytes)
	fmt.Printf("         ByteRange placeholder at offset: %d\n", byteRangeOffset)
	fmt.Printf("         Contents placeholder: bytes %d to %d\n", contentsStart, contentsEnd)
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 4: Calculate the actual ByteRange values
	// -------------------------------------------------------------------------
	fmt.Println("Step 4: Calculating ByteRange...")

	// ByteRange = [0, contentsStart, contentsEnd, remainingLength]
	//
	// This defines two ranges:
	//   Range 1: From byte 0 to just before the signature hex string
	//   Range 2: From just after the signature to end of file
	//
	byteRange := [4]int{
		0,                           // Start of first range (always 0)
		contentsStart,               // Length of first range (up to '<')
		contentsEnd,                 // Start of second range (after '>')
		len(pdfBytes) - contentsEnd, // Length of second range
	}
	fmt.Printf("         ByteRange: [%d %d %d %d]\n",
		byteRange[0], byteRange[1], byteRange[2], byteRange[3])
	fmt.Printf("         Signing %d + %d = %d bytes (excluding signature)\n",
		byteRange[1], byteRange[3], byteRange[1]+byteRange[3])
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 5: Write ByteRange values into the PDF
	// -------------------------------------------------------------------------
	fmt.Println("Step 5: Writing ByteRange values into PDF...")
	writeByteRange(pdfBytes, byteRangeOffset, byteRange)
	fmt.Println("         ByteRange updated in PDF")
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 6: Extract the bytes to be signed
	// -------------------------------------------------------------------------
	fmt.Println("Step 6: Extracting bytes to sign...")

	// IMPORTANT: We must use a 3-index slice to limit capacity!
	// Without this, append() might overwrite our pdfBytes buffer.
	//
	// The issue: Go slices share backing arrays. If we do:
	//   part1 := pdfBytes[0:100]
	//   combined := append(part1, part2...)
	// The append might write into pdfBytes starting at position 100!
	//
	// Solution: Use pdfBytes[0:100:100] to set capacity = length
	//
	part1 := pdfBytes[byteRange[0] : byteRange[0]+byteRange[1] : byteRange[0]+byteRange[1]]
	part2 := pdfBytes[byteRange[2] : byteRange[2]+byteRange[3]]
	dataToSign := append(part1, part2...)

	fmt.Printf("         Part 1: bytes 0-%d (%d bytes)\n", byteRange[1]-1, len(part1))
	fmt.Printf("         Part 2: bytes %d-%d (%d bytes)\n",
		byteRange[2], byteRange[2]+byteRange[3]-1, len(part2))
	fmt.Printf("         Total data to sign: %d bytes\n", len(dataToSign))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 7: Create the signature
	// -------------------------------------------------------------------------
	var signature []byte
	if useCAdES {
		fmt.Println("Step 7: Creating CAdES signature...")
		signature = createCAdESSignature(dataToSign, privateKey, []*x509.Certificate{certificate})
	} else {
		fmt.Println("Step 7: Creating PKCS#7 signature...")
		signature = createPKCS7Signature(dataToSign, privateKey, []*x509.Certificate{certificate})
	}
	fmt.Printf("         Signature size: %d bytes\n", len(signature))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 8: Insert signature into PDF
	// -------------------------------------------------------------------------
	fmt.Println("Step 8: Inserting signature into PDF...")

	// Convert binary signature to uppercase hex
	signatureHex := strings.ToUpper(hex.EncodeToString(signature))

	// Pad with zeros to fill the placeholder
	paddedSignature := signatureHex + strings.Repeat("0", signaturePlaceholderSize-len(signatureHex))

	// Write into the PDF (between < and >)
	copy(pdfBytes[contentsStart+1:], []byte(paddedSignature))

	fmt.Printf("         Signature hex: %d characters\n", len(signatureHex))
	fmt.Printf("         Padded to: %d characters\n", len(paddedSignature))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 9: Write the signed PDF
	// -------------------------------------------------------------------------
	outputFile := "signed_document.pdf"
	fmt.Printf("Step 9: Writing signed PDF to %s...\n", outputFile)
	err := os.WriteFile(outputFile, pdfBytes, 0644)
	if err != nil {
		fmt.Printf("Error writing file: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("         Final PDF size: %d bytes\n", len(pdfBytes))
	fmt.Println()

	fmt.Println("=== Done! ===")
	fmt.Println()
	fmt.Printf("Verify with: pdfsig -nocert %s\n", outputFile)
}

// =============================================================================
// PART A: CERTIFICATE GENERATION
// =============================================================================
//
// For demonstration, we create a self-signed certificate. In production,
// you would use a certificate from a trusted Certificate Authority (CA).
//
// =============================================================================

func generateCertificate() (*rsa.PrivateKey, *x509.Certificate) {
	// Generate 2048-bit RSA key pair
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	// Generate random serial number
	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	// Create certificate template
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "PDF Signing Demo",
			Organization: []string{"Tutorial Example"},
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour),

		// Key usage for digital signatures
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},

		BasicConstraintsValid: true,
	}

	// Self-sign the certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template,
		&privateKey.PublicKey, privateKey)
	if err != nil {
		panic(err)
	}

	// Parse it back to get a Certificate object
	certificate, err := x509.ParseCertificate(certDER)
	if err != nil {
		panic(err)
	}

	return privateKey, certificate
}

// =============================================================================
// PART B: PDF CREATION
// =============================================================================
//
// This section creates a minimal PDF document with a signature field.
// The PDF structure is:
//
//   Object 1: Catalog (document root) - points to Pages and AcroForm
//   Object 2: Pages (page tree)
//   Object 3: Page (single page)
//   Object 4: Content stream (page content)
//   Object 5: AcroForm (interactive form containing signature fields)
//   Object 6: Signature field widget (the signature form field)
//   Object 7: Signature dictionary (contains ByteRange and signature)
//
// The signature dictionary (Object 7) contains placeholders for:
//   - /ByteRange: Which bytes are signed
//   - /Contents: The actual PKCS#7 signature (hex encoded)
//
// =============================================================================

func createPDFWithSignaturePlaceholder(useCAdES bool) []byte {
	var buf bytes.Buffer

	// Determine SubFilter based on signature type
	subFilter := "/ETSI.CAdES.detached"
	if !useCAdES {
		subFilter = "/adbe.pkcs7.detached"
	}

	// Track byte offsets for the cross-reference table
	objectOffsets := make([]int, 8)

	// -------------------------------------------------------------------------
	// PDF Header
	// -------------------------------------------------------------------------
	buf.WriteString("%PDF-1.7\n")
	buf.WriteString("%\x80\x81\x82\x83\n") // Binary marker

	// -------------------------------------------------------------------------
	// Object 1: Document Catalog
	// -------------------------------------------------------------------------
	// The catalog is the root of the PDF document structure.
	// It references the page tree and the interactive form (AcroForm).
	objectOffsets[1] = buf.Len()
	buf.WriteString("1 0 obj\n")
	buf.WriteString("<< /Type /Catalog\n")
	buf.WriteString("   /Pages 2 0 R\n")
	buf.WriteString("   /AcroForm 5 0 R\n")
	buf.WriteString(">>\n")
	buf.WriteString("endobj\n\n")

	// -------------------------------------------------------------------------
	// Object 2: Page Tree
	// -------------------------------------------------------------------------
	objectOffsets[2] = buf.Len()
	buf.WriteString("2 0 obj\n")
	buf.WriteString("<< /Type /Pages\n")
	buf.WriteString("   /Kids [3 0 R]\n")
	buf.WriteString("   /Count 1\n")
	buf.WriteString(">>\n")
	buf.WriteString("endobj\n\n")

	// -------------------------------------------------------------------------
	// Object 3: Page
	// -------------------------------------------------------------------------
	objectOffsets[3] = buf.Len()
	buf.WriteString("3 0 obj\n")
	buf.WriteString("<< /Type /Page\n")
	buf.WriteString("   /Parent 2 0 R\n")
	buf.WriteString("   /MediaBox [0 0 612 792]\n") // US Letter size
	buf.WriteString("   /Contents 4 0 R\n")
	buf.WriteString("   /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>\n")
	buf.WriteString("   /Annots [6 0 R]\n") // Signature widget annotation
	buf.WriteString(">>\n")
	buf.WriteString("endobj\n\n")

	// -------------------------------------------------------------------------
	// Object 4: Page Content Stream
	// -------------------------------------------------------------------------
	content := "BT /F1 24 Tf 72 720 Td (Signed PDF Document) Tj ET"
	objectOffsets[4] = buf.Len()
	buf.WriteString("4 0 obj\n")
	buf.WriteString(fmt.Sprintf("<< /Length %d >>\n", len(content)))
	buf.WriteString("stream\n")
	buf.WriteString(content)
	buf.WriteString("\nendstream\n")
	buf.WriteString("endobj\n\n")

	// -------------------------------------------------------------------------
	// Object 5: AcroForm (Interactive Form)
	// -------------------------------------------------------------------------
	// SigFlags 3 = SignaturesExist (1) + AppendOnly (2)
	// This tells PDF readers that signatures are present and the document
	// should be updated incrementally to preserve signatures.
	objectOffsets[5] = buf.Len()
	buf.WriteString("5 0 obj\n")
	buf.WriteString("<< /Type /AcroForm\n")
	buf.WriteString("   /SigFlags 3\n")
	buf.WriteString("   /Fields [6 0 R]\n")
	buf.WriteString(">>\n")
	buf.WriteString("endobj\n\n")

	// -------------------------------------------------------------------------
	// Object 6: Signature Field Widget
	// -------------------------------------------------------------------------
	// This is the form field that holds the signature.
	// /FT /Sig = Field Type is Signature
	// /V 7 0 R = Value is the signature dictionary
	// /Rect [0 0 0 0] = Invisible signature (no visual appearance)
	objectOffsets[6] = buf.Len()
	buf.WriteString("6 0 obj\n")
	buf.WriteString("<< /Type /Annot\n")
	buf.WriteString("   /Subtype /Widget\n")
	buf.WriteString("   /FT /Sig\n")
	buf.WriteString("   /T (Signature1)\n")
	buf.WriteString("   /V 7 0 R\n")
	buf.WriteString("   /F 132\n")          // Flags: Print + Locked
	buf.WriteString("   /Rect [0 0 0 0]\n") // Invisible
	buf.WriteString("   /P 3 0 R\n")        // Parent page
	buf.WriteString(">>\n")
	buf.WriteString("endobj\n\n")

	// -------------------------------------------------------------------------
	// Object 7: Signature Dictionary
	// -------------------------------------------------------------------------
	// This is the core of the digital signature. It contains:
	//
	// /Type /Sig        - This is a signature dictionary
	// /Filter           - The signature handler (Adobe.PPKLite for standard sigs)
	// /SubFilter        - The signature format (ETSI.CAdES.detached for CAdES-B)
	// /ByteRange        - Which bytes are signed [start1 len1 start2 len2]
	// /Contents         - The actual CAdES signature in hex
	// /M                - Signing time
	// /Reason           - Why the document was signed
	//
	objectOffsets[7] = buf.Len()
	buf.WriteString("7 0 obj\n")
	buf.WriteString("<< /Type /Sig\n")
	buf.WriteString("   /Filter /Adobe.PPKLite\n")
	buf.WriteString(fmt.Sprintf("   /SubFilter %s\n", subFilter))
	buf.WriteString("   /ByteRange ")
	buf.WriteString(byteRangePlaceholder)
	buf.WriteString("\n")
	buf.WriteString("   /Contents <")
	buf.WriteString(strings.Repeat("0", signaturePlaceholderSize))
	buf.WriteString(">\n")
	buf.WriteString("   /M (D:" + time.Now().UTC().Format("20060102150405") + "Z)\n")
	buf.WriteString("   /Reason (Document digitally signed)\n")
	buf.WriteString(">>\n")
	buf.WriteString("endobj\n\n")

	// -------------------------------------------------------------------------
	// Cross-Reference Table
	// -------------------------------------------------------------------------
	// The xref table tells PDF readers where each object is located.
	xrefOffset := buf.Len()
	buf.WriteString("xref\n")
	buf.WriteString("0 8\n")
	buf.WriteString("0000000000 65535 f \n") // Object 0 is always free
	for i := 1; i <= 7; i++ {
		buf.WriteString(fmt.Sprintf("%010d 00000 n \n", objectOffsets[i]))
	}

	// -------------------------------------------------------------------------
	// Trailer
	// -------------------------------------------------------------------------
	buf.WriteString("trailer\n")
	buf.WriteString("<< /Size 8 /Root 1 0 R >>\n")
	buf.WriteString("startxref\n")
	buf.WriteString(fmt.Sprintf("%d\n", xrefOffset))
	buf.WriteString("%%EOF\n")

	return buf.Bytes()
}

// findPlaceholders locates the ByteRange and Contents placeholders in the PDF.
// Returns:
//   - byteRangeOffset: where to write the ByteRange values
//   - contentsStart: position of '<' in /Contents <...>
//   - contentsEnd: position after '>' in /Contents <...>
func findPlaceholders(pdf []byte) (byteRangeOffset, contentsStart, contentsEnd int) {
	// Find ByteRange placeholder
	marker := []byte("/ByteRange " + byteRangePlaceholder)
	idx := bytes.Index(pdf, marker)
	if idx == -1 {
		panic("ByteRange placeholder not found")
	}
	byteRangeOffset = idx + len("/ByteRange ")

	// Find Contents placeholder (hex string of zeros)
	contentsMarker := []byte("/Contents <" + strings.Repeat("0", 32))
	idx = bytes.Index(pdf, contentsMarker)
	if idx == -1 {
		panic("Contents placeholder not found")
	}
	contentsStart = idx + len("/Contents ")
	contentsEnd = contentsStart + 1 + signaturePlaceholderSize + 1 // < + hex + >

	return
}

// writeByteRange writes the actual ByteRange values into the PDF.
func writeByteRange(pdf []byte, offset int, br [4]int) {
	// Format with exact length to match placeholder
	s := fmt.Sprintf("[%d %010d %010d %010d]", br[0], br[1], br[2], br[3])
	copy(pdf[offset:], []byte(s))
}
