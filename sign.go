// =============================================================================
// PDF Digital Signature Tutorial - Part 2: Signing Any Existing PDF
// =============================================================================
//
// This program demonstrates how to sign an EXISTING PDF that doesn't have
// a signature field. It uses PDF "incremental updates" to add signature
// infrastructure without modifying the original content.
//
// Run with: ./build/pdfsign input.pdf [output.pdf] (after make build)
//        or: go run sign.go pkcs7.go cades.go input.pdf [output.pdf]
//
// Options:
//   -subfilter string   Signature type: 'pkcs7' or 'cades' (default: cades)
//
// The output can be verified with: pdfsig -nocert output.pdf
//
// =============================================================================
// HOW THIS DIFFERS FROM demo.go
// =============================================================================
//
// demo.go creates a PDF from scratch with signature placeholders built-in.
// This is how PDF authoring software prepares documents for signing.
//
// sign.go (this file) takes an existing PDF and adds signature infrastructure using
// "incremental updates". This is how signing tools work - they don't modify
// the original PDF content, they APPEND new objects to it.
//
// =============================================================================
// KEY CONCEPT: PDF Incremental Updates
// =============================================================================
//
// PDFs support "incremental updates" - you can append changes to a PDF without
// rewriting the entire file. This is crucial for signatures because:
//
//   1. The original content remains byte-for-byte identical
//   2. Multiple signatures can be added sequentially
//   3. Each signature covers all previous content
//
// An incremental update appends:
//   - New/modified objects
//   - A new cross-reference (xref) section
//   - A new trailer with /Prev pointing to the old xref
//
// Structure of an incrementally updated PDF:
//
//   +---------------------------+
//   | Original PDF content      |
//   | Original xref             |
//   | Original trailer          |
//   | %%EOF                     |
//   +---------------------------+  <-- Original file ends here
//   | New objects               |  <-- Incremental update starts
//   | New xref (partial)        |
//   | New trailer (/Prev=old)   |
//   | %%EOF                     |
//   +---------------------------+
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
	"regexp"
	"strconv"
	"strings"
	"time"
)

// =============================================================================
// MAIN
// =============================================================================

func main() {
	// -------------------------------------------------------------------------
	// Parse command line arguments
	// -------------------------------------------------------------------------
	subfilter := flag.String("subfilter", "cades", "Signature type: 'pkcs7' or 'cades' (default: cades)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "PDF Signing Tool - Sign any PDF using incremental updates\n\n")
		fmt.Fprintf(os.Stderr, "Usage: %s [options] <input.pdf> [output.pdf]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "This tool adds a digital signature to any PDF file,\n")
		fmt.Fprintf(os.Stderr, "even if it doesn't have a pre-existing signature field.\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}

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

	inputFile := flag.Arg(0)
	outputFile := "signed_" + inputFile
	if flag.NArg() > 1 {
		outputFile = flag.Arg(1)
	}

	fmt.Println("=== PDF Signing Tool (Incremental Update) ===")
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 1: Read and parse the input PDF
	// -------------------------------------------------------------------------
	fmt.Printf("Step 1: Reading %s...\n", inputFile)
	pdfData, err := os.ReadFile(inputFile)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	doc, err := parsePDF(pdfData)
	if err != nil {
		fmt.Printf("Error parsing PDF: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("         PDF version: %s\n", doc.Version)
	fmt.Printf("         Objects: %d\n", doc.ObjectCount)
	fmt.Printf("         Root: %s\n", doc.RootRef)
	fmt.Printf("         Pages: %s\n", doc.PagesRef)
	fmt.Printf("         Size: %d bytes\n", len(pdfData))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 2: Generate signing certificate
	// -------------------------------------------------------------------------
	fmt.Println("Step 2: Generating signing certificate...")
	privateKey, certificate := generateCertificate()
	fmt.Printf("         Certificate: %s\n", certificate.Subject.CommonName)
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 3: Create incremental update with signature placeholder
	// -------------------------------------------------------------------------
	fmt.Println("Step 3: Adding signature via incremental update...")
	pdfWithSig, byteRangeOffset, contentsStart, contentsEnd := createIncrementalUpdate(doc, useCAdES)
	fmt.Printf("         Added signature dictionary and field\n")
	fmt.Printf("         Updated Catalog with AcroForm\n")
	fmt.Printf("         New PDF size: %d bytes\n", len(pdfWithSig))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 4: Calculate ByteRange
	// -------------------------------------------------------------------------
	fmt.Println("Step 4: Calculating ByteRange...")
	byteRange := [4]int{
		0,
		contentsStart,
		contentsEnd,
		len(pdfWithSig) - contentsEnd,
	}
	fmt.Printf("         ByteRange: [%d %d %d %d]\n",
		byteRange[0], byteRange[1], byteRange[2], byteRange[3])
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 5: Update ByteRange in PDF
	// -------------------------------------------------------------------------
	fmt.Println("Step 5: Writing ByteRange values...")
	writeByteRange(pdfWithSig, byteRangeOffset, byteRange)
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 6: Extract and hash signed portions
	// -------------------------------------------------------------------------
	fmt.Println("Step 6: Extracting bytes to sign...")
	// Use 3-index slice to prevent append from corrupting our buffer
	part1 := pdfWithSig[byteRange[0] : byteRange[0]+byteRange[1] : byteRange[0]+byteRange[1]]
	part2 := pdfWithSig[byteRange[2] : byteRange[2]+byteRange[3]]
	dataToSign := append(part1, part2...)
	fmt.Printf("         Signing %d bytes\n", len(dataToSign))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 7: Create signature
	// -------------------------------------------------------------------------
	var signature []byte
	if useCAdES {
		fmt.Println("Step 7: Creating CAdES signature...")
		signature = createCAdESSignature(dataToSign, privateKey, []*x509.Certificate{certificate})
	} else {
		fmt.Println("Step 7: Creating PKCS#7 signature...")
		signature = createPKCS7Signature(dataToSign, privateKey, []*x509.Certificate{certificate})
	}
	fmt.Printf("         Signature: %d bytes\n", len(signature))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 8: Insert signature into PDF
	// -------------------------------------------------------------------------
	fmt.Println("Step 8: Inserting signature...")
	signatureHex := strings.ToUpper(hex.EncodeToString(signature))
	paddedSig := signatureHex + strings.Repeat("0", signaturePlaceholderSize-len(signatureHex))
	copy(pdfWithSig[contentsStart+1:], []byte(paddedSig))
	fmt.Println()

	// -------------------------------------------------------------------------
	// STEP 9: Write output file
	// -------------------------------------------------------------------------
	fmt.Printf("Step 9: Writing %s...\n", outputFile)
	err = os.WriteFile(outputFile, pdfWithSig, 0644)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("         Final size: %d bytes\n", len(pdfWithSig))
	fmt.Println()

	fmt.Println("=== Done! ===")
	fmt.Println()
	fmt.Printf("Verify with: pdfsig -nocert %s\n", outputFile)
}

// =============================================================================
// PART A: PDF PARSING
// =============================================================================
//
// To create an incremental update, we need to understand the existing PDF:
//   - Where is the last xref table? (so we can point /Prev to it)
//   - How many objects exist? (so we know what numbers to use for new objects)
//   - What is the Root (Catalog) reference? (so our trailer points to it)
//   - What is the Pages reference? (so our updated Catalog can reference it)
//
// =============================================================================

type pdfDocument struct {
	Data          []byte // Original PDF bytes
	Version       string // PDF version (e.g., "1.7")
	LastXRefPos   int    // Byte offset of last xref table
	ObjectCount   int    // Number of objects (/Size in trailer)
	RootRef       string // Reference to Catalog (e.g., "1 0 R")
	PagesRef      string // Reference to Pages (e.g., "2 0 R")
	RootObjectNum int    // Object number of Catalog (e.g., 1)
}

func parsePDF(data []byte) (*pdfDocument, error) {
	doc := &pdfDocument{Data: data}

	// Verify PDF header
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return nil, fmt.Errorf("not a valid PDF file")
	}
	doc.Version = string(data[5:8])

	// Find the last "startxref" to locate the xref table
	// PDF files end with: startxref\n<offset>\n%%EOF
	startxrefRE := regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF`)
	matches := startxrefRE.FindAllSubmatch(data, -1)
	if len(matches) == 0 {
		return nil, fmt.Errorf("could not find startxref")
	}
	doc.LastXRefPos, _ = strconv.Atoi(string(matches[len(matches)-1][1]))

	// Find trailer dictionary to get /Size and /Root
	// Trailer format: trailer\n<< /Size N /Root X Y R ... >>
	trailerRE := regexp.MustCompile(`trailer\s*<<([^>]+)>>`)
	trailerMatches := trailerRE.FindAllSubmatch(data, -1)
	if len(trailerMatches) == 0 {
		return nil, fmt.Errorf("could not find trailer")
	}
	trailerDict := string(trailerMatches[len(trailerMatches)-1][1])

	// Extract /Size (number of objects)
	sizeRE := regexp.MustCompile(`/Size\s+(\d+)`)
	if m := sizeRE.FindStringSubmatch(trailerDict); m != nil {
		doc.ObjectCount, _ = strconv.Atoi(m[1])
	}

	// Extract /Root reference
	rootRE := regexp.MustCompile(`/Root\s+(\d+\s+\d+\s+R)`)
	if m := rootRE.FindStringSubmatch(trailerDict); m != nil {
		doc.RootRef = m[1]
		fmt.Sscanf(m[1], "%d", &doc.RootObjectNum)
	}

	// Find the Catalog object to extract /Pages reference
	// We need this to create an updated Catalog with AcroForm
	catalogRE := regexp.MustCompile(fmt.Sprintf(`%d\s+0\s+obj\s*<<([^>]+)>>`, doc.RootObjectNum))
	if m := catalogRE.FindSubmatch(data); m != nil {
		catalogDict := string(m[1])
		pagesRE := regexp.MustCompile(`/Pages\s+(\d+\s+\d+\s+R)`)
		if pm := pagesRE.FindStringSubmatch(catalogDict); pm != nil {
			doc.PagesRef = pm[1]
		}
	}

	return doc, nil
}

// =============================================================================
// PART B: INCREMENTAL UPDATE
// =============================================================================
//
// To add a signature to an existing PDF, we append:
//
//   1. Signature Dictionary - Contains /ByteRange and /Contents placeholder
//   2. Signature Field Widget - The form field that references the signature
//   3. Updated Catalog - Points to Pages AND new AcroForm with signature field
//   4. Incremental xref - Lists positions of new/modified objects
//   5. New trailer - Points to old xref via /Prev
//
// Key insight: We UPDATE the Catalog object (same object number) to add
// AcroForm. In incremental updates, a new version of an object replaces
// the old one - PDF readers use the latest xref to find objects.
//
// =============================================================================

func createIncrementalUpdate(doc *pdfDocument, useCAdES bool) ([]byte, int, int, int) {
	var buf bytes.Buffer

	// Start with the original PDF
	buf.Write(doc.Data)

	// Ensure we start on a new line
	if doc.Data[len(doc.Data)-1] != '\n' {
		buf.WriteByte('\n')
	}

	// Assign object numbers for new objects
	// We add 2 new objects: signature dict and signature field
	sigDictObjNum := doc.ObjectCount      // e.g., object 5
	sigFieldObjNum := doc.ObjectCount + 1 // e.g., object 6
	newObjectCount := doc.ObjectCount + 2

	// Track byte offsets of new objects
	offsets := make(map[int]int)

	// Determine SubFilter based on signature type
	subFilter := "/ETSI.CAdES.detached"
	if !useCAdES {
		subFilter = "/adbe.pkcs7.detached"
	}

	// -------------------------------------------------------------------------
	// New Object: Signature Dictionary
	// -------------------------------------------------------------------------
	// This contains the actual signature data.
	//
	// /Type /Sig           - This is a signature
	// /Filter              - Signature handler
	// /SubFilter           - Signature format (CAdES or PKCS#7 detached)
	// /ByteRange           - Which bytes are signed (placeholder for now)
	// /Contents            - The signature (placeholder for now)
	// /Reason              - Why the document was signed
	// /M                   - Signing time
	//
	offsets[sigDictObjNum] = buf.Len()
	buf.WriteString(fmt.Sprintf("%d 0 obj\n", sigDictObjNum))
	buf.WriteString("<< /Type /Sig\n")
	buf.WriteString("   /Filter /Adobe.PPKLite\n")
	buf.WriteString(fmt.Sprintf("   /SubFilter %s\n", subFilter))
	buf.WriteString("   /ByteRange ")
	byteRangeOffset := buf.Len()
	buf.WriteString("[0 0000000000 0000000000 0000000000]\n")
	buf.WriteString("   /Contents <")
	contentsStart := buf.Len() - 1 // Position of '<'
	buf.WriteString(strings.Repeat("0", signaturePlaceholderSize))
	buf.WriteString(">\n")
	contentsEnd := buf.Len() - 1 // Position after '>'
	buf.WriteString("   /Reason (Digitally signed)\n")
	buf.WriteString(fmt.Sprintf("   /M (D:%sZ)\n", time.Now().UTC().Format("20060102150405")))
	buf.WriteString(">>\nendobj\n\n")

	// -------------------------------------------------------------------------
	// New Object: Signature Field Widget
	// -------------------------------------------------------------------------
	// This is the form field that holds the signature reference.
	//
	// /Type /Annot         - This is an annotation
	// /Subtype /Widget     - Specifically a widget (form field)
	// /FT /Sig             - Field type is signature
	// /V                   - Value points to signature dictionary
	// /T                   - Field name
	// /F 132               - Flags: Print (4) + Locked (128)
	// /Rect                - Position (invisible: 0,0,0,0)
	//
	offsets[sigFieldObjNum] = buf.Len()
	buf.WriteString(fmt.Sprintf("%d 0 obj\n", sigFieldObjNum))
	buf.WriteString("<< /Type /Annot\n")
	buf.WriteString("   /Subtype /Widget\n")
	buf.WriteString("   /FT /Sig\n")
	buf.WriteString(fmt.Sprintf("   /V %d 0 R\n", sigDictObjNum))
	buf.WriteString("   /T (Signature1)\n")
	buf.WriteString("   /F 132\n")
	buf.WriteString("   /Rect [0 0 0 0]\n")
	buf.WriteString(">>\nendobj\n\n")

	// -------------------------------------------------------------------------
	// Updated Object: Catalog (same object number as original)
	// -------------------------------------------------------------------------
	// We create a new version of the Catalog that includes AcroForm.
	// In incremental updates, this replaces the original Catalog.
	//
	// /AcroForm is REQUIRED for PDF readers to recognize the signature.
	// /SigFlags 3 = SignaturesExist (1) + AppendOnly (2)
	//
	offsets[doc.RootObjectNum] = buf.Len()
	buf.WriteString(fmt.Sprintf("%d 0 obj\n", doc.RootObjectNum))
	buf.WriteString("<< /Type /Catalog\n")
	buf.WriteString(fmt.Sprintf("   /Pages %s\n", doc.PagesRef))
	buf.WriteString(fmt.Sprintf("   /AcroForm << /Fields [%d 0 R] /SigFlags 3 >>\n", sigFieldObjNum))
	buf.WriteString(">>\nendobj\n\n")

	// -------------------------------------------------------------------------
	// Incremental Cross-Reference Table
	// -------------------------------------------------------------------------
	// The xref lists where objects are located. In an incremental update,
	// we only list NEW or MODIFIED objects.
	//
	// Format: Each subsection starts with "firstObjNum count"
	// Each entry is "offset generation status" (10-digit offset, 5-digit gen)
	//
	// We have two non-contiguous sections:
	//   - Updated Catalog (object 1, typically)
	//   - New signature objects (objects 5 and 6, typically)
	//
	xrefOffset := buf.Len()
	buf.WriteString("xref\n")

	// Section 1: Updated Catalog
	buf.WriteString(fmt.Sprintf("%d 1\n", doc.RootObjectNum))
	buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[doc.RootObjectNum]))

	// Section 2: New signature objects
	buf.WriteString(fmt.Sprintf("%d 2\n", sigDictObjNum))
	buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[sigDictObjNum]))
	buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[sigFieldObjNum]))

	// -------------------------------------------------------------------------
	// New Trailer
	// -------------------------------------------------------------------------
	// The trailer contains:
	//   /Size  - Total number of objects (including new ones)
	//   /Root  - Reference to Catalog (unchanged)
	//   /Prev  - Byte offset of PREVIOUS xref (links the chain)
	//
	// /Prev is what makes this an incremental update - it tells PDF readers
	// where to find the previous xref table.
	//
	buf.WriteString("trailer\n")
	buf.WriteString(fmt.Sprintf("<< /Size %d /Root %s /Prev %d >>\n",
		newObjectCount, doc.RootRef, doc.LastXRefPos))
	buf.WriteString(fmt.Sprintf("startxref\n%d\n%%%%EOF\n", xrefOffset))

	return buf.Bytes(), byteRangeOffset, contentsStart, contentsEnd
}

// writeByteRange writes the actual ByteRange values into the PDF.
func writeByteRange(pdf []byte, offset int, br [4]int) {
	s := fmt.Sprintf("[%d %010d %010d %010d]", br[0], br[1], br[2], br[3])
	copy(pdf[offset:], []byte(s))
}

// =============================================================================
// PART C: CERTIFICATE GENERATION
// =============================================================================

func generateCertificate() (*rsa.PrivateKey, *x509.Certificate) {
	privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	serialNumber, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "PDF Signer",
			Organization: []string{"Test"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}

	certDER, _ := x509.CreateCertificate(rand.Reader, &template, &template,
		&privateKey.PublicKey, privateKey)
	certificate, _ := x509.ParseCertificate(certDER)

	return privateKey, certificate
}
