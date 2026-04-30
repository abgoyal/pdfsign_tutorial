// =============================================================================
// PDF Signing with External Certificate
// =============================================================================
//
// This program signs a PDF using a certificate loaded from files,
// rather than generating a self-signed certificate.
//
// Usage (after make build):
//   ./build/pdfsign-cert -cert cert.pem -key key.pem input.pdf [output.pdf]
//   ./build/pdfsign-cert -p12 signer.p12 -password changeit input.pdf [output.pdf]
//   ./build/pdfsign-cert -subfilter pkcs7 -p12 signer.p12 -password changeit input.pdf
//
// Or with go run:
//   go run signcert.go pkcs7.go cades.go -cert cert.pem -key key.pem input.pdf [output.pdf]
//   go run signcert.go pkcs7.go cades.go -p12 signer.p12 -password changeit input.pdf [output.pdf]
//
// Options:
//   -subfilter string   Signature type: 'pkcs7' or 'cades' (default: cades)
//
// Create test certificates with:
//   # Create CA
//   openssl genrsa -out ca-key.pem 4096
//   openssl req -new -x509 -days 3650 -key ca-key.pem -out ca-cert.pem \
//       -subj "/CN=Test CA/O=Test Organization"
//
//   # Create signer certificate
//   openssl genrsa -out signer-key.pem 2048
//   openssl req -new -key signer-key.pem -out signer.csr \
//       -subj "/CN=Document Signer/O=Test Organization"
//   openssl x509 -req -days 365 -in signer.csr -CA ca-cert.pem -CAkey ca-key.pem \
//       -CAcreateserial -out signer-cert.pem
//
//   # Or create PKCS#12 bundle
//   openssl pkcs12 -export -out signer.p12 -inkey signer-key.pem \
//       -in signer-cert.pem -certfile ca-cert.pem -passout pass:changeit
//
// =============================================================================

package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/pkcs12"
)

// =============================================================================
// MAIN
// =============================================================================

func main() {
	// Parse command line flags
	certFile := flag.String("cert", "", "Path to certificate PEM file")
	keyFile := flag.String("key", "", "Path to private key PEM file")
	p12File := flag.String("p12", "", "Path to PKCS#12 (.p12/.pfx) file")
	password := flag.String("password", "", "Password for PKCS#12 file")
	chainFile := flag.String("chain", "", "Path to CA certificate chain PEM file (optional)")
	subfilter := flag.String("subfilter", "cades", "Signature type: 'pkcs7' or 'cades' (default: cades)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options] <input.pdf> [output.pdf]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  %s -cert cert.pem -key key.pem document.pdf\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -p12 signer.p12 -password secret document.pdf signed.pdf\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -cert cert.pem -key key.pem -chain ca-cert.pem document.pdf\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -subfilter pkcs7 -p12 signer.p12 -password secret document.pdf\n", os.Args[0])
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

	// Load certificate and private key
	var privateKey *rsa.PrivateKey
	var certificate *x509.Certificate
	var chainCerts []*x509.Certificate

	if *p12File != "" {
		// Load from PKCS#12
		fmt.Printf("Loading certificate from PKCS#12: %s\n", *p12File)
		privateKey, certificate, chainCerts = loadFromPKCS12(*p12File, *password)
	} else if *certFile != "" && *keyFile != "" {
		// Load from PEM files
		fmt.Printf("Loading certificate from: %s\n", *certFile)
		fmt.Printf("Loading private key from: %s\n", *keyFile)
		privateKey, certificate = loadFromPEM(*certFile, *keyFile)
	} else {
		fmt.Fprintf(os.Stderr, "Error: Must specify either -p12 or both -cert and -key\n")
		flag.Usage()
		os.Exit(1)
	}

	// Load optional certificate chain
	if *chainFile != "" {
		fmt.Printf("Loading certificate chain from: %s\n", *chainFile)
		chainCerts = append(chainCerts, loadCertificateChain(*chainFile)...)
	}

	fmt.Printf("Certificate Subject: %s\n", certificate.Subject.CommonName)
	fmt.Printf("Certificate Issuer: %s\n", certificate.Issuer.CommonName)
	fmt.Printf("Valid: %s to %s\n", certificate.NotBefore.Format("2006-01-02"), certificate.NotAfter.Format("2006-01-02"))
	if len(chainCerts) > 0 {
		fmt.Printf("Chain certificates: %d\n", len(chainCerts))
	}
	fmt.Println()

	// Read input PDF
	fmt.Printf("Reading: %s\n", inputFile)
	pdfData, err := os.ReadFile(inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading PDF: %v\n", err)
		os.Exit(1)
	}

	// Parse PDF
	doc, err := parsePDF(pdfData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing PDF: %v\n", err)
		os.Exit(1)
	}

	// Create incremental update with signature
	pdfWithSig, byteRangeOffset, contentsStart, contentsEnd := createIncrementalUpdate(doc, useCAdES)

	// Calculate and write ByteRange
	byteRange := [4]int{0, contentsStart, contentsEnd, len(pdfWithSig) - contentsEnd}
	writeByteRange(pdfWithSig, byteRangeOffset, byteRange)

	// Extract data to sign
	part1 := pdfWithSig[byteRange[0] : byteRange[0]+byteRange[1] : byteRange[0]+byteRange[1]]
	part2 := pdfWithSig[byteRange[2] : byteRange[2]+byteRange[3]]
	dataToSign := append(part1, part2...)

	// Create signature (with certificate chain)
	allCerts := append([]*x509.Certificate{certificate}, chainCerts...)
	var signature []byte
	if useCAdES {
		signature = createCAdESSignature(dataToSign, privateKey, allCerts)
	} else {
		signature = createPKCS7Signature(dataToSign, privateKey, allCerts)
	}

	// Insert signature
	signatureHex := strings.ToUpper(hex.EncodeToString(signature))
	paddedSig := signatureHex + strings.Repeat("0", signaturePlaceholderSize-len(signatureHex))
	copy(pdfWithSig[contentsStart+1:], []byte(paddedSig))

	// Write output
	err = os.WriteFile(outputFile, pdfWithSig, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error writing PDF: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\nSigned PDF written to: %s\n", outputFile)
	fmt.Printf("Verify with: pdfsig -nocert %s\n", outputFile)
}

// =============================================================================
// CERTIFICATE LOADING
// =============================================================================

func loadFromPEM(certPath, keyPath string) (*rsa.PrivateKey, *x509.Certificate) {
	// Load private key
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		panic(fmt.Sprintf("Failed to read private key: %v", err))
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		panic("Failed to decode private key PEM")
	}

	var privateKey *rsa.PrivateKey

	// Try PKCS#8 format first
	if key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		var ok bool
		privateKey, ok = key.(*rsa.PrivateKey)
		if !ok {
			panic("Private key is not RSA")
		}
	} else if key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		// Try PKCS#1 format
		privateKey = key
	} else {
		panic(fmt.Sprintf("Failed to parse private key: %v", err))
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

func loadFromPKCS12(p12Path, password string) (*rsa.PrivateKey, *x509.Certificate, []*x509.Certificate) {
	p12Data, err := os.ReadFile(p12Path)
	if err != nil {
		panic(fmt.Sprintf("Failed to read PKCS#12 file: %v", err))
	}

	// Use ToPEM to handle P12 files with any number of certificates (including chain)
	// pkcs12.Decode() only works with exactly 2 bags (key + cert), so we use ToPEM instead
	pemBlocks, err := pkcs12.ToPEM(p12Data, password)
	if err != nil {
		panic(fmt.Sprintf("Failed to decode PKCS#12: %v", err))
	}

	var privateKey *rsa.PrivateKey
	var certificates []*x509.Certificate

	for _, block := range pemBlocks {
		switch block.Type {
		case "PRIVATE KEY", "RSA PRIVATE KEY":
			// Try PKCS#8 first, then PKCS#1
			if keyInterface, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				var ok bool
				privateKey, ok = keyInterface.(*rsa.PrivateKey)
				if !ok {
					panic("Private key is not RSA")
				}
			} else if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				privateKey = key
			} else {
				panic(fmt.Sprintf("Failed to parse private key: not PKCS#8 or PKCS#1"))
			}
		case "CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				panic(fmt.Sprintf("Failed to parse certificate: %v", err))
			}
			certificates = append(certificates, cert)
		}
	}

	if privateKey == nil {
		panic("No private key found in PKCS#12 file")
	}
	if len(certificates) == 0 {
		panic("No certificate found in PKCS#12 file")
	}

	// First certificate is the signer certificate, rest are chain
	signerCert := certificates[0]
	var caCerts []*x509.Certificate
	if len(certificates) > 1 {
		caCerts = certificates[1:]
	}

	return privateKey, signerCert, caCerts
}

func loadCertificateChain(chainPath string) []*x509.Certificate {
	chainPEM, err := os.ReadFile(chainPath)
	if err != nil {
		panic(fmt.Sprintf("Failed to read chain file: %v", err))
	}

	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(chainPEM)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				panic(fmt.Sprintf("Failed to parse certificate in chain: %v", err))
			}
			certs = append(certs, cert)
		}
		chainPEM = rest
	}

	return certs
}

// =============================================================================
// PDF PARSING (same as sign.go)
// =============================================================================

type pdfDocument struct {
	Data          []byte
	Version       string
	LastXRefPos   int
	ObjectCount   int
	RootRef       string
	PagesRef      string
	RootObjectNum int
}

func parsePDF(data []byte) (*pdfDocument, error) {
	doc := &pdfDocument{Data: data}

	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return nil, fmt.Errorf("not a valid PDF file")
	}
	doc.Version = string(data[5:8])

	startxrefRE := regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF`)
	matches := startxrefRE.FindAllSubmatch(data, -1)
	if len(matches) == 0 {
		return nil, fmt.Errorf("could not find startxref")
	}
	doc.LastXRefPos, _ = strconv.Atoi(string(matches[len(matches)-1][1]))

	trailerRE := regexp.MustCompile(`trailer\s*<<([^>]+)>>`)
	trailerMatches := trailerRE.FindAllSubmatch(data, -1)
	if len(trailerMatches) == 0 {
		return nil, fmt.Errorf("could not find trailer")
	}
	trailerDict := string(trailerMatches[len(trailerMatches)-1][1])

	sizeRE := regexp.MustCompile(`/Size\s+(\d+)`)
	if m := sizeRE.FindStringSubmatch(trailerDict); m != nil {
		doc.ObjectCount, _ = strconv.Atoi(m[1])
	}

	rootRE := regexp.MustCompile(`/Root\s+(\d+\s+\d+\s+R)`)
	if m := rootRE.FindStringSubmatch(trailerDict); m != nil {
		doc.RootRef = m[1]
		fmt.Sscanf(m[1], "%d", &doc.RootObjectNum)
	}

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
// INCREMENTAL UPDATE (same as sign.go)
// =============================================================================

func createIncrementalUpdate(doc *pdfDocument, useCAdES bool) ([]byte, int, int, int) {
	var buf bytes.Buffer
	buf.Write(doc.Data)
	if doc.Data[len(doc.Data)-1] != '\n' {
		buf.WriteByte('\n')
	}

	sigDictObjNum := doc.ObjectCount
	sigFieldObjNum := doc.ObjectCount + 1
	newObjectCount := doc.ObjectCount + 2

	offsets := make(map[int]int)

	// Determine SubFilter based on signature type
	subFilter := "/ETSI.CAdES.detached"
	if !useCAdES {
		subFilter = "/adbe.pkcs7.detached"
	}

	offsets[sigDictObjNum] = buf.Len()
	buf.WriteString(fmt.Sprintf("%d 0 obj\n", sigDictObjNum))
	buf.WriteString("<< /Type /Sig\n")
	buf.WriteString("   /Filter /Adobe.PPKLite\n")
	buf.WriteString(fmt.Sprintf("   /SubFilter %s\n", subFilter))
	buf.WriteString("   /ByteRange ")
	byteRangeOffset := buf.Len()
	buf.WriteString("[0 0000000000 0000000000 0000000000]\n")
	buf.WriteString("   /Contents <")
	contentsStart := buf.Len() - 1
	buf.WriteString(strings.Repeat("0", signaturePlaceholderSize))
	buf.WriteString(">\n")
	contentsEnd := buf.Len() - 1
	buf.WriteString("   /Reason (Digitally signed)\n")
	buf.WriteString(fmt.Sprintf("   /M (D:%sZ)\n", time.Now().UTC().Format("20060102150405")))
	buf.WriteString(">>\nendobj\n\n")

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

	offsets[doc.RootObjectNum] = buf.Len()
	buf.WriteString(fmt.Sprintf("%d 0 obj\n", doc.RootObjectNum))
	buf.WriteString("<< /Type /Catalog\n")
	buf.WriteString(fmt.Sprintf("   /Pages %s\n", doc.PagesRef))
	buf.WriteString(fmt.Sprintf("   /AcroForm << /Fields [%d 0 R] /SigFlags 3 >>\n", sigFieldObjNum))
	buf.WriteString(">>\nendobj\n\n")

	xrefOffset := buf.Len()
	buf.WriteString("xref\n")
	buf.WriteString(fmt.Sprintf("%d 1\n", doc.RootObjectNum))
	buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[doc.RootObjectNum]))
	buf.WriteString(fmt.Sprintf("%d 2\n", sigDictObjNum))
	buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[sigDictObjNum]))
	buf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[sigFieldObjNum]))

	buf.WriteString("trailer\n")
	buf.WriteString(fmt.Sprintf("<< /Size %d /Root %s /Prev %d >>\n",
		newObjectCount, doc.RootRef, doc.LastXRefPos))
	buf.WriteString(fmt.Sprintf("startxref\n%d\n%%%%EOF\n", xrefOffset))

	return buf.Bytes(), byteRangeOffset, contentsStart, contentsEnd
}

func writeByteRange(pdf []byte, offset int, br [4]int) {
	s := fmt.Sprintf("[%d %010d %010d %010d]", br[0], br[1], br[2], br[3])
	copy(pdf[offset:], []byte(s))
}
