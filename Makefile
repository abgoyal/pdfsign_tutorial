# =============================================================================
# PDF Signing Tools - Makefile
# =============================================================================

# Binary names
DEMO_BIN = pdfsign-demo
SIGN_BIN = pdfsign
CERT_BIN = pdfsign-cert

# Directories
BUILD_DIR = build
WORK_DIR = workdir

# Go build flags for smaller binaries (-s: omit symbol table, -w: omit DWARF)
LDFLAGS = -ldflags="-s -w"

# Certificate settings
CA_DAYS = 3650
SIGNER_DAYS = 365
P12_PASS = changeit

.PHONY: all build build-all build-linux build-darwin build-windows \
        test clean clean-test install size tidy vet fmt fmt-write help

# Default target
all: build

# Shared source files
SHARED_SRC = pkcs7.go cades.go

# Build all binaries (real file targets)
$(BUILD_DIR)/$(DEMO_BIN): demo.go $(SHARED_SRC)
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $@ demo.go $(SHARED_SRC)

$(BUILD_DIR)/$(SIGN_BIN): sign.go $(SHARED_SRC)
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $@ sign.go $(SHARED_SRC)

$(BUILD_DIR)/$(CERT_BIN): signcert.go $(SHARED_SRC)
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $@ signcert.go $(SHARED_SRC)

build: $(BUILD_DIR)/$(DEMO_BIN) $(BUILD_DIR)/$(SIGN_BIN) $(BUILD_DIR)/$(CERT_BIN)

# Build for all platforms
build-all: build-linux build-darwin build-windows

build-linux:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(DEMO_BIN)-linux-amd64 demo.go $(SHARED_SRC)
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(SIGN_BIN)-linux-amd64 sign.go $(SHARED_SRC)
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(CERT_BIN)-linux-amd64 signcert.go $(SHARED_SRC)
	GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(DEMO_BIN)-linux-arm64 demo.go $(SHARED_SRC)
	GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(SIGN_BIN)-linux-arm64 sign.go $(SHARED_SRC)
	GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(CERT_BIN)-linux-arm64 signcert.go $(SHARED_SRC)

build-darwin:
	@mkdir -p $(BUILD_DIR)
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(DEMO_BIN)-darwin-amd64 demo.go $(SHARED_SRC)
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(SIGN_BIN)-darwin-amd64 sign.go $(SHARED_SRC)
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(CERT_BIN)-darwin-amd64 signcert.go $(SHARED_SRC)
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(DEMO_BIN)-darwin-arm64 demo.go $(SHARED_SRC)
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(SIGN_BIN)-darwin-arm64 sign.go $(SHARED_SRC)
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(CERT_BIN)-darwin-arm64 signcert.go $(SHARED_SRC)

build-windows:
	@mkdir -p $(BUILD_DIR)
	GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(DEMO_BIN)-windows-amd64.exe demo.go $(SHARED_SRC)
	GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(SIGN_BIN)-windows-amd64.exe sign.go $(SHARED_SRC)
	GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(CERT_BIN)-windows-amd64.exe signcert.go $(SHARED_SRC)

# Run walkthrough tests
test: clean-test
	./walkthrough.sh

# Generate CA and signer certificates (real file target)
$(WORK_DIR)/signer.p12:
	@mkdir -p $(WORK_DIR)
	@echo "Generating CA key..."
	@openssl genrsa -out $(WORK_DIR)/ca-key.pem 4096 2>/dev/null
	@echo "Generating CA certificate..."
	@openssl req -new -x509 -days $(CA_DAYS) -key $(WORK_DIR)/ca-key.pem \
		-out $(WORK_DIR)/ca-cert.pem -subj "/CN=Test CA/O=Test/C=US" 2>/dev/null
	@echo "Generating signer key..."
	@openssl genrsa -out $(WORK_DIR)/signer-key.pem 2048 2>/dev/null
	@echo "Generating signer certificate..."
	@openssl req -new -key $(WORK_DIR)/signer-key.pem -out $(WORK_DIR)/signer.csr \
		-subj "/CN=Document Signer/O=Test/C=US" 2>/dev/null
	@openssl x509 -req -days $(SIGNER_DAYS) -in $(WORK_DIR)/signer.csr \
		-CA $(WORK_DIR)/ca-cert.pem -CAkey $(WORK_DIR)/ca-key.pem \
		-CAcreateserial -out $(WORK_DIR)/signer-cert.pem 2>/dev/null
	@echo "Generating PKCS#12 bundle..."
	@openssl pkcs12 -export -legacy -out $@ \
		-inkey $(WORK_DIR)/signer-key.pem -in $(WORK_DIR)/signer-cert.pem \
		-certfile $(WORK_DIR)/ca-cert.pem -passout pass:$(P12_PASS) 2>/dev/null
	@rm -f $(WORK_DIR)/signer.csr $(WORK_DIR)/ca-cert.srl
	@echo "Done. Certificates in $(WORK_DIR)/"

certs: $(WORK_DIR)/signer.p12

# Create NSS database and import CA certificate (real file target)
$(WORK_DIR)/nssdb/cert9.db: $(WORK_DIR)/signer.p12
	@mkdir -p $(WORK_DIR)/nssdb
	@certutil -d sql:$(WORK_DIR)/nssdb -N --empty-password 2>/dev/null || true
	@certutil -d sql:$(WORK_DIR)/nssdb -A -t "CT,C,C" -n "Test CA" \
		-i $(WORK_DIR)/ca-cert.pem 2>/dev/null
	@echo "NSS database created at $(WORK_DIR)/nssdb/"
	@echo "CA certificate imported as trusted"
	@echo ""
	@echo "Verify with trust: pdfsig -nssdir sql:$(WORK_DIR)/nssdb <signed.pdf>"

nssdb: $(WORK_DIR)/nssdb/cert9.db

# Clean test artifacts
clean-test:
	@rm -rf $(WORK_DIR)

# Clean everything
clean:
	@rm -rf $(BUILD_DIR) $(WORK_DIR)

# Install to GOPATH/bin
install: build
	@cp $(BUILD_DIR)/$(DEMO_BIN) $(GOPATH)/bin/ 2>/dev/null || cp $(BUILD_DIR)/$(DEMO_BIN) ~/go/bin/
	@cp $(BUILD_DIR)/$(SIGN_BIN) $(GOPATH)/bin/ 2>/dev/null || cp $(BUILD_DIR)/$(SIGN_BIN) ~/go/bin/
	@cp $(BUILD_DIR)/$(CERT_BIN) $(GOPATH)/bin/ 2>/dev/null || cp $(BUILD_DIR)/$(CERT_BIN) ~/go/bin/

# Show binary sizes
size: build
	@echo "Binary sizes:"
	@ls -lh $(BUILD_DIR)/

# Update/tidy dependencies
tidy:
	go mod tidy

# Run go vet on each binary's source files
vet:
	go vet demo.go $(SHARED_SRC)
	go vet sign.go $(SHARED_SRC)
	go vet signcert.go $(SHARED_SRC)

# Run go fmt (check mode - exits non-zero if files need formatting)
fmt:
	@test -z "$$(gofmt -l .)" || (echo "Files need formatting:"; gofmt -l .; exit 1)

# Run go fmt (write mode - formats files in place)
fmt-write:
	gofmt -w .

# Help
help:
	@echo "PDF Signing Tools"
	@echo ""
	@echo "Build:"
	@echo "  make build       - Build binaries"
	@echo "  make build-all   - Build for all platforms"
	@echo "  make install     - Install to GOPATH/bin"
	@echo "  make size        - Show binary sizes"
	@echo ""
	@echo "Test:"
	@echo "  make test        - Run walkthrough tests"
	@echo "  make certs       - Generate CA and signer certificates"
	@echo "  make nssdb       - Create NSS database with trusted CA"
	@echo ""
	@echo "Lint:"
	@echo "  make tidy        - Run go mod tidy"
	@echo "  make vet         - Run go vet"
	@echo "  make fmt         - Check formatting (fails if unformatted)"
	@echo "  make fmt-write   - Format all Go files"
	@echo ""
	@echo "Clean:"
	@echo "  make clean       - Remove build/ and workdir/"
	@echo "  make clean-test  - Remove workdir/ only"
