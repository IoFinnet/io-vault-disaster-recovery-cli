// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/hd"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/solana"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/xrpl"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ziputils"
	"github.com/decred/dcrd/dcrec/edwards/v2"
)

//go:embed static
var staticFiles embed.FS

const (
	tempDirPrefix   = "vault-recovery-web-"
	exportDirPrefix = "vault-recovery-web-export-"
)

// ServerConfig holds the configuration for the http server
type ServerConfig struct {
	Port int
}

// HDAddressResult represents a derived HD address for the frontend
type HDAddressResult struct {
	Address    string `json:"address"`
	Path       string `json:"path"`
	Algorithm  string `json:"algorithm"`
	Curve      string `json:"curve"`
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey"`
	WIF        string `json:"wif,omitempty"`
}

// RecoveryResult stores the recovery data to be sent to the frontend
type RecoveryResult struct {
	Success         bool              `json:"success"`
	ErrorMessage    string            `json:"errorMessage,omitempty"`
	Address         string            `json:"address,omitempty"`
	EcdsaPrivateKey string            `json:"ecdsaPrivateKey,omitempty"`
	TestnetWIF      string            `json:"testnetWIF,omitempty"`
	MainnetWIF      string            `json:"mainnetWIF,omitempty"`
	EddsaPrivateKey string            `json:"eddsaPrivateKey,omitempty"`
	EddsaPublicKey  string            `json:"eddsaPublicKey,omitempty"`
	XRPLAddress     string            `json:"xrplAddress,omitempty"`
	SolanaAddress   string            `json:"solanaAddress,omitempty"`
	ExportedKsFile  string            `json:"exportedKsFile,omitempty"`
	HDAddresses     []HDAddressResult `json:"hdAddresses,omitempty"`
	HDError         string            `json:"hdError,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

// Server represents the http server for the disaster recovery tool
type Server struct {
	config  ServerConfig
	tempDir string
	// exportDir is never cleaned up on server shutdown, because it stores files the users can download and use later.
	exportDir          string
	server             *http.Server
	listener           net.Listener
	actualPort         int // the port the server actually bound to
	zipExtractedDirsMu sync.Mutex
	zipExtractedDirs   map[string]struct{} // ZIP extraction dirs not yet cleaned up; handlers run concurrently, so guard with zipExtractedDirsMu
}

// NewServer creates a new http server instance
func NewServer(config ServerConfig) (*Server, error) {
	// Create a temporary directory to store uploaded files
	tempDir, err := os.MkdirTemp("", tempDirPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to create temporary directory: %w", err)
	}

	workingDir, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("failed to get current working directory: %w", err)
	}

	return &Server{
		config:           config,
		tempDir:          tempDir,
		exportDir:        workingDir,
		zipExtractedDirs: make(map[string]struct{}),
	}, nil
}

// routes returns the server's handlers. Start wraps them in the origin and security-header
// middleware.
func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()

	// Define static file handler for embedded files
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		data, err := staticFiles.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, "Error reading index.html", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write(data)
	})

	// Handle static assets
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		data, err := staticFiles.ReadFile(path)
		if err != nil {
			http.Error(w, "File not found", http.StatusNotFound)
			return
		}

		// Set the content type based on file extension
		ext := filepath.Ext(path)
		contentType := "application/octet-stream"
		switch ext {
		case ".css":
			contentType = "text/css"
		case ".js":
			contentType = "application/javascript"
		case ".png":
			contentType = "image/png"
		case ".jpg", ".jpeg":
			contentType = "image/jpeg"
		case ".svg":
			contentType = "image/svg+xml"
		}
		w.Header().Set("Content-Type", contentType)
		w.Write(data)
	})

	// API endpoint for vault recovery
	mux.HandleFunc("POST /api/recover", s.handleRecovery)

	// API endpoint for listing vaults
	mux.HandleFunc("POST /api/list-vaults", s.handleListVaults)

	// API endpoint to list files in a ZIP archive
	mux.HandleFunc("POST /api/list-zip-files", s.handleListZipFiles)

	return mux
}

// Start starts the http server
func (s *Server) Start() (string, error) {
	mux := s.routes()

	// Find an available port
	port := s.config.Port
	if port == 0 {
		port = 8080 // default port
	}

	// Try to listen on the selected port
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		// If the port is in use, try to find an available one
		if port == 8080 {
			// Try ports 8081-8090
			for tryPort := 8081; tryPort <= 8090; tryPort++ {
				listener, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tryPort))
				if err == nil {
					port = tryPort
					break
				}
			}
		}
		if err != nil {
			return "", fmt.Errorf("failed to start server: %w", err)
		}
	}
	s.listener = listener
	s.actualPort = port

	// Apply security middleware: origin validation wraps the mux,
	// then security headers wrap everything.
	handler := securityHeaders(validateOrigin(mux, port))

	// Create the server
	s.server = &http.Server{
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	// Start the server in a goroutine
	go func() {
		log.Printf("Starting http server on http://localhost:%d", port)
		if err := s.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("Server error: %v", err)
		}
	}()

	return fmt.Sprintf("http://localhost:%d", port), nil
}

// Stop stops the http server and cleans up resources
func (s *Server) Stop() error {
	// Close the server
	if s.server != nil {
		if err := s.server.Close(); err != nil {
			return err
		}
	}

	// Clean up any ZIP extracted directories left over from requests
	s.zipExtractedDirsMu.Lock()
	dirs := make([]string, 0, len(s.zipExtractedDirs))
	for dir := range s.zipExtractedDirs {
		dirs = append(dirs, dir)
	}
	s.zipExtractedDirsMu.Unlock()
	for _, dir := range dirs {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("warning: failed to clean up temporary directory %s: %v", dir, err)
		}
	}

	// Clean up temporary files
	if s.tempDir != "" {
		if err := os.RemoveAll(s.tempDir); err != nil {
			return err
		}
	}

	return nil
}

// parseUpload parses a multipart request of at most limits.MaxUploadBytes, holding up to 10 MiB
// in memory and the rest in temporary files. On failure it answers the request (413 for an
// upload over the limit, 400 otherwise) and returns false.
func parseUpload(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limits.MaxUploadBytes)
	err := r.ParseMultipartForm(10 << 20)
	if err == nil {
		return true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		http.Error(w, limits.Exceeded("the upload", limits.MaxUploadBytes, "").Error(), http.StatusRequestEntityTooLarge)
		return false
	}
	http.Error(w, fmt.Sprintf("Failed to parse form: %v", err), http.StatusBadRequest)
	return false
}

// saveUpload copies an uploaded file into a new private dir under the server's temp dir, keeping
// its base name, so two uploads with the same name (two signers' "backup.json") never overwrite
// each other. It returns the file's path and the dir, which the caller removes with the request.
func (s *Server) saveUpload(fh *multipart.FileHeader) (filePath, dir string, err error) {
	src, err := fh.Open()
	if err != nil {
		return "", "", fmt.Errorf("failed to open file %s: %w", filepath.Base(fh.Filename), err)
	}
	defer src.Close()
	dir, err = os.MkdirTemp(s.tempDir, "upload-")
	if err != nil {
		return "", "", fmt.Errorf("failed to create temporary directory: %w", fileutils.StripPathFromError(err))
	}
	filePath = filepath.Join(dir, filepath.Base(fh.Filename))
	out, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileutils.PermissionOwnerRW)
	if err != nil {
		os.RemoveAll(dir)
		return "", "", fmt.Errorf("failed to create temporary file %s: %w", filepath.Base(fh.Filename), fileutils.StripPathFromError(err))
	}
	_, err = io.Copy(out, src)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", "", fmt.Errorf("failed to copy file content: %w", fileutils.StripPathFromError(err))
	}
	return filePath, dir, nil
}

// checkUploadedTotal refuses uploaded input files whose sizes add up to more than
// limits.MaxTotalInputBytes, archives at their uploaded size, before any is saved or extracted:
// what an archive expands to counts against the ZIP limits instead.
func checkUploadedTotal(headers []*multipart.FileHeader) error {
	var total int64
	for _, fh := range headers {
		total += fh.Size
	}
	if err := limits.CheckTotalInputBytes(total); err != nil {
		return fmt.Errorf("⚠ %w", err)
	}
	return nil
}

// handleListVaults handles the request to list vaults from uploaded files
func (s *Server) handleListVaults(w http.ResponseWriter, r *http.Request) {
	// Parse the multipart form data
	if !parseUpload(w, r) {
		return
	}

	// Process files and mnemonics
	vaultsDataFiles, reqCleanup, err := s.processFilesAndMnemonics(r)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to process files: %v", err), http.StatusBadRequest)
		return
	}
	defer reqCleanup()
	defer vaultsDataFiles.Zeroize()

	// If no vault data files were processed, return an error
	if len(vaultsDataFiles) == 0 {
		http.Error(w, "No valid vault data files provided", http.StatusBadRequest)
		return
	}

	// Read the ML-KEM-768 private key PEM, if supplied, needed to decrypt any .dr inputs.
	privateKeysPEM, err := readPrivateKeysPEM(r)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to read private key: %v", err), http.StatusBadRequest)
		return
	}
	defer clearKeys(privateKeysPEM)

	// Run the tool to get vault information
	_, _, _, vaultsFormInfo, _, warnings, err := runTool(vaultsDataFiles, "", 0, false, "", 0, "", "", privateKeysPEM)
	if err != nil {
		// Sent as JSON with the warnings found while reading the inputs: a bundle file that does not
		// match its manifest and then fails to decrypt stops the listing, and the warning names it.
		writeErrorWithWarnings(w, http.StatusInternalServerError, fmt.Sprintf("Failed to retrieve vault information: %v", err), warnings)
		return
	}

	// Marshal the vault information to JSON and return it
	response, err := json.Marshal(vaultsFormInfo)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to marshal response: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(response)
}

// ErrorWithWarnings is the JSON body of a failed vault listing or ZIP preview.
type ErrorWithWarnings struct {
	Error    string   `json:"error"`
	Warnings []string `json:"warnings,omitempty"`
}

// writeErrorWithWarnings answers a failed request with its error and the warnings that may
// explain it. The page sets both as text.
func writeErrorWithWarnings(w http.ResponseWriter, status int, message string, warnings []string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(ErrorWithWarnings{Error: message, Warnings: warnings}); err != nil {
		log.Printf("failed to encode the error response: %v", err)
	}
}

// handleRecovery handles the recovery API endpoint
func (s *Server) handleRecovery(w http.ResponseWriter, r *http.Request) {
	// Parse the multipart form data
	if !parseUpload(w, r) {
		return
	}

	// Get vault ID from form
	vaultID := r.FormValue("vaultId")
	if vaultID == "" {
		http.Error(w, "Vault ID is required", http.StatusBadRequest)
		return
	}

	// Get optional parameters. An empty field leaves the override unset; anything else must be
	// a whole number, or the request is refused rather than run with a guessed value.
	nonceOverride, nonceOverrideProvided, err := parseOverride(r, "nonceOverride")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	nonceOverrideSet := nonceOverrideProvided && nonceOverride > -1

	requestIDOverride := r.FormValue("requestIdOverride")

	quorumOverride, _, err := parseOverride(r, "quorumOverride")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if quorumOverride < 0 {
		http.Error(w, "invalid quorumOverride: must not be negative", http.StatusBadRequest)
		return
	}

	passwordForKS := r.FormValue("password")

	exportKSFile := r.FormValue("exportFile")
	if exportKSFile != "" && passwordForKS == "" {
		http.Error(w, "Password is required when exporting keystore file", http.StatusBadRequest)
		return
	}
	exportFile := ""
	if exportKSFile != "" {
		scopedPath, err := ui.ScopeExportPathForWeb(exportKSFile, s.exportDir)
		if err != nil {
			http.Error(w, fmt.Sprintf("Invalid export filename: %v", err), http.StatusBadRequest)
			return
		}
		exportFile = scopedPath
	}

	// Process files and mnemonics
	vaultsDataFiles, reqCleanup, err := s.processFilesAndMnemonics(r)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to process files: %v", err), http.StatusBadRequest)
		return
	}
	defer reqCleanup()
	defer vaultsDataFiles.Zeroize()

	// Read the ML-KEM-768 private key PEM, if supplied, needed to decrypt any .dr inputs.
	privateKeysPEM, err := readPrivateKeysPEM(r)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to read private key: %v", err), http.StatusBadRequest)
		return
	}
	defer clearKeys(privateKeysPEM)

	// Run the recovery tool
	result := RecoveryResult{}
	address, ecSK, edSK, _, exportedKsFile, warnings, err := runTool(vaultsDataFiles, vaultID, nonceOverride, nonceOverrideSet, requestIDOverride, quorumOverride, exportFile, passwordForKS, privateKeysPEM)
	result.Warnings = warnings

	if err != nil {
		result.Success = false
		result.ErrorMessage = err.Error()
	} else {
		// Set up the result with all the recovered key information
		result.Success = true
		result.Address = address
		result.EcdsaPrivateKey = hex.EncodeToString(ecSK)
		result.TestnetWIF = wif.ToBitcoinWIF(ecSK, true, true)
		result.MainnetWIF = wif.ToBitcoinWIF(ecSK, false, true)

		if edSK != nil {
			result.EddsaPrivateKey = hex.EncodeToString(edSK)
			log.Printf("EdDSA Private Key present: %d bytes", len(edSK))

			// Get the EdDSA public key
			_, edPK, err := edwards.PrivKeyFromScalar(edSK)
			if err == nil {
				edPKC := edPK.SerializeCompressed()
				result.EddsaPublicKey = hex.EncodeToString(edPKC)
				log.Printf("EdDSA Public Key: %s", result.EddsaPublicKey)

				// Generate XRPL address
				xrplAddress, err := xrpl.DeriveXRPLAddress(edPKC)
				if err == nil {
					result.XRPLAddress = xrplAddress
					log.Printf("XRPL Address: %s", result.XRPLAddress)
				} else {
					log.Printf("Error deriving XRPL address: %v", err)
				}

				// Generate Solana address
				solanaAddress, err := solana.DeriveSolanaAddress(edPKC)
				if err == nil {
					result.SolanaAddress = solanaAddress
					log.Printf("Solana Address: %s", result.SolanaAddress)
				} else {
					log.Printf("Error deriving Solana address: %v", err)
				}
			} else {
				log.Printf("Error getting EdDSA public key: %v", err)
			}
		} else {
			log.Printf("No EdDSA private key present for vault `%s`", vaultID)
		}

		if exportedKsFile != nil {
			result.ExportedKsFile = *exportedKsFile
			log.Printf("Wallet v3 file exported to: %s", ui.PlainText(*exportedKsFile))
		}

		// Process HD addresses if CSV file was provided (must be done before clearing keys)
		hdAddresses, hdErr := s.processHDAddresses(r, ecSK, edSK)
		if hdErr != nil {
			// Log the error but don't fail the entire recovery
			log.Printf("HD address derivation error: %v", hdErr)
			result.HDError = hdErr.Error()
		} else if len(hdAddresses) > 0 {
			result.HDAddresses = hdAddresses
			log.Printf("Derived %d HD addresses", len(hdAddresses))
		}

		// Clear sensitive data again to be safe
		clear(ecSK)
		clear(edSK)
	}

	// Return the result as JSON
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
		return
	}
}

// parseOverride reads an optional integer form field. An empty (or blank) field is unset: it
// returns 0, false. A non-empty field that is not a base-10 integer is an error naming the field.
func parseOverride(r *http.Request, field string) (value int, set bool, err error) {
	raw := strings.TrimSpace(r.FormValue(field))
	if raw == "" {
		return 0, false, nil
	}
	value, err = strconv.Atoi(raw)
	if err != nil {
		return 0, false, fmt.Errorf("invalid %s: %q is not a whole number", field, ui.PlainText(raw))
	}
	return value, true, nil
}

// readPrivateKeysPEM extracts the ML-KEM-768 private key PEM needed to decrypt any Virtual Signer
// .dr inputs from the request, accepted either as an uploaded file ("privateKeyFile" multipart
// field) or pasted PEM text ("privateKey" form field). The web UI stays single-key, so this
// returns at most one element. Returns nil, nil when neither is supplied, which is fine for a
// recovery that only involves legacy/mobile JSON inputs.
func readPrivateKeysPEM(r *http.Request) ([][]byte, error) {
	if r.MultipartForm != nil {
		if files := r.MultipartForm.File["privateKeyFile"]; len(files) > 0 {
			file, err := files[0].Open()
			if err != nil {
				return nil, fmt.Errorf("failed to open private key file: %w", err)
			}
			defer file.Close()
			data, err := limits.ReadAll(file, limits.MaxPEMBytes, "the private key file")
			if err != nil {
				return nil, fmt.Errorf("failed to read private key file: %w", err)
			}
			return [][]byte{data}, nil
		}
	}
	if pem := r.FormValue("privateKey"); pem != "" {
		if len(pem) > limits.MaxPEMBytes {
			return nil, limits.Exceeded("the private key", limits.MaxPEMBytes, "")
		}
		return [][]byte{[]byte(pem)}, nil
	}
	return nil, nil
}

// clearKeys zeroes every private key once the request is done with it. This is best effort for a
// pasted key: FormValue hands back an immutable string, so the copy taken above is what gets
// cleared and the form's own string survives until it is collected.
func clearKeys(keys [][]byte) {
	for _, k := range keys {
		clear(k)
	}
}

// processFilesAndMnemonics processes the uploaded files and their mnemonics. On success it also
// returns a cleanup func the caller must defer to remove this request's ZIP-extracted dirs; on
// error, extracted dirs are already removed before returning and the cleanup func is a no-op.
func (s *Server) processFilesAndMnemonics(r *http.Request) (ui.VaultsDataFiles, func(), error) {
	// Get the vault data file uploads. These always arrive under the "files" field; other
	// multipart file fields (e.g. "privateKeyFile") carry unrelated data and must not be swept
	// in here, or they'd be mistaken for a vault data file requiring its own mnemonic.
	fileHeaders := r.MultipartForm.File["files"]

	if len(fileHeaders) == 0 {
		return nil, noopCleanup, fmt.Errorf("no files uploaded")
	}

	if err := checkUploadedTotal(fileHeaders); err != nil {
		return nil, noopCleanup, err
	}

	vaultsDataFiles := make([]ui.VaultsDataFile, 0)
	// This request's temp dirs: ZIP extraction dirs and the dirs holding uploaded bundles.
	zipExtractedDirs := make([]string, 0)

	// Process all files
	jsonFileCount := 0 // Track actual JSON files (either direct or from ZIP)

	cleanUpZipExtractedDirs := func() {
		for _, dir := range zipExtractedDirs {
			os.RemoveAll(dir)
		}
	}

	// Save each file to a temp directory of its own
	for i, fileHeader := range fileHeaders {
		filePath, uploadDir, err := s.saveUpload(fileHeader)
		if err != nil {
			cleanUpZipExtractedDirs()
			return nil, noopCleanup, err
		}
		zipExtractedDirs = append(zipExtractedDirs, uploadDir)

		// Process the file based on its type
		if ziputils.IsBundleZip(filePath) {
			// A Virtual Signer bundle is kept intact, as the CLI does: the recovery pipeline reads
			// its manifest.json to check the .dr files' hashes, pick the current reshare and report
			// what the signer recorded. It moves to a private dir of its own, removed with this
			// request's other dirs, and keeps its name, which the warnings show.
			bundlePath, err := s.keepBundle(filePath)
			if err != nil {
				cleanUpZipExtractedDirs()
				return nil, noopCleanup, fmt.Errorf("failed to keep bundle %s: %w", filepath.Base(fileHeader.Filename), fileutils.StripPathFromError(err))
			}
			zipExtractedDirs = append(zipExtractedDirs, filepath.Dir(bundlePath))
			vaultsDataFiles = append(vaultsDataFiles, ui.VaultsDataFile{File: bundlePath})
			jsonFileCount++
		} else if ziputils.IsZipFile(filePath) {
			// Extract JSON files from the ZIP
			extractedFiles, err := ziputils.ProcessZipFile(filePath)
			// Delete the uploaded ZIP file — it's no longer needed after extraction, regardless if it succeeded or failed
			os.Remove(filePath)
			if err != nil {
				cleanUpZipExtractedDirs()
				return nil, noopCleanup, err
			}

			// Track the extracted directory for cleanup
			if len(extractedFiles) > 0 {
				zipExtractedDirs = append(zipExtractedDirs, filepath.Dir(extractedFiles[0]))
			}

			// Each signer JSON has its own mnemonic
			for _, extractedFile := range extractedFiles {
				// Get complete filename and base name without extension
				fileName := filepath.Base(extractedFile)

				// Virtual Signer .dr files are decrypted with the shared ML-KEM-768 private key
				// (see readPrivateKeysPEM), not a per-file mnemonic; skip the mnemonic lookup.
				if strings.EqualFold(filepath.Ext(fileName), ".dr") {
					vaultsDataFiles = append(vaultsDataFiles, ui.VaultsDataFile{File: extractedFile})
					jsonFileCount++
					continue
				}

				baseName := strings.TrimSuffix(fileName, filepath.Ext(fileName))

				// Look for mnemonic specific to this signer type
				// We use baseName for the key as that's what the frontend is sending
				mnemonicKey := fmt.Sprintf("mnemonic_%s", baseName)

				// Check if we have a mnemonic for this signer
				if mnemonicValues, ok := r.MultipartForm.Value[mnemonicKey]; ok && len(mnemonicValues) > 0 {
					mnemonic := ui.CleanMnemonicInput(mnemonicValues[0])
					if err := ui.ValidateMnemonics(mnemonic); err != nil {
						cleanUpZipExtractedDirs()
						return nil, noopCleanup, fmt.Errorf("invalid mnemonic for signer %s: %w", baseName, err)
					}

					// Add the file with its specific mnemonic
					vaultsDataFiles = append(vaultsDataFiles, ui.VaultsDataFile{
						File:      extractedFile,
						Mnemonics: mnemonic,
					})
					jsonFileCount++
				} else {
					// Skip files we don't have mnemonics for
					log.Printf("⚠ skipping file %s - no mnemonic provided", extractedFile)
					fmt.Println(ui.PlainTextf("Skipping file %s - no mnemonic provided", filepath.Base(extractedFile)))
				}
			}
		} else if strings.EqualFold(filepath.Ext(filePath), ".dr") {
			// Virtual Signer .dr files are decrypted with the shared ML-KEM-768 private key (see
			// readPrivateKeysPEM), not a per-file mnemonic.
			vaultsDataFiles = append(vaultsDataFiles, ui.VaultsDataFile{File: filePath})
			jsonFileCount++
		} else {
			// Handle regular JSON file
			// Get mnemonics from regular fields
			var mnemonicValues []string
			for key, values := range r.MultipartForm.Value {
				if strings.Contains(key, "mnemonic") && !strings.Contains(key, "mnemonic_") {
					mnemonicValues = append(mnemonicValues, values...)
				}
			}

			// If we couldn't find mnemonic fields by name, try using all form values except known ones
			if len(mnemonicValues) == 0 {
				for key, values := range r.MultipartForm.Value {
					if key != "mode" && key != "vaultId" && !strings.HasPrefix(key, "mnemonic_") {
						mnemonicValues = append(mnemonicValues, values...)
					}
				}
			}

			// Clean the mnemonic input
			mnemonicIndex := i
			if mnemonicIndex >= len(mnemonicValues) {
				mnemonicIndex = 0 // Fall back to first mnemonic if not enough
			}

			if len(mnemonicValues) == 0 {
				cleanUpZipExtractedDirs()
				return nil, noopCleanup, fmt.Errorf("no mnemonics provided for JSON file %s", fileHeader.Filename)
			}

			mnemonic := ui.CleanMnemonicInput(mnemonicValues[mnemonicIndex])
			if err := ui.ValidateMnemonics(mnemonic); err != nil {
				cleanUpZipExtractedDirs()
				return nil, noopCleanup, fmt.Errorf("invalid mnemonic for file %s: %w", fileHeader.Filename, err)
			}

			// Add the file to the vaultsDataFiles
			vaultsDataFiles = append(vaultsDataFiles, ui.VaultsDataFile{
				File:      filePath,
				Mnemonics: mnemonic,
			})
			jsonFileCount++
		}
	}

	// Ensure we have at least one JSON file to process
	if jsonFileCount == 0 {
		cleanUpZipExtractedDirs()
		return nil, noopCleanup, fmt.Errorf("no valid JSON files were uploaded (directly or in ZIP archives)")
	}

	// Keep the extracted dirs on the server too, as a fallback for Stop() in case the
	// caller's deferred cleanup below doesn't run (e.g. process killed mid-request).
	s.trackZipExtractedDirs(zipExtractedDirs)

	reqCleanup := func() { s.cleanupRequestDirs(zipExtractedDirs) }
	return vaultsDataFiles, reqCleanup, nil
}

// keepBundle moves an uploaded bundle from the shared upload dir into a new private dir under
// it and returns its new path. On error the upload is removed and no dir is left behind.
func (s *Server) keepBundle(uploadPath string) (string, error) {
	dir, err := os.MkdirTemp(s.tempDir, "bundle-")
	if err != nil {
		os.Remove(uploadPath)
		return "", err
	}
	bundlePath := filepath.Join(dir, filepath.Base(uploadPath))
	if err := os.Rename(uploadPath, bundlePath); err != nil {
		os.Remove(uploadPath)
		os.RemoveAll(dir)
		return "", err
	}
	return bundlePath, nil
}

// securityHeaders wraps an http.Handler to add security headers to every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Prevent the site from being loaded in an iframe. Removes clickjacking risks.
		w.Header().Set("X-Frame-Options", "DENY")
		// Prevent MIME type sniffing. Helps stop attacks where files might be served as the wrong content-type.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Restrict what resources this page can load and from where (only self for api, images and scripts. also inlined html styles).
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		// Only send referrer info for same-origin or top-level navigation. Limits leaking info to other sites.
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		// Forbid browser features like camera, microphone, geolocation on this site unless explicitly allowed.
		// Protects user privacy.
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

// validateOrigin wraps an http.Handler to reject cross-origin POST and OPTIONS requests.
// Requests with no Origin header are allowed, because they are treated as same-origin or non-browser (e.g., curl), which are safe.
func validateOrigin(next http.Handler, port int) http.Handler {
	// The server always binds to localhost, so only allow requests from localhost or 127.0.0.1.
	// Making it configurable would risk weakening security through misconfiguration
	allowedOrigins := map[string]bool{
		fmt.Sprintf("http://localhost:%d", port): true,
		fmt.Sprintf("http://127.0.0.1:%d", port): true,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Methods that modify state (POST, PUT, DELETE, PATCH) are vulnerable to CSRF attacks.
		// Methods that don't modify state (GET, HEAD) are not vulnerable. Altough, OPTIONS is a special case.
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete || r.Method == http.MethodPatch {
			origin := r.Header.Get("Origin")
			if origin != "" && !allowedOrigins[origin] {
				http.Error(w, "Forbidden: invalid origin", http.StatusForbidden)
				return
			}
		}

		// empty origin indicates a non-browser or non-CORS preflight request,
		// which should not be allowed because browsers use OPTIONS with Origin during CORS preflight. Allowing it could let cross-origin preflight requests to bypass origin checks.
		if r.Method == http.MethodOptions {
			origin := r.Header.Get("Origin")
			if origin == "" || !allowedOrigins[origin] {
				http.Error(w, "Forbidden: invalid origin", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// processHDAddresses processes an optional HD addresses CSV file and derives child keys
func (s *Server) processHDAddresses(r *http.Request, ecdsaSK, eddsaSK []byte) ([]HDAddressResult, error) {
	// Check if an HD CSV file was uploaded
	hdFiles := r.MultipartForm.File["hdAddressesCSV"]
	if len(hdFiles) == 0 {
		// No HD CSV file provided - this is not an error
		return nil, nil
	}

	// Process only the first HD CSV file
	fileHeader := hdFiles[0]

	// Open the uploaded file
	file, err := fileHeader.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open HD addresses CSV file: %w", err)
	}
	defer file.Close()

	// Parse the CSV
	records, err := hd.ParseCSVReader(file)
	if err != nil {
		return nil, fmt.Errorf("failed to parse HD addresses CSV: %w", err)
	}

	if len(records) == 0 {
		return nil, nil
	}

	// Create the deriver with the master keys
	deriver, err := hd.NewDeriver(ecdsaSK, eddsaSK)
	if err != nil {
		return nil, fmt.Errorf("failed to create HD deriver: %w", err)
	}

	// Derive all keys
	derivedRecords, err := deriver.DeriveAll(records)
	if err != nil {
		return nil, fmt.Errorf("HD key derivation failed: %w", err)
	}

	// Convert to HDAddressResult for the frontend
	results := make([]HDAddressResult, len(derivedRecords))
	for i, rec := range derivedRecords {
		results[i] = HDAddressResult{
			Address:    rec.Address,
			Path:       rec.Path,
			Algorithm:  string(rec.Algorithm),
			Curve:      string(rec.Curve),
			PublicKey:  rec.PublicKey,
			PrivateKey: rec.PrivateKey,
			WIF:        rec.WIF,
		}
	}

	return results, nil
}

// OpenBrowser opens the URL in the default browser
func OpenBrowser(url string) error {
	var err error

	switch runtime.GOOS {
	case "linux":
		err = exec.Command("xdg-open", url).Start()
	case "windows":
		err = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		err = exec.Command("open", url).Start()
	default:
		err = fmt.Errorf("unsupported platform")
	}

	return err
}

// Helper function to get map keys for debugging
func getMapKeys(m interface{}) []string {
	var keys []string

	switch v := m.(type) {
	case map[string][]string:
		for k := range v {
			keys = append(keys, k)
		}
	case map[string][]*multipart.FileHeader:
		for k := range v {
			keys = append(keys, k)
		}
	}

	return keys
}

// handleListZipFiles extracts JSON files from a ZIP and returns their filenames
func (s *Server) handleListZipFiles(w http.ResponseWriter, r *http.Request) {
	// Parse the multipart form data
	if !parseUpload(w, r) {
		return
	}

	// Get the ZIP files
	zipFiles := r.MultipartForm.File["zipFile"]
	if len(zipFiles) == 0 {
		http.Error(w, "No ZIP files provided", http.StatusBadRequest)
		return
	}
	if err := checkUploadedTotal(zipFiles); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Names to show: the base names of the files extracted from legacy ZIPs, and the .dr paths
	// inside each bundle (they name the signer, so two bundles' files stay apart).
	fileNames := []string{}
	// What the manifests of bundles with no .dr files say about them, sent if nothing is listed.
	var bundleWarnings []string

	// Extracted dirs from this request; cleaned up on every return path below,
	// with a copy also kept on the server as a Stop() fallback.
	requestExtractedDirs := []string{}
	defer func() { s.cleanupRequestDirs(requestExtractedDirs) }()

	onZipFileProcessingFinished := func(filePath string) {
		os.Remove(filePath)
	}

	// Process each ZIP file
	for _, fileHeader := range zipFiles {
		filePath, uploadDir, err := s.saveUpload(fileHeader)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		requestExtractedDirs = append(requestExtractedDirs, uploadDir)

		// A Virtual Signer bundle is not extracted here: list its .dr files from the archive's
		// directory, as the recovery reads it intact.
		if ziputils.IsBundleZip(filePath) {
			entries, err := ziputils.BundleDREntries(filePath)
			if err == nil && len(entries) == 0 {
				// A bundle with no .dr files gives the page no signer to select, so the recovery
				// that would report it never runs: read its manifest now, which may say why (a
				// share the signer left out as file-too-large, or a manifest that cannot be used).
				warnings, warnErr := recoverypipeline.BundleManifestWarnings(filePath, entries)
				if warnErr != nil {
					log.Printf("failed to read the manifest of %s: %v", fileHeader.Filename, warnErr)
				}
				bundleWarnings = append(bundleWarnings, warningLines(warnings)...)
			}
			onZipFileProcessingFinished(filePath)
			if err != nil {
				http.Error(w, fmt.Sprintf("Failed to process ZIP file %s: %v", fileHeader.Filename, err), http.StatusBadRequest)
				return
			}
			fileNames = append(fileNames, entries...)
			continue
		}

		// Process the ZIP file to extract JSON files
		extractedFiles, err := ziputils.ProcessZipFile(filePath)
		// Delete the uploaded ZIP file — it's no longer needed after extraction, regardless if it succeeded or failed
		onZipFileProcessingFinished(filePath)
		if err != nil {
			http.Error(w, fmt.Sprintf("Failed to process ZIP file %s: %v", fileHeader.Filename, err), http.StatusBadRequest)
			return
		}

		// Track the extracted directory for cleanup
		if len(extractedFiles) > 0 {
			extractDir := filepath.Dir(extractedFiles[0])
			requestExtractedDirs = append(requestExtractedDirs, extractDir)
			s.trackZipExtractedDirs([]string{extractDir})
			for _, extracted := range extractedFiles {
				fileNames = append(fileNames, filepath.Base(extracted))
			}
		}
	}

	// Check if any JSON files were found across all ZIPs
	if len(fileNames) == 0 {
		writeErrorWithWarnings(w, http.StatusBadRequest, "No JSON or .dr files found in any of the ZIP archives", bundleWarnings)
		return
	}

	// Use a map to handle duplicate filenames - last one wins
	uniqueFiles := make(map[string]bool)
	var uniqueNames []string

	// Process files in reverse order so first ZIP's files appear first in the list
	// but duplicates from later ZIPs still override earlier ones
	for i := len(fileNames) - 1; i >= 0; i-- {
		name := fileNames[i]
		if _, exists := uniqueFiles[name]; !exists {
			uniqueFiles[name] = true
			uniqueNames = append([]string{name}, uniqueNames...) // Prepend to maintain order
		}
	}

	// Return the filenames as JSON
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(uniqueNames); err != nil {
		http.Error(w, fmt.Sprintf("Failed to encode response: %v", err), http.StatusInternalServerError)
		return
	}
}

// noopCleanup is returned by processFilesAndMnemonics on error paths, so callers can
// unconditionally defer the returned cleanup func without a nil check.
func noopCleanup() {}

// trackZipExtractedDirs records dirs on the server for the Stop() fallback cleanup.
// Handlers run concurrently, so the set is guarded by a mutex.
func (s *Server) trackZipExtractedDirs(dirs []string) {
	if len(dirs) == 0 {
		return
	}
	s.zipExtractedDirsMu.Lock()
	for _, dir := range dirs {
		s.zipExtractedDirs[dir] = struct{}{}
	}
	s.zipExtractedDirsMu.Unlock()
}

// cleanupRequestDirs removes a request's ZIP extraction dirs and drops them from the Stop()
// fallback set, so the set doesn't grow with every request on a long-running server.
func (s *Server) cleanupRequestDirs(dirs []string) {
	for _, dir := range dirs {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("warning: failed to clean up request temp directory %s: %v", dir, err)
			continue
		}
		log.Printf("cleaned up request temp directory: %s", dir)
		s.zipExtractedDirsMu.Lock()
		delete(s.zipExtractedDirs, dir)
		s.zipExtractedDirsMu.Unlock()
	}
}

// Validation handlers removed - unused in frontend
