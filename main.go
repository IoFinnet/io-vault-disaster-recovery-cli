// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/config"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/hd"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/solana"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/tempdir"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/web"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/xrpl"
	"github.com/charmbracelet/lipgloss"
	"github.com/decred/dcrd/dcrec/edwards/v2"
)

func main() {
	code := run()
	// A signal during a prompt, or in browser UI mode, ends the run through the normal path (so
	// the deferred cleanup ran); end the process as the signal would have.
	if sig := ui.InterruptSignal(); sig != 0 {
		exitOnSignal(sig)
	}
	os.Exit(code)
}

// keyPathsFlag collects private key PEM paths from repeated flags and from comma-separated values.
type keyPathsFlag []string

// String is nil-receiver safe: the flag package calls it on a zero value when printing defaults.
func (f *keyPathsFlag) String() string {
	if f == nil {
		return ""
	}
	return strings.Join(*f, ",")
}

// Set accepts a single path or a comma-separated list. Repeated paths are dropped so the same key
// isn't tried twice, and reported as one in the "tried N keys" count.
func (f *keyPathsFlag) Set(value string) error {
	seen := make(map[string]bool, len(*f))
	for _, existing := range *f {
		seen[filepath.Clean(existing)] = true
	}
	for _, token := range strings.Split(value, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			return fmt.Errorf("key path cannot be empty")
		}
		cleaned := filepath.Clean(token)
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		*f = append(*f, token)
	}
	return nil
}

// readPrivateKeys stops at the first unreadable path, naming it in the error. The keys read up to
// that point are still returned, so the caller's clearKeys defer covers them.
func readPrivateKeys(paths []string) ([][]byte, error) {
	keys := make([][]byte, 0, len(paths))
	for _, path := range paths {
		key, err := limits.ReadFile(path, limits.MaxPEMBytes, fmt.Sprintf("private key file `%s`", path))
		if errors.Is(err, limits.ErrExceeded) {
			return keys, fmt.Errorf("⚠ %w", err)
		}
		if err != nil {
			return keys, fmt.Errorf("⚠ unable to read private key file `%s`: %s", path, err)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// clearKeys zeroes every private key so its bytes don't linger in memory after the run.
func clearKeys(keys [][]byte) {
	for _, k := range keys {
		clear(k)
	}
}

// run returns an exit code instead of calling os.Exit, so deferred cleanup runs on every path.
func run() int {
	vaultID := flag.String("vault-id", "", "(Optional) The vault id to export the keys for.")
	nonceOverride := flag.Int("nonce", -1, "(Optional) Reshare Nonce override for legacy mnemonic-encrypted JSON files. Try it if the tool advises you to do so.")
	requestIDOverride := flag.String("request-id", "", "(Optional) Request id override for Virtual Signer .dr files / v4 JSON exports. Try it if the tool advises you to do so.")
	quorumOverride := flag.Int("threshold", 0, "(Optional) Vault Quorum (Threshold) override. Try it if the tool advises you to do so.")
	passwordForKS := flag.String("password", "", "(Optional) Encryption password for the Ethereum wallet v3 file; use with -export")
	exportKSFile := flag.String("export", "wallet.json", "(Optional) Filename to export a Ethereum wallet v3 JSON to; use with -password.")
	var keyPaths keyPathsFlag
	flag.Var(&keyPaths, "keys", "(Required when recovering from Virtual Signer .dr files) Path(s) to ML-KEM-768 private key PEM files. Repeatable, or comma-separated.")
	flag.Var(&keyPaths, "private-key", "(Alias for -keys) Path to an ML-KEM-768 private key PEM.")
	addressesCSV := flag.String("addresses-csv", "", "(Optional) CSV file with HD addresses to derive child keys for. "+
		"Input columns: address,xpub,path,algorithm,curve,flags. "+
		"Output CSV will be written with _recovered suffix containing derived publickey, privatekey and wif (Bitcoin WIF, ECDSA/secp256k1 rows only).")
	confirmPlaintext := flag.Bool("confirm-plaintext", false, "(Optional) With -addresses-csv: write the output CSV, which holds private keys in plain text, without asking first. "+
		"Without it the tool asks, and writes nothing when there is no terminal to ask on.")

	// Web mode flags
	webMode := flag.Bool("web", false, "Launch in browser UI mode")
	webPort := flag.Int("port", 8080, "Port to use for browser UI (default: 8080)")
	noBrowser := flag.Bool("nobrowser", false, "Start http server without launching browser")

	flag.Parse()
	files := flag.Args()

	// Display banner
	fmt.Print(ui.Banner())

	// Every temporary directory of this run lives in one private directory, removed on the way
	// out. A run that crashed or was killed left its own; remove those first.
	removed, sweepErrs := tempdir.SweepStale()
	if len(removed) == 1 {
		fmt.Println("Removed a temporary directory left by an earlier run.")
	} else if len(removed) > 1 {
		fmt.Println(ui.PlainTextf("Removed %d temporary directories left by earlier runs.", len(removed)))
	}
	for _, err := range sweepErrs {
		fmt.Println(ui.PlainTextf("⚠ could not remove a temporary directory left by an earlier run: %v", err))
	}
	// Remove the directory while still listening for signals: a signal meanwhile removes it too.
	stopSignals := func() {}
	defer func() {
		if err := tempdir.Cleanup(); err != nil {
			fmt.Println(ui.PlainTextf("⚠ failed to remove the temporary directory: %v", err))
		}
		stopSignals()
	}()

	// If no files provided, check if we should launch web mode
	if len(files) < 1 && !*webMode {
		// Ask the user if they want to use the browser UI
		fmt.Println("\nHow would you like to use the recovery tool?")
		fmt.Println("1. Launch browser UI (browser-based)")
		fmt.Println("2. Continue with command line interface")
		fmt.Print("\nEnter your choice (1 or 2): ")

		var choice string
		fmt.Scanln(&choice)

		if choice == "1" {
			*webMode = true
		} else if choice == "2" {
			printInputHelp()
			return 0
		} else {
			fmt.Println("\nInvalid choice. Please run the tool again and select 1 or 2.")
			return 0
		}
	}

	// Launch browser UI if selected
	if *webMode {
		launchWebInterface(*webPort, *noBrowser)
		return 0
	}

	// A signal would end the process without the deferred cleanup: remove a half-written export
	// and the temporary directory first. (Browser UI mode has its own handler above.)
	stopSignals = cleanupOnSignal()

	// Validate files for CLI mode
	if len(files) < 1 {
		printInputHelp()
		return 0
	}

	appConfig := config.AppConfig{
		Filenames:        files,
		NonceOverride:    *nonceOverride,
		QuorumOverride:   *quorumOverride,
		ExportKSFile:     *exportKSFile,
		PasswordForKS:    *passwordForKS,
		PrivateKeyFiles:  keyPaths,
		ZipExtractedDirs: []string{}, // Initialize empty slice for tracking ZIP dirs
	}

	// Initialize the global config so ui_input can track ZIP dirs
	config.GlobalConfig = appConfig

	defer func() {
		dirsToCleanup := appConfig.ZipExtractedDirs
		for _, dir := range dirsToCleanup {
			if err := os.RemoveAll(dir); err != nil {
				fmt.Println(ui.PlainTextf("⚠ failed to clean up temporary directory %s: %v", dir, err))
				continue
			}
			fmt.Println(ui.PlainTextf("Cleaning up temporary directory: %s", dir))
		}
	}()

	// First validate that files exist and are readable
	if err := ui.ValidateFiles(&appConfig); err != nil {
		fmt.Print(ui.ErrorBox(err))
		return 1
	}

	// Validate the exportKSFile is valid and does not already exist, only when the password is provided.
	// Because -export defaults to wallet.json, avoiding running this block on normal recoveries to avoid errors when wallet.json already exists,
	// even if no -password was supplied (so no export would happen).
	if exportKSFile != nil && len(*exportKSFile) > 0 && passwordForKS != nil && len(*passwordForKS) > 0 {
		err := ui.ValidateExportFilenameForCli(*exportKSFile)
		if err != nil {
			fmt.Print(ui.ErrorBox(err))
			return 1
		}
	}

	/**
	 * Run the steps to get the menmonics
	 */
	// var vaultsDataFiles []VaultsDataFile = make([]VaultsDataFile, 0, len(appConfig.Filenames))
	f := ui.NewMnemonicsForm(appConfig)
	vaultsDataFiles, err := f.Run()
	if err != nil {
		fmt.Println(ui.ErrorBox(err))
		return 1
	}
	if vaultsDataFiles == nil {
		fmt.Println("No vaults data files were selected.")
		return 0
	}

	defer vaultsDataFiles.Zeroize()

	// Read every ML-KEM-768 private key PEM (for .dr files). The paths come from -keys,
	// -private-key, or the interactive prompt above; PrivateKeyFiles reflects all of those.
	privateKeysPEM, err := readPrivateKeys(config.GlobalConfig.PrivateKeyFiles)
	defer clearKeys(privateKeysPEM)
	if err != nil {
		fmt.Print(ui.ErrorBox(err))
		return 1
	}

	/**
	 * Retrieve vaults information and select a vault
	 */

	inputs, err := recoverypipeline.Discover(*vaultsDataFiles, recoverypipeline.ErrorPresentation{})
	if err != nil {
		inputs.Close()
		fmt.Println(ui.ErrorBox(err))
		return 1
	}
	defer inputs.Close()

	_, _, _, vaultsFormInfo, _, err := runTool(inputs, "", *nonceOverride, *nonceOverride > -1, *requestIDOverride, *quorumOverride, *exportKSFile, *passwordForKS, privateKeysPEM)
	if err != nil {
		fmt.Println(ui.ErrorBox(err))
		fmt.Println()
		fmt.Println("Are the words you entered correct? Are you using the newest files?")
		return 1
	}

	var selectedVaultId string
	// If the vault ID is not provided, run the vault picker form
	if *vaultID == "" {
		selectedVaultId, err = ui.RunVaultPickerForm(vaultsFormInfo)
		if err != nil {
			fmt.Println(ui.ErrorBox(err))
			return 1
		}
	} else {
		// Use the vault ID provided by CLI argument
		selectedVaultId = *vaultID
	}

	var selectedVault ui.VaultPickerItem
	// Get the selected vault from the vaults form data
	for _, vault := range vaultsFormInfo {
		if vault.VaultID == selectedVaultId {
			selectedVault = vault
			break
		}
	}
	if selectedVault.VaultID == "" {
		fmt.Println(ui.ErrorBox(fmt.Errorf("vault with ID %s not found", selectedVaultId)))
		return 1
	}

	/**
	 * Run the recovery for the chosen vault
	 */
	fmt.Println(
		lipgloss.NewStyle().Bold(true).Render(ui.PlainTextf("RECOVERING VAULT \"%s\" WITH ID %s\n", selectedVault.Name, selectedVault.VaultID)),
	)

	address, ecSK, edSK, _, exportedKsFile, err := runTool(inputs, selectedVault.VaultID, *nonceOverride, *nonceOverride > -1, *requestIDOverride, *quorumOverride, *exportKSFile, *passwordForKS, privateKeysPEM)
	if err != nil {
		fmt.Println(ui.ErrorBox(err))
		fmt.Println()
		fmt.Println("Are the words you entered correct? Are you using the newest files?")
		return 1
	}
	defer func() {
		clear(ecSK)
		clear(edSK)
	}()
	if ecSK == nil {
		// only listing vaults
		return 0
	}

	fmt.Println(ui.SuccessBox())

	fmt.Printf("\nYour vault has been recovered. Make sure this address matches your vault's Ethereum address.\n")
	fmt.Println(ui.Bold(address))

	fmt.Printf("\nHere is your private key for Ethereum and Tron assets. Keep safe and do not share.\n")
	fmt.Println("Recovered ECDSA private key (for MetaMask, Phantom, TronLink): " + ui.Bold(hex.EncodeToString(ecSK)))

	fmt.Printf("\nHere are your private keys for Bitcoin assets. Keep safe and do not share.\n")
	fmt.Println("Recovered testnet WIF (for BTC/Electrum Wallet): " + ui.Bold(wif.ToBitcoinWIF(ecSK, true, true)))
	fmt.Println("Recovered mainnet WIF (for BTC/Electrum Wallet): " + ui.Bold(wif.ToBitcoinWIF(ecSK, false, true)))

	if edSK != nil {
		fmt.Printf("\nHere is your private key for EdDSA based assets. Keep safe and do not share.\n")
		fmt.Println("Recovered EdDSA private key: " + ui.Bold(hex.EncodeToString(edSK)))

		// load the eddsa private key in edSK and output the public key
		_, edPK, err2 := edwards.PrivKeyFromScalar(edSK)
		if err2 != nil {
			panic("ed25519: internal error: setting scalar failed")
		}
		edPKC := edPK.SerializeCompressed()
		fmt.Println("Recovered EdDSA public key: " + ui.Bold(hex.EncodeToString(edPKC)))

		// Generate XRPL-specific formats
		xrplAddress, err := xrpl.DeriveXRPLAddress(edPKC)
		if err == nil {
			fmt.Printf("\nXRP Ledger (XRPL) Information:\n")
			fmt.Println("XRP Address: " + ui.Bold(xrplAddress))
		}

		// Generate Solana-specific formats
		solanaAddress, err := solana.DeriveSolanaAddress(edPKC)
		if err == nil {
			fmt.Printf("\nSolana Information:\n")
			fmt.Println("Solana Address: " + ui.Bold(solanaAddress))
		}

		if exportedKsFile != nil {
			fmt.Println("\nWallet v3 file exported to:", ui.Bold(ui.PlainText(*exportedKsFile)))
		}

		fmt.Println("\n" + ui.EdDSAScalarKeyNote)
	} else {
		fmt.Println("\nNo EdDSA/Ed25519 private key found for this older vault.")
	}
	fmt.Printf("\nNote: Some wallet apps may require you to prefix hex strings with 0x to load the key.\n")

	// HD Address Recovery if CSV file provided
	if *addressesCSV != "" {
		if err := processHDAddressRecovery(*addressesCSV, ecSK, edSK, *confirmPlaintext); err != nil {
			fmt.Println(ui.ErrorBox(err))
			return 1
		}
	}

	return 0
}

// printInputHelp is shown on both no-input paths: the interactive prompt's "command
// line" choice and a bare invocation. One helper so the two cannot drift.
func printInputHelp() {
	fmt.Print(inputHelpText)
	flag.PrintDefaults()
	fmt.Println("\n" + ui.HDAddressesUsage())
}

const inputHelpText = `Usage: recovery-tool [flags] <file>...

Accepted inputs:
  vault.json           mobile app backup (v5; v4 also needs -threshold)
  share.dr             Virtual Signer share, needs -keys
  signer-backup.zip    Virtual Signer bundle, needs -keys
  backup.zip           legacy ZIP of JSON exports

Bundles, .dr files and mobile backups can be combined:
  recovery-tool -keys key.pem signer-backup.zip extra.dr vault.json

Legacy ZIPs and legacy flat-nonce JSON each need a run of their own.
A bundle zip must have manifest.json at its root; see the README.

Flags:
`

// cleanupOnSignal handles SIGINT, SIGTERM and SIGHUP at any point of a CLI run: it records the
// signal with ui.Interrupt (which restores the terminal if a prompt is running, and keeps every
// prompt from starting or returning an answer afterwards), removes any export being written (no new
// one can start after that) and this run's temporary directory, then ends the process as the
// signal would have (see exitOnSignal). It returns a function that stops listening.
func cleanupOnSignal() func() {
	ch := make(chan os.Signal, 1)
	notifyHandled(ch)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-ch:
				num := signalNumber(sig)
				// Records the signal; if a prompt is running, puts the terminal back and keeps
				// the prompt from ever returning.
				restoreTerminal := ui.Interrupt(num)
				fileutils.RemovePartials()
				// The main goroutine may still be writing into the directory; try again briefly.
				for i := 0; i < 3 && tempdir.Cleanup() != nil; i++ {
					time.Sleep(50 * time.Millisecond)
				}
				if restoreTerminal != nil {
					// Again: a prompt that was just starting may have made the terminal raw since.
					restoreTerminal()
				}
				exitOnSignal(num)
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}

// notifyHandled relays SIGINT, SIGTERM and SIGHUP to ch, except a signal the tool was started
// with ignored: under nohup SIGHUP stays ignored, as it was before the tool handled signals.
func notifyHandled(ch chan<- os.Signal) {
	var sigs []os.Signal
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			sigs = append(sigs, sig)
		}
	}
	// With no signal listed, Notify would relay every signal.
	if len(sigs) > 0 {
		signal.Notify(ch, sigs...)
	}
}

// signalNumber gives the conventional number of a signal this tool handles.
func signalNumber(sig os.Signal) int {
	switch sig {
	case syscall.SIGTERM:
		return 15
	case syscall.SIGHUP:
		return 1
	}
	return 2
}

// launchWebInterface starts the http server and optionally opens the browser
func launchWebInterface(port int, noBrowser bool) {
	fmt.Println("Starting browser UI mode...")

	// Create and start the http server
	server, err := web.NewServer(web.ServerConfig{Port: port})
	if err != nil {
		fmt.Println(ui.PlainTextf("Failed to create http server: %v", err))
		return
	}

	// Set up a clean shutdown
	sigChan := make(chan os.Signal, 1)
	notifyHandled(sigChan)

	// Start the server
	url, err := server.Start()
	if err != nil {
		fmt.Println(ui.PlainTextf("Failed to start http server: %v", err))
		return
	}

	fmt.Println(ui.PlainTextf("Browser interface started at: %s", url))

	// Open the browser unless nobrowser flag is set
	if !noBrowser {
		fmt.Println("Opening browser...")
		if err := web.OpenBrowser(url); err != nil {
			fmt.Println(ui.PlainTextf("Could not open browser automatically. Please open %s in your browser.", url))
		}
	} else {
		fmt.Println(ui.PlainTextf("Browser not launched (--nobrowser flag set). Please open %s in your browser.", url))
	}

	fmt.Println("Browser interface is running. Press Ctrl+C to stop.")

	// Wait for interrupt signal
	sig := <-sigChan
	// End the process as the signal would have, once the deferred cleanup has run.
	ui.Interrupt(signalNumber(sig))

	fmt.Println("\nShutting down browser UI...")
	// A wallet export a request is still writing would be cut off: remove its partial file. No
	// new export can start after this.
	fileutils.RemovePartials()
	if err := server.Stop(); err != nil {
		fmt.Println(ui.PlainTextf("Error shutting down server: %v", err))
	}
}

// errPlaintextDeclined is returned when the user did not agree to the HD output CSV, which holds
// private keys in plain text.
var errPlaintextDeclined = errors.New("output CSV not written: it holds private keys in plain text and was not confirmed (answer yes, or pass -confirm-plaintext)")

// confirmPlaintextExport asks before plain-text keys are written; tests replace it.
var confirmPlaintextExport = ui.ConfirmPlaintextExport

// processHDAddressRecovery handles the HD address recovery workflow
// confirmed is -confirm-plaintext: the user agreed in advance to the plain-text output.
func processHDAddressRecovery(csvPath string, ecdsaSK, eddsaSK []byte, confirmed bool) error {
	fmt.Printf("\n%s%sHD Address Recovery%s\n", ui.AnsiCodes["bold"], ui.AnsiCodes["cyan"], ui.AnsiCodes["reset"])
	fmt.Printf("Processing CSV: %s\n", csvPath)

	// Parse input CSV
	records, err := hd.ParseCSV(csvPath)
	if err != nil {
		return fmt.Errorf("failed to parse CSV: %w", err)
	}

	fmt.Printf("Found %d address records to process\n", len(records))

	// Create deriver with recovered master keys
	deriver, err := hd.NewDeriver(ecdsaSK, eddsaSK)
	if err != nil {
		return fmt.Errorf("failed to create deriver: %w", err)
	}

	// Derive all child keys
	derivedRecords, err := deriver.DeriveAll(records)
	if err != nil {
		return err
	}

	// The output CSV holds private keys in plain text: say so before anything is written, say
	// louder when it is going to a folder that is likely to be copied off the machine, and write
	// nothing without a yes (or -confirm-plaintext). No terminal to ask on, or end of input, is a no.
	outputPath := hd.DeriveOutputPath(csvPath)
	shownPath := outputPath
	if abs, err := filepath.Abs(outputPath); err == nil {
		shownPath = abs
	}
	fmt.Println(ui.PlainTextf("⚠ %s will hold the derived private keys in plain text. Keep it on this machine, move the funds, then delete it.", shownPath))
	what, risky := fileutils.RiskyLocation(outputPath)
	if risky {
		fmt.Println(ui.PlainTextf("⚠ It is in what looks like %s, which may be copied off this machine. Move it to a folder that is not synced or shared.", what))
	}
	if !confirmed {
		if !risky {
			what = ""
		}
		if ok, err := confirmPlaintextExport(shownPath, what); err != nil || !ok {
			return errPlaintextDeclined
		}
	}
	if err := hd.WriteCSV(outputPath, derivedRecords); err != nil {
		return err // already says "failed to write output CSV"
	}

	fmt.Printf("%s%sSuccess!%s Recovered %d HD-derived keys to: %s\n",
		ui.AnsiCodes["bold"], ui.AnsiCodes["green"], ui.AnsiCodes["reset"],
		len(derivedRecords), outputPath)

	return nil
}
