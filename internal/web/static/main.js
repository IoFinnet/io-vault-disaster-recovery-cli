document.addEventListener('DOMContentLoaded', () => {
    // Element references
    const addFileBtn = document.getElementById('add-file');
    const filesContainer = document.getElementById('files-container');
    const zipFileInput = document.getElementById('zip-file');
    const zipFileName = document.getElementById('zip-file-name');
    const privateKeyFileInput = document.getElementById('private-key-file');
    const privateKeyFileName = document.getElementById('private-key-file-name');
    const signersContainer = document.getElementById('signers-container');
    const signerMnemonics = document.getElementById('signer-mnemonics');
    const nextToVaultsBtn = document.getElementById('next-to-vaults');
    const backToFilesBtn = document.getElementById('back-to-files');
    const recoverVaultBtn = document.getElementById('recover-vault');
    const startOverBtn = document.getElementById('start-over');
    const backFromErrorBtn = document.getElementById('back-from-error');
    const backToVaultsFromResultsBtn = document.getElementById('back-to-vaults-from-results');
    
    // Export options elements
    const exportWalletCheckbox = document.getElementById('export-wallet-checkbox');
    const exportOptionsContainer = document.getElementById('export-options');
    const exportFileInput = document.getElementById('export-file');
    const exportPasswordInput = document.getElementById('export-password');

    // HD addresses elements
    const hdAddressesCSVInput = document.getElementById('hd-addresses-csv');
    const hdCSVFileName = document.getElementById('hd-csv-file-name');
    const hdCSVClearBtn = document.getElementById('hd-csv-clear');
    
    // File input mode elements
    const jsonMode = document.getElementById('json-mode');
    const zipMode = document.getElementById('zip-mode');
    const modeRadios = document.querySelectorAll('input[name="file-type"]');

    // Step elements
    const steps = {
        files: document.getElementById('step-1'),
        vaults: document.getElementById('step-2'),
        results: document.getElementById('step-3')
    };
    
    // Track detected signer types from ZIP file
    let detectedSigners = [];

    // Loading and results elements
    const vaultsLoading = document.getElementById('vaults-loading');
    const vaultsContainer = document.getElementById('vaults-container');
    const vaultsList = document.getElementById('vaults-list');
    const recoveryLoading = document.getElementById('recovery-loading');
    const recoveryError = document.getElementById('recovery-error');
    const errorMessage = document.getElementById('error-message');
    const errorWarnings = document.getElementById('error-warnings');
    const filesErrorWarnings = document.getElementById('files-error-warnings');
    const recoveryResults = document.getElementById('recovery-results');

    // Current state
    let fileCounter = 1;
    let selectedVaultId = null;
    let selectedVaultName = null;

    // ==================
    // Event Listeners
    // ==================

    // Export wallet checkbox
    exportWalletCheckbox.addEventListener('change', function() {
        if (this.checked) {
            exportOptionsContainer.style.display = 'block';
            // Set focus to the filename field
            exportFileInput.focus();
        } else {
            exportOptionsContainer.style.display = 'none';
            // Clear fields when unchecked
            exportFileInput.value = '';
            exportPasswordInput.value = '';
        }
    });

    // Add file button (for JSON mode)
    addFileBtn.addEventListener('click', addFileInput);
    
    // File input mode selection (JSON vs ZIP)
    modeRadios.forEach(radio => {
        radio.addEventListener('change', () => {
            const mode = radio.value;
            if (mode === 'json') {
                jsonMode.classList.add('active');
                zipMode.classList.remove('active');
            } else { // zip mode
                jsonMode.classList.remove('active');
                zipMode.classList.add('active');
            }
        });
    });
    
    // ZIP file selection and processing
    zipFileInput.addEventListener('change', handleZipFileSelection);

    // Private key (ML-KEM-768 PEM) file selection, needed to decrypt any Virtual Signer .dr files
    privateKeyFileInput.addEventListener('change', () => {
        privateKeyFileName.textContent = privateKeyFileInput.files.length > 0
            ? privateKeyFileInput.files[0].name
            : 'No file selected';
    });

    // HD addresses CSV file selection
    hdAddressesCSVInput.addEventListener('change', () => {
        if (hdAddressesCSVInput.files.length > 0) {
            hdCSVFileName.textContent = hdAddressesCSVInput.files[0].name;
            hdCSVClearBtn.style.display = 'inline-block';
        } else {
            hdCSVFileName.textContent = 'No CSV file selected';
            hdCSVClearBtn.style.display = 'none';
        }
    });

    // HD addresses CSV clear button
    hdCSVClearBtn.addEventListener('click', () => {
        hdAddressesCSVInput.value = '';
        hdCSVFileName.textContent = 'No CSV file selected';
        hdCSVClearBtn.style.display = 'none';
    });

    // Next button to go to vaults list
    nextToVaultsBtn.addEventListener('click', () => {
        displayWarnings(filesErrorWarnings, filesErrorWarnings, [], 'block');
        const activeMode = document.querySelector('input[name="file-type"]:checked').value;
        if (activeMode === 'json') {
            if (validateJsonFilesAndMnemonics()) {
                showStep('vaults');
                loadVaults();
            }
        } else { // zip mode
            if (validateZipFileAndMnemonics()) {
                showStep('vaults');
                loadVaults();
            }
        }
    });

    // Back button from vaults to files
    backToFilesBtn.addEventListener('click', () => {
        showStep('files');
    });

    // Recover vault button
    recoverVaultBtn.addEventListener('click', () => {
        if (!selectedVaultId) {
            alert('Please select a vault to recover');
            return;
        }
        
        // Validate export fields if checkbox is checked
        if (exportWalletCheckbox.checked) {
            if (!exportFileInput.value.trim()) {
                alert('Please enter a filename for the exported wallet file');
                exportFileInput.focus();
                return;
            }
            
            if (!exportPasswordInput.value) {
                alert('Please enter a complex password for the exported wallet file');
                exportPasswordInput.focus();
                return;
            }
        }
        
        showStep('results');
        recoverVault();
    });

    // Start over button
    startOverBtn.addEventListener('click', () => {
        resetState();
        showStep('files');
    });

    // Back button from error
    backFromErrorBtn.addEventListener('click', () => {
        showStep('vaults');
        recoveryError.style.display = 'none';
    });
    
    // Back to vault selection from results
    backToVaultsFromResultsBtn.addEventListener('click', () => {
        showStep('vaults');
    });

    // Initialize copy buttons
    document.querySelectorAll('.copy-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const targetId = btn.getAttribute('data-target');
            const targetElement = document.getElementById(targetId);
            copyToClipboard(targetElement.textContent);

            // Change button text briefly
            const originalText = btn.textContent;
            btn.textContent = 'Copied!';
            setTimeout(() => {
                btn.textContent = originalText;
            }, 1500);
        });
    });

    // ==================
    // Functions
    // ==================

    // Show a specific step and hide others
    function showStep(stepName) {
        Object.entries(steps).forEach(([name, element]) => {
            if (name === stepName) {
                element.classList.add('active');
            } else {
                element.classList.remove('active');
            }
        });
    }

    // Add a new file input group
    function addFileInput() {
        fileCounter++;

        const fileGroup = document.createElement('div');
        fileGroup.className = 'file-input-group';
        fileGroup.dataset.index = fileCounter;

        fileGroup.innerHTML = `
            <div class="file-upload">
                <label for="file-${fileCounter}">Select JSON or .dr File</label>
                <input type="file" id="file-${fileCounter}" class="file-input" accept=".json,.dr">
                <span class="file-name">No file selected</span>
            </div>
            <div class="mnemonic-input">
                <label for="mnemonic-${fileCounter}">24-word Mnemonic Phrase (not needed for a .dr file)</label>
                <textarea id="mnemonic-${fileCounter}" class="mnemonic" rows="3" placeholder="Enter your 24-word mnemonic phrase for this file..."></textarea>
            </div>
            <button class="remove-file" data-index="${fileCounter}">✕</button>
        `;

        filesContainer.appendChild(fileGroup);

        // Add event listener for the new file input
        const fileInput = document.getElementById(`file-${fileCounter}`);
        fileInput.addEventListener('change', handleFileSelection);

        // Add event listener for the remove button
        const removeBtn = fileGroup.querySelector('.remove-file');
        removeBtn.addEventListener('click', removeFileInput);
    }

    // Remove a file input group
    function removeFileInput(event) {
        const index = event.target.dataset.index;
        const fileGroup = document.querySelector(`.file-input-group[data-index="${index}"]`);

        // Only allow removal if there's more than one file input
        if (document.querySelectorAll('.file-input-group').length > 1) {
            fileGroup.remove();
        }
    }

    // Handle file selection event
    function handleFileSelection(event) {
        const fileInput = event.target;
        const fileName = fileInput.files[0]?.name || 'No file selected';
        const fileNameEl = fileInput.parentElement.querySelector('.file-name');
        fileNameEl.textContent = fileName;
    }

    // Add event listeners to initial file input
    function initializeFileInputs() {
        document.querySelectorAll('.file-input').forEach(input => {
            input.addEventListener('change', handleFileSelection);
        });

        document.querySelectorAll('.remove-file').forEach(btn => {
            btn.addEventListener('click', removeFileInput);
        });
        
        // Clear error message when a file is selected or mnemonic is entered
        const errorContainer = document.getElementById('files-error');
        
        document.querySelectorAll('.file-input, .mnemonic').forEach(input => {
            input.addEventListener('change', () => {
                errorContainer.style.display = 'none';
            });
        });
        
        document.querySelectorAll('.mnemonic').forEach(textarea => {
            textarea.addEventListener('input', () => {
                errorContainer.style.display = 'none';
            });
        });
    }

    // Handle ZIP file selection and detect signers
    function handleZipFileSelection(event) {
        const files = event.target.files;
        if (!files || files.length === 0) {
            zipFileName.textContent = 'No ZIP files selected';
            signersContainer.style.display = 'none';
            return;
        }
        
        const fileNames = Array.from(files).map(file => file.name).join(', ');
        zipFileName.textContent = files.length === 1 ? fileNames : `${files.length} ZIP files selected`;
        
        // Basic validation that all files are ZIP files
        let allZips = true;
        let nonZipFile = '';
        
        for (const file of files) {
            const fileName = file.name.toLowerCase();
            if (!fileName.endsWith('.zip')) {
                allZips = false;
                nonZipFile = file.name;
                break;
            }
        }
        
        if (!allZips) {
            showError(`Selected file '${nonZipFile}' is not a ZIP archive. Please select only .zip files.`);
            signersContainer.style.display = 'none';
            return;
        }
        
        // Show loading state
        signersContainer.style.display = 'block';
        signerMnemonics.innerHTML = '<div class="loading-signers">Loading signer files from ZIP archives...</div>';
        
        // Upload all ZIP files to the server to get the combined list of files
        const formData = new FormData();
        
        // Add all ZIP files to the form data
        for (const zipFile of files) {
            formData.append('zipFile', zipFile);
        }
        
        fetch('/api/list-zip-files', {
            method: 'POST',
            body: formData
        })
        .then(response => {
            if (!response.ok) {
                // A preview that finds no files comes as JSON with what the bundles' manifests
                // say about them (a share the signer left out as file-too-large).
                const isJSON = (response.headers.get('Content-Type') || '').startsWith('application/json');
                return (isJSON ? response.json() : response.text().then(text => ({ error: text })))
                    .then(body => {
                        const error = new Error(body.error);
                        error.warnings = body.warnings;
                        throw error;
                    });
            }
            return response.json();
        })
        .then(files => {
            // Clear previous signers
            detectedSigners = files;
            signerMnemonics.innerHTML = '';
            
            if (files.length === 0) {
                signerMnemonics.innerHTML = '<div class="no-signers-found">No JSON or .dr files found in ZIP archive.</div>';
                return;
            }

            // Create mnemonic inputs for each detected signer. Virtual Signer .dr files are
            // decrypted with the shared ML-KEM-768 private key (see private-key-file), not a
            // per-file mnemonic, so they get a simpler group with no mnemonic textarea.
            detectedSigners.forEach(signer => {
                const signerGroup = document.createElement('div');
                signerGroup.className = 'signer-mnemonic-group';
                signerGroup.dataset.filename = signer;

                const isDRFile = signer.toLowerCase().endsWith('.dr');
                signerGroup.dataset.isDr = isDRFile ? 'true' : 'false';

                // Extract the significant part for the ID
                const signerId = isDRFile ? signer.slice(0, -3) : signer.replace('.json', '');

                // Truncate long filenames for the label (keeping full name in display)
                const truncatedName = signer.length > 40 ? signer.substring(0, 37) + '...' : signer;

                if (isDRFile) {
                    signerGroup.innerHTML = `
                        <div class="signer-header">
                            <label class="signer-checkbox-label">
                                <input type="checkbox" class="signer-checkbox" data-signer-id="${escapeHTML(signerId)}" checked>
                                <div class="signer-file-name">${escapeHTML(signer)}</div>
                            </label>
                        </div>
                        <p class="note">Virtual Signer .dr file — decrypted with the private key above, no mnemonic needed.</p>
                        <input type="hidden" name="enabled-${escapeHTML(signerId)}" value="true" class="signer-enabled">
                    `;
                } else {
                    signerGroup.innerHTML = `
                        <div class="signer-header">
                            <label class="signer-checkbox-label">
                                <input type="checkbox" class="signer-checkbox" data-signer-id="${escapeHTML(signerId)}" checked>
                                <div class="signer-file-name">${escapeHTML(signer)}</div>
                            </label>
                        </div>
                        <div class="mnemonic-input">
                            <label for="mnemonic-${escapeHTML(signerId)}">24-word Mnemonic Phrase for ${escapeHTML(truncatedName)}</label>
                            <textarea id="mnemonic-${escapeHTML(signerId)}" class="mnemonic zip-mnemonic" rows="3"
                                placeholder="Enter the 24-word mnemonic phrase..."></textarea>
                            <input type="hidden" name="filename-${escapeHTML(signerId)}" value="${escapeHTML(signer)}">
                            <input type="hidden" name="enabled-${escapeHTML(signerId)}" value="true" class="signer-enabled">
                        </div>
                    `;
                }

                signerMnemonics.appendChild(signerGroup);

                // Add event listener for checkbox
                const checkbox = signerGroup.querySelector('.signer-checkbox');
                checkbox.addEventListener('change', function() {
                    const enabledInput = signerGroup.querySelector('.signer-enabled');
                    enabledInput.value = this.checked ? "true" : "false";

                    if (isDRFile) {
                        signerGroup.classList.toggle('disabled', !this.checked);
                        return;
                    }

                    const signerId = this.getAttribute('data-signer-id');
                    const textarea = document.getElementById(`mnemonic-${signerId}`);
                    if (this.checked) {
                        // Enable the textarea
                        textarea.disabled = false;
                        signerGroup.classList.remove('disabled');
                    } else {
                        // Disable the textarea
                        textarea.disabled = true;
                        signerGroup.classList.add('disabled');
                    }
                });
            });
        })
        .catch(error => {
            // Show error in the signers container
            signerMnemonics.innerHTML = `
                <div class="zip-error">
                    <div class="error-icon">⚠</div>
                    <div class="error-message">${escapeHTML(error.message)}</div>
                </div>
                <ul class="warning-list" style="display: none;"></ul>
            `;
            const warningList = signerMnemonics.querySelector('.warning-list');
            displayWarnings(warningList, warningList, error.warnings, 'block');
        });
    }

    // Validate JSON files and mnemonics before proceeding
    function validateJsonFilesAndMnemonics() {
        const fileInputs = document.querySelectorAll('.file-input');
        const mnemonicInputs = document.querySelectorAll('#json-mode .mnemonic');
        const errorContainer = document.getElementById('files-error');
        const errorMessage = document.getElementById('files-error-message');

        // Hide previous error messages
        errorContainer.style.display = 'none';
        
        // Check if at least one file is selected
        let hasFile = false;
        fileInputs.forEach(input => {
            if (input.files.length > 0) {
                hasFile = true;
            }
        });

        if (!hasFile) {
            errorMessage.textContent = 'Please select at least one JSON or .dr vault file';
            errorContainer.style.display = 'flex';
            return false;
        }

        // Check if all files are JSON or .dr files
        let foundUnsupportedFile = false;
        let unsupportedFileName = '';

        fileInputs.forEach(input => {
            if (input.files.length > 0) {
                const fileName = input.files[0].name.toLowerCase();
                if (!fileName.endsWith('.json') && !fileName.endsWith('.dr')) {
                    foundUnsupportedFile = true;
                    unsupportedFileName = input.files[0].name;
                    return;
                }
            }
        });

        if (foundUnsupportedFile) {
            errorMessage.textContent = `Only JSON and .dr files are allowed in this mode. Found unsupported file: ${unsupportedFileName}`;
            errorContainer.style.display = 'flex';
            return false;
        }

        // Check if a private key was supplied when any .dr file is present — needed to decrypt it.
        const hasDRFile = Array.from(fileInputs).some(input =>
            input.files.length > 0 && input.files[0].name.toLowerCase().endsWith('.dr'));
        if (hasDRFile && privateKeyFileInput.files.length === 0) {
            errorMessage.textContent = 'Please select the ML-KEM-768 private key PEM file, required to decrypt the selected .dr file(s)';
            errorContainer.style.display = 'flex';
            return false;
        }

        // Check if each JSON file has a corresponding mnemonic — .dr files don't need one, since
        // they're decrypted with the shared private key instead.
        let valid = true;
        fileInputs.forEach((input, index) => {
            if (input.files.length > 0 && !input.files[0].name.toLowerCase().endsWith('.dr')) {
                const mnemonic = mnemonicInputs[index].value.trim();
                if (!mnemonic) {
                    errorMessage.textContent = `Please enter the mnemonic phrase for ${input.files[0].name}`;
                    errorContainer.style.display = 'flex';
                    valid = false;
                    return;
                }

                // Basic validation for mnemonic (24 words)
                const words = mnemonic.split(/\s+/);
                if (words.length !== 24) {
                    errorMessage.textContent = `The mnemonic phrase for ${input.files[0].name} should contain 24 words (found ${words.length})`;
                    errorContainer.style.display = 'flex';
                    valid = false;
                    return;
                }
            }
        });

        return valid;
    }
    
    // Validate ZIP files and their mnemonics before proceeding
    function validateZipFileAndMnemonics() {
        const errorContainer = document.getElementById('files-error');
        const errorMessage = document.getElementById('files-error-message');
        
        // Hide previous error messages
        errorContainer.style.display = 'none';
        
        // Check if ZIP files are selected
        if (!zipFileInput.files.length) {
            errorMessage.textContent = 'Please select one or more ZIP files containing vault JSON files';
            errorContainer.style.display = 'flex';
            return false;
        }
        
        // Check if mnemonics are provided for all selected signers (.dr signers need none — they
        // decrypt with the shared private key checked below instead)
        const signerGroups = document.querySelectorAll('.signer-mnemonic-group');
        let valid = true;
        let atLeastOneSelected = false;
        let hasSelectedDRFile = false;

        signerGroups.forEach((group) => {
            const checkbox = group.querySelector('.signer-checkbox');
            if (!checkbox.checked) {
                return; // Skip unchecked signers
            }

            atLeastOneSelected = true;

            if (group.dataset.isDr === 'true') {
                hasSelectedDRFile = true;
                return;
            }

            const signerId = checkbox.getAttribute('data-signer-id');
            const textarea = document.getElementById(`mnemonic-${signerId}`);
            const mnemonic = textarea.value.trim();
            const signerName = group.querySelector('.signer-file-name').textContent;

            if (!mnemonic) {
                errorMessage.textContent = `Please enter the mnemonic phrase for ${signerName}`;
                errorContainer.style.display = 'flex';
                valid = false;
                return;
            }

            // Basic validation for mnemonic (24 words)
            const words = mnemonic.split(/\s+/);
            if (words.length !== 24) {
                errorMessage.textContent = `The mnemonic phrase for ${signerName} should contain 24 words (found ${words.length})`;
                errorContainer.style.display = 'flex';
                valid = false;
                return;
            }
        });

        if (!atLeastOneSelected) {
            errorMessage.textContent = 'Please select at least one signer from the ZIP file';
            errorContainer.style.display = 'flex';
            return false;
        }

        if (valid && hasSelectedDRFile && privateKeyFileInput.files.length === 0) {
            errorMessage.textContent = 'Please select the ML-KEM-768 private key PEM file, required to decrypt the selected .dr file(s)';
            errorContainer.style.display = 'flex';
            return false;
        }

        return valid;
    }
    
    // Show an error message in the error container
    function showError(message) {
        const errorContainer = document.getElementById('files-error');
        const errorMessage = document.getElementById('files-error-message');
        
        errorMessage.textContent = message;
        displayWarnings(filesErrorWarnings, filesErrorWarnings, [], 'block');
        errorContainer.style.display = 'flex';
    }

    // Append the selected vault files and their mnemonics to formData, for whichever mode
    // (individual JSON/.dr files, or ZIP archives) is currently active. Shared by loadVaults()
    // and recoverVault() so both endpoints see identical file/mnemonic handling. Virtual Signer
    // .dr files carry no mnemonic — they're decrypted with the private key appended separately
    // by appendPrivateKeyToFormData.
    function appendFilesAndMnemonicsToFormData(formData) {
        const activeMode = document.querySelector('input[name="file-type"]:checked').value;

        if (activeMode === 'json') {
            // JSON mode: Add individual JSON/.dr files and mnemonics (.dr files have none)
            document.querySelectorAll('.file-input').forEach((input, index) => {
                if (input.files.length > 0) {
                    formData.append('files', input.files[0]);
                    if (!input.files[0].name.toLowerCase().endsWith('.dr')) {
                        const mnemonicInput = document.querySelectorAll('#json-mode .mnemonic')[index];
                        formData.append('mnemonics', mnemonicInput.value.trim());
                    }
                }
            });
        } else {
            // ZIP mode: Add ZIP files and signer mnemonics
            if (zipFileInput.files.length > 0) {
                // Add all ZIP files
                for (const zipFile of zipFileInput.files) {
                    formData.append('files', zipFile);
                }

                // Add mnemonics for detected signers (only if enabled); .dr signer groups have
                // no mnemonic to send.
                document.querySelectorAll('.signer-mnemonic-group').forEach((group) => {
                    const checkbox = group.querySelector('.signer-checkbox');

                    // Only include enabled signers
                    if (!checkbox.checked) {
                        return;
                    }

                    const signerId = checkbox.getAttribute('data-signer-id');
                    formData.append(`filename_${signerId}`, group.dataset.filename);

                    if (group.dataset.isDr === 'true') {
                        return;
                    }

                    const textarea = document.getElementById(`mnemonic-${signerId}`);
                    formData.append(`mnemonic_${signerId}`, textarea.value.trim());
                });
            }
        }
    }

    // Append the ML-KEM-768 private key PEM to formData, if the user selected one — needed to
    // decrypt any Virtual Signer .dr files among the selected inputs.
    function appendPrivateKeyToFormData(formData) {
        if (privateKeyFileInput.files.length > 0) {
            formData.append('privateKeyFile', privateKeyFileInput.files[0]);
        }
    }

    // Load vaults from the selected files
    function loadVaults() {
        // Get error container references
        const errorContainer = document.getElementById('files-error');
        const errorMessage = document.getElementById('files-error-message');
        
        // Hide any previous error messages
        errorContainer.style.display = 'none';
        
        // Show loading indicator
        vaultsLoading.style.display = 'block';
        vaultsContainer.style.display = 'none';

        // Create form data with files, mnemonics, and the private key (if any .dr file needs one)
        const formData = new FormData();
        // The key first: the server keeps the first 10 MiB of an upload in memory and refuses a
        // key that came after enough backup files to be written to a temporary file.
        appendPrivateKeyToFormData(formData);
        appendFilesAndMnemonicsToFormData(formData);

        // Send the API request
        fetch('/api/list-vaults', {
            method: 'POST',
            body: formData
        })
            .then(response => {
                if (!response.ok) {
                    // A failed listing comes as JSON with the warnings that may explain it (a
                    // bundle file that does not match its manifest and fails to decrypt).
                    const isJSON = (response.headers.get('Content-Type') || '').startsWith('application/json');
                    return (isJSON ? response.json() : response.text().then(text => ({ error: text })))
                        .then(body => {
                            const error = new Error(body.error);
                            error.warnings = body.warnings;
                            throw error;
                        });
                }
                return response.json();
            })
            .then(vaults => {
                displayVaults(vaults);
                vaultsLoading.style.display = 'none';
                vaultsContainer.style.display = 'block';
            })
            .catch(error => {
                // Hide loading indicator
                vaultsLoading.style.display = 'none';
                
                // Show inline error message and go back to step 1
                errorMessage.textContent = `Error loading vaults: ${error.message}`;
                displayWarnings(filesErrorWarnings, filesErrorWarnings, error.warnings, 'block');
                errorContainer.style.display = 'flex';
                showStep('files');
            });
    }

    // Display vaults in the table
    function displayVaults(vaults) {
        vaultsList.innerHTML = '';

        if (!vaults || vaults.length === 0) {
            // Go back to step 1 and show an error message
            const errorContainer = document.getElementById('files-error');
            const errorMessage = document.getElementById('files-error-message');
            
            errorMessage.textContent = 'No vaults found in the provided files. Please check your files and mnemonics.';
            errorContainer.style.display = 'flex';
            showStep('files');
            return;
        }

        vaults.forEach(vault => {
            const row = document.createElement('tr');

            row.innerHTML = `
                <td>${escapeHTML(vault.Name)}</td>
                <td>${escapeHTML(vault.VaultID)}</td>
                <td>${escapeHTML(vault.Quorum)}</td>
                <td>${escapeHTML(vault.NumberOfShares)}</td>
                <td><button class="select-vault-btn" data-id="${escapeHTML(vault.VaultID)}">Select</button></td>
            `;

            vaultsList.appendChild(row);
        });

        // Add event listeners to select buttons
        document.querySelectorAll('.select-vault-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                // Store selected vault ID and name
                selectedVaultId = btn.dataset.id;
                const row = btn.closest('tr');
                selectedVaultName = row.querySelector('td:first-child').textContent;

                // Highlight the selected row and button
                document.querySelectorAll('#vaults-list tr').forEach(row => {
                    row.classList.remove('selected');
                });
                document.querySelectorAll('.select-vault-btn').forEach(button => {
                    button.classList.remove('selected');
                    button.textContent = 'Select';
                });
                
                row.classList.add('selected');
                btn.classList.add('selected');
                btn.textContent = 'Selected';
            });
        });
    }

    // Recover the selected vault
    function recoverVault() {
        recoveryLoading.style.display = 'block';
        recoveryResults.style.display = 'none';
        recoveryError.style.display = 'none';

        // Create form data with files, mnemonics, the private key, and options
        const formData = new FormData();
        // The key first: the server keeps the first 10 MiB of an upload in memory and refuses a
        // key that came after enough backup files to be written to a temporary file.
        appendPrivateKeyToFormData(formData);
        appendFilesAndMnemonicsToFormData(formData);

        // Add vault ID and advanced options
        formData.append('vaultId', selectedVaultId);

        const nonceOverride = document.getElementById('nonce-override').value;
        if (nonceOverride) {
            formData.append('nonceOverride', nonceOverride);
        }

        const quorumOverride = document.getElementById('quorum-override').value;
        if (quorumOverride) {
            formData.append('quorumOverride', quorumOverride);
        }

        const password = document.getElementById('export-password').value;
        if (password) {
            formData.append('password', password);
        }

        const exportFile = document.getElementById('export-file').value;
        if (exportFile) {
            formData.append('exportFile', exportFile);
        }

        // Add HD addresses CSV if provided
        if (hdAddressesCSVInput.files.length > 0) {
            formData.append('hdAddressesCSV', hdAddressesCSVInput.files[0]);
        }

        // Send the API request
        fetch('/api/recover', {
            method: 'POST',
            body: formData
        })
            .then(response => {
                if (!response.ok) {
                    return response.text().then(text => {
                        throw new Error(text);
                    });
                }
                return response.json();
            })
            .then(result => {
                recoveryLoading.style.display = 'none';

                if (result.success) {
                    displayRecoveryResults(result);
                    recoveryResults.style.display = 'block';
                } else {
                    errorMessage.textContent = result.errorMessage;
                    displayWarnings(errorWarnings, errorWarnings, result.warnings, 'block');
                    recoveryError.style.display = 'block';
                }
            })
            .catch(error => {
                recoveryLoading.style.display = 'none';
                errorMessage.textContent = error.message;
                displayWarnings(errorWarnings, errorWarnings, [], 'block');
                recoveryError.style.display = 'block';
            });
    }

    // Show the recovery warnings (shares ignored as duplicates, an older reshare used, dropped
    // input, a bundle manifest not used or not matching its files). Each line starts with its
    // warning code in brackets. Lines are set as text: they can carry names from an untrusted
    // archive.
    function displayWarnings(box, list, warnings, display) {
        list.innerHTML = '';
        (warnings || []).forEach(warning => {
            const item = document.createElement('li');
            item.textContent = warning;
            list.appendChild(item);
        });
        box.style.display = list.children.length > 0 ? display : 'none';
    }

    // Display recovery results
    function displayRecoveryResults(result) {
        // Display vault information
        document.getElementById('vault-name').textContent = selectedVaultName || 'Unknown';
        document.getElementById('vault-id').textContent = selectedVaultId || 'Unknown';
        displayWarnings(document.getElementById('recovery-warnings'), document.getElementById('recovery-warnings-list'), result.warnings, 'flex');
        
        // Fill in all the key display elements
        document.getElementById('eth-address').textContent = result.address;
        document.getElementById('ecdsa-private-key').textContent = result.ecdsaPrivateKey;
        document.getElementById('testnet-wif').textContent = result.testnetWIF;
        document.getElementById('mainnet-wif').textContent = result.mainnetWIF;

        // EdDSA related fields (may not be present for older vaults)
        const eddsaSection = document.getElementById('eddsa-section');

        if (result.eddsaPrivateKey) {
            document.getElementById('eddsa-private-key').textContent = result.eddsaPrivateKey;
            document.getElementById('eddsa-public-key').textContent = result.eddsaPublicKey || 'N/A';
            document.getElementById('xrpl-address').textContent = result.xrplAddress || 'N/A';
            document.getElementById('solana-address').textContent = result.solanaAddress || 'N/A';

            eddsaSection.style.display = 'block';
        } else {
            eddsaSection.style.display = 'none';
        }

        // Check if a wallet file was exported
        const exportConfirmation = document.getElementById('wallet-export-confirmation');
        const exportedFilename = document.getElementById('exported-filename');
        
        // If the wallet export checkbox was checked and the filename was provided
        const exportFile = document.getElementById('export-file').value;
        if (exportWalletCheckbox.checked && exportFile) {
            exportedFilename.textContent = exportFile;
            exportConfirmation.style.display = 'flex';
        } else {
            exportConfirmation.style.display = 'none';
        }

        // Display HD addresses if present
        displayHDAddresses(result.hdAddresses, result.hdError);
    }

    // Display HD derived addresses in the results table
    function displayHDAddresses(hdAddresses, hdError) {
        const hdErrorBox = document.getElementById('hd-addresses-error');
        document.getElementById('hd-addresses-error-message').textContent = hdError || '';
        hdErrorBox.style.display = hdError ? 'flex' : 'none';

        const hdSection = document.getElementById('hd-addresses-section');
        const hdList = document.getElementById('hd-addresses-list');
        const copyBtn = document.getElementById('copy-hd-addresses');

        // Clear previous entries
        hdList.innerHTML = '';

        if (!hdAddresses || hdAddresses.length === 0) {
            hdSection.style.display = 'none';
            return;
        }

        // Show the section and populate the table
        hdSection.style.display = 'block';

        hdAddresses.forEach(addr => {
            const row = document.createElement('tr');

            // Create cells with copy functionality for sensitive data
            // Truncate long values for display, with full value in title for hover
            row.innerHTML = `
                <td class="hd-address" title="${escapeHTML(addr.address)}">${escapeHTML(truncateMiddle(addr.address, 4, 4))}</td>
                <td class="hd-path">${escapeHTML(addr.path)}</td>
                <td class="hd-algorithm">${escapeHTML(addr.algorithm)}</td>
                <td class="hd-curve">${escapeHTML(addr.curve)}</td>
                <td class="hd-pubkey">
                    <div class="key-cell" title="${escapeHTML(addr.publicKey)}">
                        <span class="key-value">${escapeHTML(truncateMiddle(addr.publicKey, 6, 6))}</span>
                        <button class="copy-btn-small" data-value="${escapeHTML(addr.publicKey)}">Copy</button>
                    </div>
                </td>
                <td class="hd-privkey">
                    <div class="key-cell sensitive">
                        <span class="key-value">${escapeHTML(truncateMiddle(addr.privateKey, 6, 6))}</span>
                        <button class="copy-btn-small" data-value="${escapeHTML(addr.privateKey)}">Copy</button>
                    </div>
                </td>
                <td class="hd-wif">${addr.wif ? `
                    <div class="key-cell sensitive" title="${escapeHTML(addr.wif)}">
                        <span class="key-value">${escapeHTML(truncateMiddle(addr.wif, 6, 6))}</span>
                        <button class="copy-btn-small" data-value="${escapeHTML(addr.wif)}">Copy</button>
                    </div>` : '—'}
                </td>
            `;

            hdList.appendChild(row);
        });

        // Add click handlers for copy buttons in HD table
        hdList.querySelectorAll('.copy-btn-small').forEach(btn => {
            btn.addEventListener('click', () => {
                const value = btn.getAttribute('data-value');
                copyToClipboard(value);

                const originalText = btn.textContent;
                btn.textContent = 'Copied!';
                setTimeout(() => {
                    btn.textContent = originalText;
                }, 1500);
            });
        });

        // Add click handler for "Copy All" button
        copyBtn.onclick = () => {
            // Create CSV-style output
            const escapeCSV = (val) => {
                const str = String(val);
                if (str.includes(',') || str.includes('"') || str.includes('\n')) {
                    return '"' + str.replace(/"/g, '""') + '"';
                }
                return str;
            };
            let csvContent = 'address,path,algorithm,curve,publicKey,privateKey,wif\n';
            hdAddresses.forEach(addr => {
                csvContent += `${escapeCSV(addr.address)},${escapeCSV(addr.path)},${escapeCSV(addr.algorithm)},${escapeCSV(addr.curve)},${escapeCSV(addr.publicKey)},${escapeCSV(addr.privateKey)},${escapeCSV(addr.wif || '')}\n`;
            });

            copyToClipboard(csvContent);

            const originalText = copyBtn.textContent;
            copyBtn.textContent = 'Copied to Clipboard!';
            setTimeout(() => {
                copyBtn.textContent = originalText;
            }, 1500);
        };
    }

    // Reset the application state
    function resetState() {
        // Hide error message
        document.getElementById('files-error').style.display = 'none';
        
        // Reset to JSON mode
        document.querySelector('input[name="file-type"][value="json"]').checked = true;
        jsonMode.classList.add('active');
        zipMode.classList.remove('active');
        
        // Clear JSON files
        filesContainer.innerHTML = `
            <div class="file-input-group" data-index="1">
                <div class="file-upload">
                    <label for="file-1">Select JSON or .dr File</label>
                    <input type="file" id="file-1" class="file-input" accept=".json,.dr">
                    <span class="file-name">No file selected</span>
                </div>
                <div class="mnemonic-input">
                    <label for="mnemonic-1">24-word Mnemonic Phrase (not needed for a .dr file)</label>
                    <textarea id="mnemonic-1" class="mnemonic" rows="3" placeholder="Enter your 24-word mnemonic phrase for this file..."></textarea>
                </div>
                <button class="remove-file" data-index="1">✕</button>
            </div>
        `;

        // Clear ZIP file input
        zipFileInput.value = '';
        zipFileName.textContent = 'No ZIP file selected';
        signersContainer.style.display = 'none';
        signerMnemonics.innerHTML = '';
        detectedSigners = [];

        // Clear the private key file input
        privateKeyFileInput.value = '';
        privateKeyFileName.textContent = 'No file selected';

        // Reset file counter
        fileCounter = 1;

        // Reset selected vault
        selectedVaultId = null;
        selectedVaultName = null;
        
        // Clear any selected vault UI elements
        document.querySelectorAll('#vaults-list tr').forEach(row => {
            row.classList.remove('selected');
        });
        document.querySelectorAll('.select-vault-btn').forEach(button => {
            button.classList.remove('selected');
            button.textContent = 'Select';
        });

        // Clear advanced options
        document.getElementById('nonce-override').value = '';
        document.getElementById('quorum-override').value = '';
        document.getElementById('export-password').value = '';
        document.getElementById('export-file').value = '';
        document.getElementById('export-wallet-checkbox').checked = false;
        document.getElementById('export-options').style.display = 'none';

        // Clear HD addresses CSV
        hdAddressesCSVInput.value = '';
        hdCSVFileName.textContent = 'No CSV file selected';
        hdCSVClearBtn.style.display = 'none';

        // Initialize file input event listeners
        initializeFileInputs();
    }

    // Copy text to clipboard
    function copyToClipboard(text) {
        const textArea = document.createElement('textarea');
        textArea.value = text;
        document.body.appendChild(textArea);
        textArea.select();
        document.execCommand('copy');
        document.body.removeChild(textArea);
    }

    // Escape HTML to prevent XSS
    function escapeHTML(str) {
        if (typeof str !== 'string') {
            return str;
        }
        return str
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    // Truncate long strings to show first N and last N characters with ellipsis
    function truncateMiddle(str, startChars = 4, endChars = 4) {
        if (!str || str.length <= startChars + endChars + 3) {
            return str;
        }
        return str.slice(0, startChars) + '…' + str.slice(-endChars);
    }

    // Initialize file input event listeners
    initializeFileInputs();
});
