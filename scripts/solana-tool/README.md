# Solana Recovery Tool

This tool allows you to recover and transfer SOL from a Solana wallet using a private key.

## Prerequisites

- Node.js (v16 or later)
- npm (v7 or later)

## Installation

1. Navigate to this directory:
   ```
   cd scripts/solana-tool
   ```

2. Install dependencies:
   ```
   npm install
   ```

## Usage

1. Run the tool:
   ```
   npm start
   ```

2. Follow the interactive prompts:
   - Select the network (Mainnet, Testnet, or Devnet)
   - Enter your private key (64 hex characters)
   - Check your wallet balance (optional)
   - Enter the destination address
   - Enter the amount of SOL to send
   - Confirm the transaction

## Security Notes

- This tool is designed to be run on a secure, offline computer.
- Never share your private key with anyone.
- The private key is not stored or transmitted anywhere.

## Entering the private key

The tool asks for the private key at a hidden prompt. To read it from a file instead, pass `--private-key-file <path>`; on macOS and Linux the file must have mode 600 (`chmod 600 <path>`). The key is not accepted on the command line (`--private-key` is rejected), so it never reaches your shell history or the process list. Enter the key only on the offline machine.
