// Building and signing a SOL transfer with a raw Ed25519 scalar. Nothing in this file touches the
// network or the console, so the tests can call it with fixed inputs (see test/sign.test.ts).
import { PublicKey, SystemProgram, Transaction } from '@solana/web3.js';
import { webcrypto } from 'crypto';
import * as ed from '@noble/ed25519';
import { bytesToNumberBE, bytesToNumberLE, numberToBytesLE } from '@noble/curves/abstract/utils';

/**
 * Creates a Solana keypair from a private key.
 * @param privateKeyHex - The private key in hex format.
 * @returns A custom object with the correctly derived Solana public key and address.
 */
export function createKeypairFromPrivateKey(privateKeyHex: string): { publicKey: PublicKey, address: string } {
  const privateKeyBytes = Buffer.from(privateKeyHex, 'hex');

  // Validate private key length (32 bytes for Ed25519)
  if (privateKeyBytes.length !== 32) {
    throw new Error('Private key must be 32 bytes');
  }

  // Calculate public key directly from private key scalar using BASE point multiplication
  const publicKeyBytes = ed.ExtendedPoint.BASE.multiply(bytesToNumberBE(privateKeyBytes)).toRawBytes();

  // Create a public key object directly
  const publicKey = new PublicKey(Buffer.from(publicKeyBytes));

  // Return object with the public key and address
  return {
    publicKey: publicKey,
    address: publicKey.toBase58()
  };
}

/** Everything the network would otherwise provide, plus the transfer itself. */
export interface TransferParams {
  privateKeyHex: string;
  destination: string;
  lamports: number;
  recentBlockhash: string;
  /** Only stored on the Transaction object for confirmation; it is not part of the signed bytes. */
  lastValidBlockHeight?: number;
}

export interface SignedTransfer {
  transaction: Transaction;
  /** The bytes that were signed (the serialized transaction message). */
  messageBytes: Buffer;
  /** 64-byte Ed25519 signature (R || S). */
  signature: Buffer;
  /** The signed transaction in wire format, ready to broadcast. */
  rawTransaction: Buffer;
}

/**
 * Builds a single SystemProgram transfer from the scalar's address, signs it with the scalar and
 * checks the signature with @solana/web3.js. Throws if the signature does not verify.
 */
export async function buildSignedTransfer(params: TransferParams): Promise<SignedTransfer> {
  const wallet = createKeypairFromPrivateKey(params.privateKeyHex);
  const destinationPubkey = new PublicKey(params.destination);

  // Create a new transaction
  const transaction = new Transaction();

  // Set the transaction blockhash
  transaction.recentBlockhash = params.recentBlockhash;
  if (params.lastValidBlockHeight && params.lastValidBlockHeight > 0) {
    transaction.lastValidBlockHeight = params.lastValidBlockHeight;
  }

  // Set the fee payer to the correct public key
  transaction.feePayer = wallet.publicKey;

  // Add the transfer instruction using the correct public key
  transaction.add(
    SystemProgram.transfer({
      fromPubkey: wallet.publicKey,
      toPubkey: destinationPubkey,
      lamports: params.lamports,
    })
  );

  // Manually sign the transaction
  // 1. Get the message to sign
  const messageBytes = transaction.serializeMessage();

  // 2. Sign the message with our private key using the same method that works in XRPL
  const { signature } = await signWithScalar(Buffer.from(messageBytes).toString('hex'), params.privateKeyHex);
  const signatureBytes = Buffer.from(signature, 'hex');

  // 3. Add the signature to the transaction
  transaction.addSignature(wallet.publicKey, signatureBytes);

  // Verify the signature
  if (!transaction.verifySignatures()) {
    throw new Error('Transaction signature verification failed');
  }

  return {
    transaction,
    messageBytes: Buffer.from(messageBytes),
    signature: signatureBytes,
    rawTransaction: transaction.serialize(),
  };
}

/**
 * Signs a message with a private key scalar using Ed25519.
 * Using the exact same implementation as in XRPL tool.
 * @param messageHex - The message to sign in hex format.
 * @param privateKeyHex - The private key in hex format.
 * @returns An object containing the signature and public key in hex format.
 */
export async function signWithScalar(messageHex: string, privateKeyHex: string): Promise<{ signature: string, publicKey: string }> {
  // Remove '0x' prefix if present from inputs
  messageHex = messageHex.replace(/^0x/, '');
  privateKeyHex = privateKeyHex.replace(/^0x/, '');

  // Convert hex message to Uint8Array
  const message = Buffer.from(messageHex, 'hex');

  // Convert hex private key scalar to Uint8Array
  const privateKeyBytes = Buffer.from(privateKeyHex, 'hex');
  const scalar = bytesToNumberBE(privateKeyBytes);
  if (scalar >= ed.CURVE.n) {
    throw new Error('Private key scalar must be less than curve order');
  }

  // Validate private key length (32 bytes for Ed25519)
  if (privateKeyBytes.length !== 32) {
    throw new Error('Private key must be 32 bytes');
  }

  // Calculate public key directly from private key scalar
  const publicKey = ed.ExtendedPoint.BASE.multiply(bytesToNumberBE(privateKeyBytes)).toRawBytes();

  // Note: This nonce generation differs from standard Ed25519, which uses
  // the first half of SHA-512(private_key_seed). We're creating a deterministic
  // nonce from the raw scalar and message instead.
  const nonceInput = new Uint8Array([...privateKeyBytes, ...message]);
  const nonceArrayBuffer = await webcrypto.subtle.digest('SHA-512', nonceInput);
  const nonceArray = new Uint8Array(nonceArrayBuffer);

  // Reduce nonce modulo L (Ed25519 curve order)
  const reducedNonce = bytesToNumberLE(nonceArray) % ed.CURVE.n;

  // Calculate R = k * G
  const R = ed.ExtendedPoint.BASE.multiply(reducedNonce);

  // Calculate S = (r + H(R,A,m) * s) mod L
  const hramInput = new Uint8Array([
    ...R.toRawBytes(),
    ...publicKey,
    ...message
  ]);

  const hArrayBuffer = await webcrypto.subtle.digest('SHA-512', hramInput);
  const h = new Uint8Array(hArrayBuffer);
  const hnum = bytesToNumberLE(h) % ed.CURVE.n;

  const s = bytesToNumberBE(privateKeyBytes);
  const S = (reducedNonce + (hnum * s)) % ed.CURVE.n;

  // Combine R and S to form signature
  const signature = new Uint8Array([
    ...R.toRawBytes(),
    ...numberToBytesLE(S, 32)
  ]);

  // Convert outputs to hex strings
  return {
    signature: bytesToHex(signature),
    publicKey: bytesToHex(publicKey)
  };
}

/**
 * Converts a Uint8Array to a hex string.
 * @param bytes - The Uint8Array to convert.
 * @returns The hex string representation.
 */
function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

const LAMPORTS_PER_SOL_BIGINT = 1_000_000_000n;

/**
 * Converts a SOL amount, as typed by the user, to lamports without floating point.
 * Accepts a plain decimal with at most 9 decimal places; throws on anything else,
 * on zero and on amounts above Number.MAX_SAFE_INTEGER lamports.
 */
export function solToLamports(amount: string): number {
  const match = amount.trim().match(/^(\d+)(?:\.(\d{1,9}))?$/);
  if (!match) {
    throw new Error('Amount must be a positive number with at most 9 decimal places');
  }
  const whole = BigInt(match[1]);
  const fraction = BigInt((match[2] ?? '').padEnd(9, '0'));
  const lamports = whole * LAMPORTS_PER_SOL_BIGINT + fraction;
  if (lamports <= 0n) {
    throw new Error('Amount must be greater than zero');
  }
  if (lamports > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error('Amount is too large');
  }
  return Number(lamports);
}

/** Formats lamports as SOL exactly, without floating point (e.g. 1500000000 -> "1.5"). */
export function lamportsToSol(lamports: number | bigint): string {
  const n = BigInt(lamports);
  const whole = n / LAMPORTS_PER_SOL_BIGINT;
  const fraction = (n % LAMPORTS_PER_SOL_BIGINT).toString().padStart(9, '0').replace(/0+$/, '');
  return fraction === '' ? whole.toString() : `${whole}.${fraction}`;
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Base58 (Bitcoin alphabet), the encoding Solana uses for signatures and addresses. Written out
 * here so the tool does not rely on a package it does not declare.
 */
export function base58Encode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = '';
  while (n > 0n) {
    out = BASE58_ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = '1' + out;
  }
  return out;
}
