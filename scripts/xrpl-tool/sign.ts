// Building and signing an XRP payment with a raw Ed25519 scalar. Nothing in this file opens a network
// connection or writes to the console; the one online step takes the client as a parameter, so the
// tests can call everything with fixed inputs and a stub client (see test/sign.test.ts).
import { Client, encode, encodeForSigning, hashes, Payment, Transaction, verifySignature, Wallet, xrpToDrops } from 'xrpl';
import { webcrypto } from 'crypto';
import * as ed from '@noble/ed25519';
import { bytesToNumberBE, bytesToNumberLE, numberToBytesLE } from '@noble/curves/abstract/utils';

/**
 * Ledgers added to the autofilled LastLedgerSequence, so a blob signed now can still be submitted a
 * few hours later: at 3 to 5 seconds per ledger, 3,600 ledgers are about 3 to 5 hours. The account
 * Sequence keeps a payment from being applied twice however long the window is.
 */
export const LAST_LEDGER_EXTENSION = 3600;

/**
 * The wallet for the EdDSA key pair the recovery tool printed. The address comes from the public key.
 */
export function walletFromKeys(publicKeyHex: string, privateKeyHex: string): Wallet {
  return new Wallet('ed' + publicKeyHex, 'ed' + privateKeyHex);
}

/** The values offline mode takes from the command line or prompts instead of the network. */
export interface OfflinePaymentParams {
  account: string;
  destination: string;
  /** Amount in XRP, as typed by the user. */
  amount: string;
  /** Fee in drops. */
  fee: string;
  signingPubKey: string;
  sequence: number;
  lastLedgerSequence: number;
}

/** Builds the Payment that offline mode signs, without contacting the network. */
export function buildOfflinePayment(p: OfflinePaymentParams): Transaction {
  return {
    TransactionType: 'Payment',
    Account: p.account,
    Destination: p.destination,
    Amount: xrpToDrops(p.amount),
    Flags: 0,
    Fee: p.fee,
    SigningPubKey: p.signingPubKey,
    Sequence: p.sequence,
    LastLedgerSequence: p.lastLedgerSequence,
  };
}

/**
 * Builds the Payment that online mode signs: the client fills in whichever of Sequence, Fee and
 * LastLedgerSequence the user did not give. An autofilled LastLedgerSequence is extended by
 * LAST_LEDGER_EXTENSION; one the user gave is used as is.
 */
export async function prepareOnlinePayment(
  client: Pick<Client, 'autofill'>,
  p: {
    account: string;
    destination: string;
    amount: string;
    signingPubKey: string;
    sequence?: number;
    fee?: string;
    lastLedgerSequence?: number;
  },
): Promise<Transaction> {
  const payment: Payment = {
    TransactionType: 'Payment',
    Account: p.account,
    Destination: p.destination,
    Amount: xrpToDrops(p.amount),
  };
  if (p.sequence !== undefined) payment.Sequence = p.sequence;
  if (p.fee !== undefined) payment.Fee = p.fee;
  if (p.lastLedgerSequence !== undefined) payment.LastLedgerSequence = p.lastLedgerSequence;

  const tx = await client.autofill(payment) as Transaction;
  tx.SigningPubKey = p.signingPubKey;
  if (p.lastLedgerSequence === undefined && tx.LastLedgerSequence) {
    tx.LastLedgerSequence = tx.LastLedgerSequence + LAST_LEDGER_EXTENSION;
  }
  return tx;
}

export interface SignedTransaction {
  tx: Transaction;
  /** Hex of the bytes that were signed: the STX\0 prefix followed by the canonical encoding. */
  preImageHex: string;
  /** The signed transaction blob in hex, ready to submit. */
  txBlob: string;
  /** The transaction hash (ID) of the signed transaction. */
  hash: string;
}

/**
 * Signs tx with the scalar and checks the signature against tx.SigningPubKey. Throws if it does not
 * verify, so a private key that does not match the public key never produces a blob.
 */
export async function signTransaction(tx: Transaction, privateKeyHex: string): Promise<SignedTransaction> {
  const preImageHex = encodeForSigning(tx);
  const { signature } = await signWithScalar(preImageHex, privateKeyHex);
  tx.TxnSignature = signature;

  const txBlob = encode(tx);
  if (!verifySignature(txBlob, tx.SigningPubKey)) throw new Error('Signature verification failed');

  return { tx, preImageHex, txBlob, hash: hashes.hashSignedTx(txBlob) };
}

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

// Helper function to convert Uint8Array to hex string
function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
}
