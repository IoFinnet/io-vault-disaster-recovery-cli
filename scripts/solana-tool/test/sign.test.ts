// Known-answer tests for building and signing a SOL transfer with a raw Ed25519 scalar.
//
// The keys come from scripts/testdata/synthetic-eddsa-vector.json: SYNTHETIC, PUBLIC TEST KEYS that
// anyone can sign with. The Go tests check the same file against the recovery tool's own derivation.
// No network: every value the RPC node would provide (the recent blockhash) is fixed here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify as opensslVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as ed from '@noble/ed25519';
import { PublicKey, SystemInstruction, SystemProgram, Transaction } from '@solana/web3.js';
import { buildSignedTransfer, createKeypairFromPrivateKey, signWithScalar } from '../sign';

interface VectorKey { name: string; scalar: string; publicKey: string; xrpAddress: string; solanaAddress: string }
const vector: { keys: VectorKey[] } = JSON.parse(
  readFileSync(join(__dirname, '..', '..', 'testdata', 'synthetic-eddsa-vector.json'), 'utf8'),
);
const key = (name: string): VectorKey => {
  const k = vector.keys.find(v => v.name === name);
  if (!k) throw new Error(`missing ${name} in the test vector`);
  return k;
};
const sender = key('sender');
const recipient = key('recipient');

// Fixed stand-ins for what the network would return.
const RECENT_BLOCKHASH = new PublicKey(Buffer.alloc(32, 7)).toBase58(); // 32 bytes of 0x07
const LAMPORTS = 1_234_567;
const LAST_VALID_BLOCK_HEIGHT = 1000; // kept on the Transaction object only, not signed

// Expected output. The signature is deterministic: the nonce is SHA-512(scalar || message) mod L,
// so the same scalar and message always give the same bytes. A change here means the signed bytes
// changed (a dependency or the signing code) and must be explained in review.
const EXPECTED_SIGNATURE =
  'dc41ab470b1fad1ba6981b1855e82730b7ed166ddc991050863d30c9fd21267f' +
  '40c37fabcabe3c9c470398a42f1ac5d1442fe08136e6cf99b2068da24d44b30b';
const EXPECTED_RAW_TRANSACTION =
  '01' + EXPECTED_SIGNATURE +
  '01000103' +
  '80334024b705b5fd76b1bce1b26d96234ab7b2d989987895fa72c43b3e5c5f85' +
  '130ae82201d7072e6fbfc0a1884fb54636554d14945b799125cf7ce38d477f51' +
  '0000000000000000000000000000000000000000000000000000000000000000' +
  '0707070707070707070707070707070707070707070707070707070707070707' +
  '01020200010c0200000087d6120000000000';

/** Node's built-in (OpenSSL) Ed25519 verifier: an implementation independent of @noble and web3.js. */
function opensslEd25519Verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicKey)]);
  const keyObject = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return opensslVerify(null, message, keyObject, signature);
}

function signTestTransfer() {
  return buildSignedTransfer({
    privateKeyHex: sender.scalar,
    destination: recipient.solanaAddress,
    lamports: LAMPORTS,
    recentBlockhash: RECENT_BLOCKHASH,
    lastValidBlockHeight: LAST_VALID_BLOCK_HEIGHT,
  });
}

test('the address derived from each scalar matches the recovery tool (Go) vector', () => {
  for (const k of vector.keys) {
    const wallet = createKeypairFromPrivateKey(k.scalar);
    assert.equal(Buffer.from(wallet.publicKey.toBytes()).toString('hex'), k.publicKey, k.name);
    assert.equal(wallet.address, k.solanaAddress, k.name);
  }
});

test('the signed transfer decodes with @solana/web3.js to the expected fields', async () => {
  const { rawTransaction, messageBytes } = await signTestTransfer();
  const decoded = Transaction.from(rawTransaction);

  assert.equal(decoded.feePayer?.toBase58(), sender.solanaAddress);
  assert.equal(decoded.recentBlockhash, RECENT_BLOCKHASH);
  assert.equal(decoded.signatures.length, 1);
  assert.equal(decoded.signatures[0].publicKey.toBase58(), sender.solanaAddress);
  assert.ok(decoded.verifySignatures());
  assert.deepEqual(Buffer.from(decoded.serializeMessage()), messageBytes);

  assert.equal(decoded.instructions.length, 1);
  const ix = decoded.instructions[0];
  assert.ok(ix.programId.equals(SystemProgram.programId));
  assert.equal(SystemInstruction.decodeInstructionType(ix), 'Transfer');
  const transfer = SystemInstruction.decodeTransfer(ix);
  assert.equal(transfer.fromPubkey.toBase58(), sender.solanaAddress);
  assert.equal(transfer.toPubkey.toBase58(), recipient.solanaAddress);
  assert.equal(transfer.lamports, BigInt(LAMPORTS));
});

test('the signature verifies with independent Ed25519 implementations', async () => {
  const { messageBytes, signature } = await signTestTransfer();
  // The public key from the Go vector, not from the code under test.
  const publicKey = Buffer.from(sender.publicKey, 'hex');

  assert.ok(await ed.verifyAsync(signature, messageBytes, publicKey), '@noble/ed25519 verify');
  assert.ok(opensslEd25519Verify(messageBytes, signature, publicKey), 'node:crypto (OpenSSL) verify');

  // The verifiers must reject a changed message, or the checks above prove nothing.
  const tampered = Buffer.from(messageBytes);
  tampered[tampered.length - 1] ^= 1;
  assert.equal(await ed.verifyAsync(signature, tampered, publicKey), false);
  assert.equal(opensslEd25519Verify(tampered, signature, publicKey), false);
});

test('known answer: the signed bytes match the committed value', async () => {
  const { signature, rawTransaction } = await signTestTransfer();
  assert.equal(signature.toString('hex'), EXPECTED_SIGNATURE);
  assert.equal(rawTransaction.toString('hex'), EXPECTED_RAW_TRANSACTION);
});

test('the nonce is SHA-512(scalar || message) mod L, so signing is deterministic', async () => {
  const message = Buffer.from('synthetic test message', 'utf8');
  const first = await signWithScalar(message.toString('hex'), sender.scalar);
  const second = await signWithScalar(message.toString('hex'), sender.scalar);
  assert.equal(first.signature, second.signature);

  const digest = createHash('sha512').update(Buffer.from(sender.scalar, 'hex')).update(message).digest();
  const r = BigInt('0x' + Buffer.from(digest).reverse().toString('hex')) % ed.CURVE.n;
  const expectedR = ed.ExtendedPoint.BASE.multiply(r).toRawBytes();
  assert.equal(first.signature.slice(0, 64), Buffer.from(expectedR).toString('hex'));
  assert.equal(first.publicKey, sender.publicKey);
});
