// Known-answer tests for building and signing an XRP payment with a raw Ed25519 scalar.
//
// The keys come from scripts/testdata/synthetic-eddsa-vector.json: SYNTHETIC, PUBLIC TEST KEYS that
// anyone can sign with. The Go tests check the same file against the recovery tool's own derivation.
// No network: Sequence, Fee and LastLedgerSequence are fixed here, and the online path gets a stub
// client.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify as opensslVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as ed from '@noble/ed25519';
import { decode, encodeForSigning, hashes, verifySignature, type Client, type Transaction } from 'xrpl';
import {
  buildOfflinePayment,
  prepareOnlinePayment,
  signTransaction,
  signWithScalar,
  walletFromKeys,
} from '../sign.js';

interface VectorKey { name: string; scalar: string; publicKey: string; xrpAddress: string; solanaAddress: string }
const vector: { keys: VectorKey[] } = JSON.parse(
  readFileSync(new URL('../../testdata/synthetic-eddsa-vector.json', import.meta.url), 'utf8'),
);
const key = (name: string): VectorKey => {
  const k = vector.keys.find(v => v.name === name);
  if (!k) throw new Error(`missing ${name} in the test vector`);
  return k;
};
const sender = key('sender');
const recipient = key('recipient');

// Fixed stand-ins for what the network would return.
const SEQUENCE = 7;
const FEE = '12';
const LAST_LEDGER_SEQUENCE = 1007;
const AMOUNT_XRP = '12.5';
const AMOUNT_DROPS = '12500000';

// The XRPL signing prefix "STX\0" (HashPrefix.transactionSig).
const STX_PREFIX = '53545800';

// Expected output. The signature is deterministic: the nonce is SHA-512(scalar || message) mod L,
// so the same scalar and transaction always give the same bytes. A change here means the signed
// bytes changed (a dependency or the signing code) and must be explained in review.
const EXPECTED_SIGNATURE =
  'EF8A73A5EB96F08FF14B64B0BF375D13383AA2B3089CDF6F8A41479E8B16423D' +
  '0550CC73C359C2026CEF1F55B04E7838A27F68FC103B88BBF95F4B191A87A603';
const EXPECTED_TX_BLOB =
  '12000022000000002400000007201B000003EF614000000000BEBC2068400000000000000C' +
  '7321ED80334024B705B5FD76B1BCE1B26D96234AB7B2D989987895FA72C43B3E5C5F85' +
  '7440' + EXPECTED_SIGNATURE +
  '811406E6FFB2C72DD1FC7C821264F29517C828E3DE29' +
  '8314C0460B89D6B89D2B27B6248C516A5B06D5ACD35B';
const EXPECTED_HASH = '03995D23BF043CACD96B2842121F2E0CDE46A2E576F0D60321AA30CEE6A5719C';

/** Node's built-in (OpenSSL) Ed25519 verifier: an implementation independent of @noble and xrpl. */
function opensslEd25519Verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(publicKey)]);
  const keyObject = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return opensslVerify(null, message, keyObject, signature);
}

const senderWallet = () => walletFromKeys(sender.publicKey, sender.scalar);

function signTestPayment() {
  const wallet = senderWallet();
  const tx = buildOfflinePayment({
    account: wallet.address,
    destination: recipient.xrpAddress,
    amount: AMOUNT_XRP,
    fee: FEE,
    signingPubKey: wallet.publicKey,
    sequence: SEQUENCE,
    lastLedgerSequence: LAST_LEDGER_SEQUENCE,
  });
  return signTransaction(tx, sender.scalar);
}

test('the address from each public key matches the recovery tool (Go) vector', async () => {
  for (const k of vector.keys) {
    // The tool takes the public key as input; check that the scalar really produces it.
    const { publicKey } = await signWithScalar('00', k.scalar);
    assert.equal(publicKey, k.publicKey, k.name);
    assert.equal(walletFromKeys(k.publicKey, k.scalar).address, k.xrpAddress, k.name);
  }
});

test('the signed blob decodes with ripple-binary-codec to the expected fields', async () => {
  const { txBlob } = await signTestPayment();
  const decoded = decode(txBlob);

  assert.equal(decoded.TransactionType, 'Payment');
  assert.equal(decoded.Account, sender.xrpAddress);
  assert.equal(decoded.Destination, recipient.xrpAddress);
  assert.equal(decoded.Amount, AMOUNT_DROPS);
  assert.equal(decoded.Fee, FEE);
  assert.equal(decoded.Sequence, SEQUENCE);
  assert.equal(decoded.LastLedgerSequence, LAST_LEDGER_SEQUENCE);
  assert.equal(decoded.Flags, 0);
  assert.equal(decoded.SigningPubKey, 'ED' + sender.publicKey.toUpperCase());
  assert.equal(typeof decoded.TxnSignature, 'string');
});

test('the signature verifies over STX\\0 + encodeForSigning with independent Ed25519 implementations', async () => {
  const { txBlob, preImageHex } = await signTestPayment();
  const decoded = decode(txBlob) as unknown as Transaction;

  // Rebuild the signing data from the decoded blob, not from the code under test.
  const { TxnSignature, ...unsigned } = decoded;
  const signingData = encodeForSigning(unsigned as Transaction);
  assert.ok(signingData.startsWith(STX_PREFIX));
  assert.equal(signingData, preImageHex);

  const message = Buffer.from(signingData, 'hex');
  const signature = Buffer.from(TxnSignature as string, 'hex');
  const signingPubKey = decoded.SigningPubKey as string;
  assert.ok(signingPubKey.startsWith('ED'));
  const publicKey = Buffer.from(signingPubKey.slice(2), 'hex');
  assert.equal(publicKey.toString('hex'), sender.publicKey); // the Go vector's key

  assert.ok(await ed.verifyAsync(signature, message, publicKey), '@noble/ed25519 verify');
  assert.ok(opensslEd25519Verify(message, signature, publicKey), 'node:crypto (OpenSSL) verify');
  assert.ok(verifySignature(txBlob, signingPubKey), 'ripple-keypairs verify');

  // The verifiers must reject a changed message, or the checks above prove nothing.
  const tampered = Buffer.from(message);
  tampered[tampered.length - 1] ^= 1;
  assert.equal(await ed.verifyAsync(signature, tampered, publicKey), false);
  assert.equal(opensslEd25519Verify(tampered, signature, publicKey), false);
});

test('known answer: the signed blob and hash match the committed values', async () => {
  const { tx, txBlob, hash } = await signTestPayment();
  assert.equal((tx.TxnSignature as string).toUpperCase(), EXPECTED_SIGNATURE);
  assert.equal(txBlob, EXPECTED_TX_BLOB);
  assert.equal(hash, EXPECTED_HASH);
  assert.equal(hashes.hashSignedTx(EXPECTED_TX_BLOB), EXPECTED_HASH);
});

test('a private key that does not match the public key is refused', async () => {
  const wallet = senderWallet();
  const tx = buildOfflinePayment({
    account: wallet.address,
    destination: recipient.xrpAddress,
    amount: AMOUNT_XRP,
    fee: FEE,
    signingPubKey: wallet.publicKey,
    sequence: SEQUENCE,
    lastLedgerSequence: LAST_LEDGER_SEQUENCE,
  });
  await assert.rejects(signTransaction(tx, recipient.scalar), /Signature verification failed/);
});

test('online mode: autofilled values are used and LastLedgerSequence is extended (stub client)', async () => {
  const wallet = senderWallet();
  const calls: unknown[] = [];
  const stubClient: Pick<Client, 'autofill'> = {
    autofill: (async (tx: Transaction) => {
      calls.push(structuredClone(tx));
      return { ...tx, Fee: FEE, Sequence: SEQUENCE, LastLedgerSequence: 90_000_020, Flags: 0 };
    }) as Client['autofill'],
  };

  const tx = await prepareOnlinePayment(stubClient, {
    account: wallet.address,
    destination: recipient.xrpAddress,
    amount: AMOUNT_XRP,
    signingPubKey: wallet.publicKey,
  });
  assert.deepEqual(calls, [{
    TransactionType: 'Payment',
    Account: sender.xrpAddress,
    Destination: recipient.xrpAddress,
    Amount: AMOUNT_DROPS,
  }]);
  // 90,000,020 from the node plus 3,600 ledgers, written out rather than taken from sign.ts.
  assert.equal(tx.LastLedgerSequence, 90_003_620);
  assert.equal(tx.Fee, FEE);
  assert.equal(tx.Sequence, SEQUENCE);
  assert.equal(tx.SigningPubKey, wallet.publicKey);

  const { txBlob } = await signTransaction(tx, sender.scalar);
  assert.equal(decode(txBlob).LastLedgerSequence, 90_003_620);
  assert.ok(verifySignature(txBlob, wallet.publicKey));
});

test('online mode: a LastLedgerSequence the user gave is not extended, and signs the offline known answer', async () => {
  const wallet = senderWallet();
  const stubClient: Pick<Client, 'autofill'> = {
    // Like xrpl.js, autofill keeps a field that is already set.
    autofill: (async (tx: Transaction) =>
      ({ Fee: FEE, Sequence: SEQUENCE, LastLedgerSequence: 90_000_020, Flags: 0, ...tx })) as Client['autofill'],
  };
  const tx = await prepareOnlinePayment(stubClient, {
    account: wallet.address,
    destination: recipient.xrpAddress,
    amount: AMOUNT_XRP,
    signingPubKey: wallet.publicKey,
    lastLedgerSequence: LAST_LEDGER_SEQUENCE,
  });
  assert.equal(tx.LastLedgerSequence, LAST_LEDGER_SEQUENCE);
  const { txBlob } = await signTransaction(tx, sender.scalar);
  assert.equal(txBlob, EXPECTED_TX_BLOB);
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
});
