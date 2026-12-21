// The Solana JSON-RPC client behind --rpc-url, built on @solana/web3.js. Only HTTP methods are used:
// Connection.confirmTransaction is not, because in @solana/web3.js 1.x it waits for a WebSocket
// signature subscription, which HTTP-only providers do not offer (see cli.ts, waitForConfirmation).
import { Connection } from '@solana/web3.js';
import type { SolanaNode } from './cli';

/** A client for the node the user named with --rpc-url. Nothing is sent until a method is called. */
export function connect(url: URL): SolanaNode {
  const connection = new Connection(url.toString(), 'confirmed');
  return {
    getLatestBlockhash: () => connection.getLatestBlockhash('confirmed'),
    getBalance: address => connection.getBalance(address),
    sendRawTransaction: rawTransaction =>
      connection.sendRawTransaction(rawTransaction, { skipPreflight: false, preflightCommitment: 'confirmed' }),
    getSignatureStatus: async signature => {
      const { value } = await connection.getSignatureStatus(signature, { searchTransactionHistory: true });
      if (value === null) return null;
      return { confirmationStatus: value.confirmationStatus, err: value.err };
    },
    getBlockHeight: () => connection.getBlockHeight('confirmed'),
  };
}
