// Checks the node URL given with --rpc-url. The tool has no built-in endpoints: the user names
// their own node, or a provider they trust. The same rules are in scripts/solana-tool/rpc-url.ts.

/** Thrown for a URL the tool refuses; the message says why. */
export class RpcUrlError extends Error {}

/**
 * Parses and checks a node URL.
 *
 * - The secure scheme (`https` for Solana JSON-RPC, `wss` for XRPL WebSocket) is required.
 * - The insecure scheme (`http`, `ws`) is accepted only for a node on this machine: the host must be
 *   exactly `localhost`, an address in 127.0.0.0/8 or `[::1]`. `localhost.example.com` is refused.
 * - A user name or password in the URL (`user:pass@host`) is refused, so a URL cannot hide its real
 *   host behind something that looks like one.
 *
 * The host is checked as the WHATWG URL parser normalizes it, so `127.1` and `0x7f.0.0.1` count as
 * 127.0.0.1. No name is resolved here.
 */
export function parseRpcUrl(input: string, schemes: { secure: string; insecure: string }): URL {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch {
    throw new RpcUrlError('--rpc-url is not a valid URL.');
  }
  // Also refuse an empty user part ("https://@your-node.example"), which the parser drops without a trace.
  const authority = input.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0];
  if (url.username !== '' || url.password !== '' || authority.includes('@')) {
    throw new RpcUrlError('--rpc-url must not contain a user name or password (user:pass@host).');
  }
  if (url.hostname === '') {
    throw new RpcUrlError('--rpc-url has no host.');
  }
  const scheme = url.protocol.slice(0, -1);
  if (scheme === schemes.secure) {
    return url;
  }
  if (scheme === schemes.insecure) {
    if (isLoopbackHost(url.hostname)) {
      return url;
    }
    throw new RpcUrlError(
      `--rpc-url: ${schemes.insecure} is accepted only for a node on this machine ` +
      `(localhost, 127.0.0.1, [::1]). Use ${schemes.secure} for any other host.`,
    );
  }
  throw new RpcUrlError(`--rpc-url must use ${schemes.secure} (or ${schemes.insecure} for a node on this machine).`);
}

/** True for the host names that always mean this machine. */
export function isLoopbackHost(hostname: string): boolean {
  if (hostname === 'localhost' || hostname === '[::1]') {
    return true;
  }
  // After URL parsing an IPv4 host is always four decimal octets, so this cannot match a domain name.
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname);
}

/**
 * The URL as shown to the user: scheme and host only. Providers often put an API key in the path
 * or query string, and that should not end up on the screen or in a terminal log.
 */
export function displayRpcUrl(url: URL): string {
  return `${url.protocol}//${url.host}`;
}
