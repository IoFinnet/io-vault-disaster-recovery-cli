// --rpc-url checks. The same cases are in scripts/solana-tool/test/rpc-url.test.ts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { displayRpcUrl, parseRpcUrl, RpcUrlError } from '../rpc-url.js';

const schemes = { secure: 'wss', insecure: 'ws' };
const parse = (s: string) => parseRpcUrl(s, schemes);

test('wss URLs are accepted, with path, port and query', () => {
  for (const ok of [
    'wss://your-node.example',
    'wss://your-node.example:8899/',
    'wss://your-node.example/v1/some-path?api-key=abc',
    'wss://203.0.113.10:8899',
    'wss://[2001:db8::1]:8899',
  ]) {
    assert.ok(parse(ok) instanceof URL, ok);
  }
});

test('ws is accepted only for a node on this machine', () => {
  for (const ok of [
    'ws://localhost:8899',
    'ws://LOCALHOST:8899',
    'ws://127.0.0.1:8899',
    'ws://127.1.2.3',
    'ws://127.1', // the URL parser expands this to 127.0.0.1
    'ws://0x7f.0.0.1', // and this
    'ws://[::1]:8899',
    'ws://[0:0:0:0:0:0:0:1]',
  ]) {
    assert.ok(parse(ok) instanceof URL, ok);
  }
  for (const bad of [
    'ws://your-node.example',
    'ws://localhost.evil.example',
    'ws://localhost.',
    'ws://127.0.0.1.evil.example',
    'ws://evil.example/127.0.0.1',
    'ws://evil.example#@127.0.0.1',
    'ws://10.0.0.1:8899',
    'ws://[::2]',
    'ws://[::ffff:127.0.0.1]',
    'ws://0.0.0.0:8899',
  ]) {
    assert.throws(() => parse(bad), RpcUrlError, bad);
  }
});

test('user info, other schemes and junk are refused', () => {
  for (const bad of [
    'wss://user:pass@your-node.example',
    'wss://localhost@evil.example',
    'ws://localhost:8899@evil.example',
    'ws://127.0.0.1@evil.example',
    'wss://@your-node.example',
    'https://your-node.example',
    'ftp://your-node.example',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'your-node.example',
    '//your-node.example',
    '',
    'wss://',
  ]) {
    assert.throws(() => parse(bad), RpcUrlError, bad);
  }
});

test('only scheme and host are shown, not a path or query that may hold an API key', () => {
  assert.equal(displayRpcUrl(parse('wss://your-node.example:8899/secret-path?api-key=secret')), 'wss://your-node.example:8899');
});
