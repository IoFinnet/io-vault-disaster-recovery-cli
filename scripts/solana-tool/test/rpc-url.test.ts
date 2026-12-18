// --rpc-url checks. The same cases are in scripts/xrpl-tool/test/rpc-url.test.ts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { displayRpcUrl, parseRpcUrl, RpcUrlError } from '../rpc-url';

const schemes = { secure: 'https', insecure: 'http' };
const parse = (s: string) => parseRpcUrl(s, schemes);

test('https URLs are accepted, with path, port and query', () => {
  for (const ok of [
    'https://your-node.example',
    'https://your-node.example:8899/',
    'https://your-node.example/v1/some-path?api-key=abc',
    'https://203.0.113.10:8899',
    'https://[2001:db8::1]:8899',
  ]) {
    assert.ok(parse(ok) instanceof URL, ok);
  }
});

test('http is accepted only for a node on this machine', () => {
  for (const ok of [
    'http://localhost:8899',
    'http://LOCALHOST:8899',
    'http://127.0.0.1:8899',
    'http://127.1.2.3',
    'http://127.1', // the URL parser expands this to 127.0.0.1
    'http://0x7f.0.0.1', // and this
    'http://[::1]:8899',
    'http://[0:0:0:0:0:0:0:1]',
  ]) {
    assert.ok(parse(ok) instanceof URL, ok);
  }
  for (const bad of [
    'http://your-node.example',
    'http://localhost.evil.example',
    'http://localhost.',
    'http://127.0.0.1.evil.example',
    'http://evil.example/127.0.0.1',
    'http://evil.example#@127.0.0.1',
    'http://10.0.0.1:8899',
    'http://[::2]',
    'http://[::ffff:127.0.0.1]',
    'http://0.0.0.0:8899',
  ]) {
    assert.throws(() => parse(bad), RpcUrlError, bad);
  }
});

test('user info, other schemes and junk are refused', () => {
  for (const bad of [
    'https://user:pass@your-node.example',
    'https://localhost@evil.example',
    'http://localhost:8899@evil.example',
    'http://127.0.0.1@evil.example',
    'https://@your-node.example',
    'wss://your-node.example',
    'ftp://your-node.example',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'your-node.example',
    '//your-node.example',
    '',
    'https://',
  ]) {
    assert.throws(() => parse(bad), RpcUrlError, bad);
  }
});

test('only scheme and host are shown, not a path or query that may hold an API key', () => {
  assert.equal(displayRpcUrl(parse('https://your-node.example:8899/secret-path?api-key=secret')), 'https://your-node.example:8899');
});
