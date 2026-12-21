// Guards two rules by reading the tool's own source:
// - the private key never travels through argv, the environment or a subprocess;
// - the tool has no built-in network endpoints: the user names their node with --rpc-url.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, UsageError } from '../cli.js';

const toolDir = fileURLToPath(new URL('..', import.meta.url));
const sources = readdirSync(toolDir)
  .filter(f => f.endsWith('.ts'))
  .map(f => ({ file: f, text: readFileSync(join(toolDir, f), 'utf8') }));
const main = readFileSync(join(toolDir, 'main.ts'), 'utf8');

test('no source file starts a subprocess or reads the environment', () => {
  assert.ok(sources.length >= 4);
  for (const { file, text } of sources) {
    assert.doesNotMatch(text, /child_process|\b(exec|execSync|execFile|spawn|spawnSync|fork)\s*\(/, file);
    assert.doesNotMatch(text, /process\.env/, file);
  }
});

test('--private-key and -p are rejected, also as --private-key=<key>', () => {
  for (const argv of [['--private-key', 'abc'], ['-p', 'abc'], ['--private-key=abc']]) {
    assert.throws(() => parseArgs(argv), (e: unknown) => e instanceof UsageError && !e.message.includes('abc'));
  }
});

test('the private key is only set from a key file or the hidden prompt', () => {
  const assignments = sources.flatMap(({ text }) =>
    [...text.matchAll(/\bprivateKey\s*=\s*([^;]+);/g)].map(m => m[1].trim()));
  assert.deepEqual(assignments, [
    'opts.privateKeyFile !== undefined ? readPrivateKeyFile(opts.privateKeyFile) : promptPrivateKey(io)',
  ]);
  // The hidden prompt really hides what is typed.
  assert.match(main, /promptSecret: question => readlineSync\.question\(question, \{ hideEchoBack: true \}\)/);
  // And promptSecret is used for nothing but the key.
  const uses = sources.flatMap(({ text }) => [...text.matchAll(/\.promptSecret\(/g)]);
  assert.equal(uses.length, 1);
});

test('no built-in endpoints: no URL with a real host in the source', () => {
  // Placeholders in help text and comments must use the reserved .example domain.
  for (const { file, text } of sources) {
    for (const m of text.matchAll(/\b[a-z][a-z0-9+.-]*:\/\/([^\s'"`)<>/:?#]+)/gi)) {
      const host = m[1].toLowerCase();
      assert.ok(host.endsWith('.example'), `${file}: ${m[0]} names a real host`);
    }
    for (const host of ['solana.com', 'ripple.com', 'xrpl-labs', 'xrplcluster', 'helius', 'quicknode', 'alchemy', 'infura']) {
      assert.ok(!text.toLowerCase().includes(host), `${file} mentions ${host}`);
    }
  }
});
