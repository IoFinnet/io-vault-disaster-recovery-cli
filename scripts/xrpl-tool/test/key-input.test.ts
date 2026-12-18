// Guards the rule that the private key never travels through argv, the environment or a subprocess.
// It reads the tool's own source, so a change that brings back `--private-key <key>` fails here.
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
