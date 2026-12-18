// Guards the rule that the private key never travels through argv, the environment or a subprocess.
// It reads the tool's own source, so a change that brings back `--private-key <key>` fails here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const toolDir = fileURLToPath(new URL('..', import.meta.url));
const sources = readdirSync(toolDir)
  .filter(f => f.endsWith('.ts'))
  .map(f => ({ file: f, text: readFileSync(join(toolDir, f), 'utf8') }));
const main = readFileSync(join(toolDir, 'main.ts'), 'utf8');

test('no source file starts a subprocess or reads the environment', () => {
  assert.ok(sources.length > 0);
  for (const { file, text } of sources) {
    assert.doesNotMatch(text, /child_process|\b(exec|execSync|execFile|spawn|spawnSync|fork)\s*\(/, file);
    assert.doesNotMatch(text, /process\.env/, file);
  }
});

test('--private-key and -p are rejected without reading a value', () => {
  const start = main.indexOf("case '--private-key':");
  assert.notEqual(start, -1);
  const block = main.slice(start, main.indexOf('break;', start));
  assert.match(block, /case '-p':/);
  assert.match(block, /process\.exit\(2\)/);
  assert.doesNotMatch(block, /args\[/);
});

test('the private key is only set from a key file or the hidden prompt', () => {
  const fromArgs = [...main.matchAll(/commandLineArgs\.privateKey\s*=\s*([^;]+);/g)].map(m => m[1].trim());
  assert.deepEqual(fromArgs, ['readPrivateKeyFile(args[++i])']);

  const prompts = [...main.matchAll(/privateKey\s*=\s*readlineSync\.question\(([^;]+)\);/g)].map(m => m[1]);
  assert.ok(prompts.length > 0);
  for (const p of prompts) assert.match(p, /hideEchoBack:\s*true/);
});
