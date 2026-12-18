import { test } from 'node:test';
import assert from 'node:assert/strict';
import { solToLamports } from '../sign';

test('SOL amounts convert to exact lamports', () => {
  assert.equal(solToLamports('1'), 1_000_000_000);
  assert.equal(solToLamports('0.000000003'), 3);
  assert.equal(solToLamports('0.1'), 100_000_000);
  assert.equal(solToLamports('1.000000001'), 1_000_000_001);
  assert.equal(solToLamports(' 2.5 '), 2_500_000_000);
});

test('SOL amounts that are not exact lamports are refused', () => {
  for (const bad of ['0', '0.0', '', '-1', '1e-9', '0.0000000001', 'abc', '1.', '.5', '9007199254.740993']) {
    assert.throws(() => solToLamports(bad), `${JSON.stringify(bad)} should be refused`);
  }
});
