import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const datasetPath = path.join(repoRoot, 'data', 'smart-contract-vulnerability-benchmark.csv');

test('smart contract benchmark dataset includes 160 labeled augmented samples', () => {
  assert.ok(fs.existsSync(datasetPath), 'Dataset CSV should exist');

  const csvText = fs.readFileSync(datasetPath, 'utf8').trim();
  const rows = csvText.split(/\r?\n/).slice(1).filter(Boolean);
  const parsed = rows.map(line => line.split(','));

  assert.equal(rows.length, 160, 'Dataset should contain exactly 160 contract samples');

  const vulnerable = parsed.filter(row => row[2] === 'Vulnerable');
  const safe = parsed.filter(row => row[2] === 'Safe');
  assert.equal(vulnerable.length, 120, 'Dataset should contain exactly 120 vulnerable samples');
  assert.equal(safe.length, 40, 'Dataset should contain exactly 40 safe samples');

  assert.ok(parsed.some(row => row[1] === 'VulnerableBank-01'));
  assert.ok(parsed.some(row => row[1].startsWith('AugmentedReentrancy-')));
  assert.ok(parsed.some(row => row[1].startsWith('AugmentedAccessControl-')));
  assert.ok(parsed.some(row => row[1].startsWith('AugmentedOverflow-')));
  assert.ok(parsed.some(row => row[1].startsWith('AugmentedSafeReentrancy-')));
  assert.ok(parsed.some(row => row[1].startsWith('AugmentedSafeAccess-')));
  assert.ok(parsed.some(row => row[1].startsWith('AugmentedSafeOverflow-')));
});
