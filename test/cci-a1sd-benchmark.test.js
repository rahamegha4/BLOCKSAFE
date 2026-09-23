import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const datasetPath = path.join(repoRoot, 'data', 'cci-a1sd-sample.csv');

test('CCI-A1SD sample dataset loads and exposes attack windows', async () => {
  assert.ok(fs.existsSync(datasetPath), 'Sample CCI-A1SD CSV should exist');

  const csvText = fs.readFileSync(datasetPath, 'utf8');
  const rows = csvText.trim().split('\n').slice(1);

  assert.ok(rows.length >= 60, 'Dataset should include enough events to represent normal and attack traffic');

  const labels = rows.map(row => row.split(',')[0]);
  assert.ok(labels.includes('normal'), 'Sample should include normal traffic rows');
  assert.ok(labels.includes('dos'), 'Sample should include DoS traffic rows');
  assert.ok(labels.includes('covert'), 'Sample should include covert-channel traffic rows');

  const { default: summarizeDataset } = await import(path.join(repoRoot, 'scripts', 'cci-a1sd-benchmark.mjs'));
  const result = summarizeDataset(datasetPath);

  assert.ok(result.totalMessages >= 60, 'Benchmark should count the dataset rows');
  assert.ok(result.attackWindows.length >= 2, 'Benchmark should detect multiple suspicious windows');
  assert.ok(result.attackTypes.includes('dos'), 'Benchmark should identify DoS risk windows');
  assert.ok(result.attackTypes.includes('covert'), 'Benchmark should identify covert timing risk windows');
  assert.ok(result.summary.riskScore > 0, 'Benchmark should output a positive risk signal');
});
