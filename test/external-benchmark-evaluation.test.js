import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateExternalSamples } from '../scripts/evaluate-external-benchmarks.mjs';

test('external benchmark reports per-type binary metrics and unsupported labels', () => {
  const sources = new Map([
    ['one.sol', 'contract one {}'],
    ['two.sol', 'contract two {}'],
    ['three.sol', 'contract three {}']
  ]);
  const records = [
    { dataset: 'fixture', contract: 'one.sol', path: 'one.sol', labels: ['reentrancy'] },
    { dataset: 'fixture', contract: 'two.sol', path: 'two.sol', labels: ['access_control'] },
    { dataset: 'fixture', contract: 'three.sol', path: 'three.sol', labels: ['time_manipulation'] }
  ];
  const result = evaluateExternalSamples(records, {
    readSource: (record) => sources.get(record.path),
    detect: (source) => source.includes('one') ? [{ type: 'Reentrancy vulnerability' }] : source.includes('two') ? [{ type: 'Arithmetic overflow' }] : []
  });

  assert.equal(result.status, 'completed');
  assert.equal(result.datasets.fixture.type_level_metrics.reentrancy.TP, 1);
  assert.equal(result.datasets.fixture.type_level_metrics.access_control.FN, 1);
  assert.equal(result.datasets.fixture.type_level_metrics.arithmetic_overflow.FP, 1);
  assert.equal(result.unsupported_label_counts.time_manipulation, 1);
});

test('external benchmark marks missing source as incomplete', () => {
  const result = evaluateExternalSamples([{ dataset: 'fixture', contract: 'missing.sol', labels: [] }], {
    readSource: () => { throw new Error('not found'); },
    detect: () => []
  });
  assert.equal(result.status, 'incomplete');
  assert.equal(result.missing_source_files, 1);
});
