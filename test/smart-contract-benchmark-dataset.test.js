import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const datasetPath = path.join(repoRoot, 'data', 'smart-contract-vulnerability-benchmark.csv');

test('smart contract benchmark dataset includes the required 20 labeled samples', () => {
  assert.ok(fs.existsSync(datasetPath), 'Dataset CSV should exist');

  const csvText = fs.readFileSync(datasetPath, 'utf8').trim();
  const rows = csvText.split('\n').slice(1);

  assert.equal(rows.length, 20, 'Dataset should contain exactly 20 contract samples');

  const expected = [
    ['C01', 'VulnerableBank-01', 'Vulnerable', 'Reentrancy'],
    ['C02', 'VulnerableBank-02', 'Vulnerable', 'Reentrancy'],
    ['C03', 'EtherStore-01', 'Vulnerable', 'Reentrancy'],
    ['C04', 'EtherStore-02', 'Vulnerable', 'Reentrancy'],
    ['C05', 'Crowdfunding-01', 'Vulnerable', 'Reentrancy'],
    ['C06', 'Crowdfunding-02', 'Vulnerable', 'Reentrancy'],
    ['C07', 'AccessControl-01', 'Vulnerable', 'Access Control'],
    ['C08', 'AccessControl-02', 'Vulnerable', 'Access Control'],
    ['C09', 'OwnableVault-01', 'Vulnerable', 'Access Control'],
    ['C10', 'AdminWallet-01', 'Vulnerable', 'Access Control'],
    ['C11', 'TokenVault-01', 'Vulnerable', 'Access Control'],
    ['C12', 'Arithmetic-01', 'Vulnerable', 'Arithmetic Overflow'],
    ['C13', 'Arithmetic-02', 'Vulnerable', 'Arithmetic Overflow'],
    ['C14', 'Token-Overflow-01', 'Vulnerable', 'Arithmetic Overflow'],
    ['C15', 'Counter-Overflow-01', 'Vulnerable', 'Arithmetic Overflow'],
    ['C16', 'SafeBank-01', 'Safe', 'None'],
    ['C17', 'SafeVault-01', 'Safe', 'None'],
    ['C18', 'SafeAccess-01', 'Safe', 'None'],
    ['C19', 'SafeToken-01', 'Safe', 'None'],
    ['C20', 'SafeCounter-01', 'Safe', 'None']
  ];

  for (let i = 0; i < expected.length; i += 1) {
    const row = rows[i].split(',');
    assert.deepEqual(row, expected[i], `Row ${i + 1} should match the benchmark layout`);
  }
});
