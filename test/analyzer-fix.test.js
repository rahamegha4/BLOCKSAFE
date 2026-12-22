import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const reportPath = path.join(repoRoot, 'reports', 'report.json');

function runAnalyzer(contractPath, applyFix = false) {
  const args = ['.agents/skills/analyzer.js', contractPath];
  if (applyFix) args.push('--apply-fix');

  return spawnSync('node', args, {
    cwd: repoRoot,
    encoding: 'utf8'
  });
}

test('detects reentrancy vulnerabilities in unguarded contracts', () => {
  for (const contractName of ['AugmentedReentrancy-001.sol', 'VulnerableBank.sol']) {
    const contractPath = path.join(repoRoot, 'contracts', contractName);
    const original = fs.readFileSync(contractPath, 'utf8');

    try {
      const result = runAnalyzer(contractPath);
      assert.equal(result.status, 0, result.stderr || result.stdout);

      const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
      assert.ok(report.vulnerabilities.length > 0, `${contractName} should be flagged as vulnerable`);
      assert.match(report.attack_inference, /Possible|Multiple/i);
    } finally {
      fs.writeFileSync(contractPath, original);
    }
  }
});

test('applies a fix and re-runs analysis to eliminate vulnerabilities', () => {
  const contractPath = path.join(repoRoot, 'contracts', 'VulnerableBank.sol');
  const original = fs.readFileSync(contractPath, 'utf8');

  try {
    const result = runAnalyzer(contractPath, true);

    console.log(result.stdout);
    if (result.stderr) console.error(result.stderr);

    assert.equal(result.status, 0, result.stderr || result.stdout);

    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    assert.equal(report.vulnerabilities.length, 0, JSON.stringify(report, null, 2));
    assert.match(report.attack_inference, /No attack/i);

    const patched = fs.readFileSync(contractPath, 'utf8');
    assert.match(patched, /balances\[msg.sender\] = 0;/);
    assert.match(patched, /balances\[msg.sender\] = 0;[\s\S]*msg\.sender\.call/);
  } finally {
    fs.writeFileSync(contractPath, original);
  }
});
