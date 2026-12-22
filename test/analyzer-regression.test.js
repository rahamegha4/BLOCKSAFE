import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';

const repoRoot = process.cwd();
const sampleContract = path.join(repoRoot, 'contracts', 'AccessControl.sol');

test('analyzer report shape remains unchanged for AccessControl', () => {
  execSync(`node .agents/skills/analyzer.js ${JSON.stringify(sampleContract)}`, { cwd: repoRoot, stdio: 'pipe' });
  const report = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));

  assert.equal(report.analyzed_file, 'AccessControl');
  assert.equal(report.vulnerabilities[0].type, 'Access control issue');
  assert.equal(report.vulnerabilities[0].severity, 'Critical');
  assert.equal(report.vulnerabilities[0].risk_score, 23);
  assert.equal(report.vulnerabilities[0].risk_model, 'mamdani-v1');
  assert.equal(report.vulnerabilities[0].fuzzy_risk_score, 92);
  assert.ok(report.vulnerabilities[0].risk_confidence > 0);
  assert.equal(report.attack_inference, 'Access control issue Possible');
  assert.equal(report.fix_applied, false);
  assert.ok(report.proof[0].output.trim().length > 0, 'expected proof output to be non-empty');
  assert.ok(report.proof[0].output.includes('Access control issue') || report.proof[0].output.includes('executed'), 'expected proof output to include meaningful test status');
});

test('analyzer detects overflow vulnerability in a narrow-integer fixture', () => {
  const overflowContract = path.join(repoRoot, 'contracts', 'AugmentedOverflow-001.sol');
  execSync(`node .agents/skills/analyzer.js ${JSON.stringify(overflowContract)}`, { cwd: repoRoot, stdio: 'pipe' });
  const report = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));

  const overflowIssue = report.vulnerabilities.find(v => v.type === 'Arithmetic overflow');
  assert.ok(overflowIssue, 'expected an Arithmetic overflow issue to be detected');
  assert.equal(overflowIssue.function, 'increase');
  assert.equal(overflowIssue.line, 7);
});

test('analyzer applies a reentrancy guard to an unguarded fixture', () => {
  const vulnerableContract = path.join(repoRoot, 'contracts', 'AugmentedReentrancy-001.sol');
  execSync(`node .agents/skills/analyzer.js ${JSON.stringify(vulnerableContract)} --apply-fix`, { cwd: repoRoot, stdio: 'pipe' });
  const report = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));
  const fixedFilePath = path.join(repoRoot, 'contracts', 'AugmentedReentrancy-001_fixed.sol');
  const fixedCode = fs.readFileSync(fixedFilePath, 'utf8');

  assert.ok(report.remediation.patch_summary.some(item => item.includes('reentrancy guard')));
  assert.match(fixedCode, /modifier nonReentrant/);
});

test('oracle-based checks are excluded from the active benchmark scope', () => {
  const oracleContract = path.join(repoRoot, 'contracts', 'PriceOracleManipulation.sol');
  execSync(`node .agents/skills/analyzer.js ${JSON.stringify(oracleContract)}`, { cwd: repoRoot, stdio: 'pipe' });
  const report = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));

  const issue = report.vulnerabilities.find(v => v.type === 'Price oracle manipulation');
  assert.equal(issue, undefined, 'price oracle manipulation is intentionally excluded from the current benchmark');
  assert.match(report.attack_inference, /No attack|Multiple attack vectors/i);
});

test('analyzer does not flag the oracle-safe fixed contract', () => {
  const fixedOracleContract = path.join(repoRoot, 'contracts', 'PriceOracleManipulation_fixed.sol');
  execSync(`node .agents/skills/analyzer.js ${JSON.stringify(fixedOracleContract)}`, { cwd: repoRoot, stdio: 'pipe' });
  const report = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));

  assert.equal(report.vulnerabilities.length, 0, JSON.stringify(report, null, 2));
  assert.match(report.attack_inference, /No attack/i);
});

test('batch analyzer excludes out-of-scope contracts and keeps only active benchmark categories', () => {
  execSync('node .agents/skills/batch-analyzer.js', { cwd: repoRoot, stdio: 'pipe' });
  const batchReport = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));
  const contractNames = (batchReport.contracts || []).map(c => c.contractFile);

  assert.ok(!contractNames.includes('FlashLoanOracleAttack.sol'));
  assert.ok(!contractNames.includes('PriceOracleManipulation.sol'));
  assert.ok(contractNames.includes('AccessControl.sol'));
  assert.ok(contractNames.includes('CrowdFund.sol'));
  assert.ok(contractNames.includes('VulnerableBank.sol'));

  const types = new Set((batchReport.contracts || []).flatMap(c => (c.vulnerabilities || []).map(v => v.type)));
  assert.ok(types.has('Access control issue'));
  assert.ok(types.has('Reentrancy vulnerability'));
  assert.ok(types.has('Arithmetic overflow'));
  assert.ok(!types.has('Price oracle manipulation'));
  assert.ok(!types.has('Flashloan attack'));
});

test('benchmark dataset covers the full 160-contract scope', () => {
  const csvPath = path.join(repoRoot, 'data', 'smart-contract-vulnerability-benchmark.csv');
  const csvText = fs.readFileSync(csvPath, 'utf8');
  const rows = csvText.trim().split(/\r?\n/).slice(1).filter(Boolean);

  assert.equal(rows.length, 160, 'benchmark dataset must contain exactly 160 labeled contracts');
  assert.ok(rows.some(row => row.startsWith('C21,AccessControl.sol,')));
  assert.ok(rows.some(row => row.startsWith('C22,CrowdFund.sol,')));
  assert.ok(rows.some(row => row.startsWith('C23,VulnerableBank.sol,')));
  assert.ok(rows.some(row => row.startsWith('C24,Counter.sol,')));
});

test('batch analyzer produces experimental evaluation summary', () => {
  execSync('node .agents/skills/batch-analyzer.js', { cwd: repoRoot, stdio: 'pipe' });
  const batchReport = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));

  assert.ok(batchReport.experimental_evaluation, 'expected full dataset evaluation metadata');
  assert.equal(batchReport.experimental_evaluation.dataset, 'Smart Contract Vulnerability Benchmark');
  assert.equal(batchReport.total_contracts, 160, 'batch report must cover all 160 augmented contracts');
  assert.ok(Number.isInteger(batchReport.summary.low_count));
  assert.ok(Number.isFinite(batchReport.summary.average_fuzzy_risk_score));
  assert.ok(batchReport.experimental_evaluation.total_contracts >= 1, 'contract count should be > 0');
  assert.ok(Number.isFinite(batchReport.experimental_evaluation.micro_average.accuracy));
  assert.ok(Number.isFinite(batchReport.experimental_evaluation.micro_average.FP));
  assert.ok(Number.isFinite(batchReport.experimental_evaluation.micro_average.FN));
  assert.ok(batchReport.experimental_evaluation.validation);
  assert.ok(batchReport.experimental_evaluation.per_type);
});
