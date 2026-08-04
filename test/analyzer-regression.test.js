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
  assert.equal(report.vulnerabilities[0].severity, 'High');
  assert.equal(report.vulnerabilities[0].risk_score, 19);
  assert.equal(report.attack_inference, 'Access control issue Possible');
  assert.equal(report.fix_applied, false);
  assert.ok(report.proof[0].output.includes('Access control issue'));
});

test('analyzer detects overflow vulnerability in CrowdFund', () => {
  const crowdFundContract = path.join(repoRoot, 'contracts', 'CrowdFund.sol');
  execSync(`node .agents/skills/analyzer.js ${JSON.stringify(crowdFundContract)}`, { cwd: repoRoot, stdio: 'pipe' });
  const report = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));

  const overflowIssue = report.vulnerabilities.find(v => v.type === 'Arithmetic overflow');
  assert.ok(overflowIssue, 'expected an Arithmetic overflow issue to be detected');
  assert.equal(overflowIssue.function, 'unsafeAdd');
  assert.equal(overflowIssue.line, 50);
});

test('analyzer applies distinct patches for reentrancy and overflow in CrowdFund', () => {
  const crowdFundContract = path.join(repoRoot, 'contracts', 'CrowdFund.sol');
  execSync(`node .agents/skills/analyzer.js ${JSON.stringify(crowdFundContract)} --apply-fix`, { cwd: repoRoot, stdio: 'pipe' });
  const report = JSON.parse(fs.readFileSync(path.join(repoRoot, 'reports', 'report.json'), 'utf8'));
  const fixedFilePath = path.join(repoRoot, 'contracts', 'CrowdFund_fixed.sol');
  const fixedCode = fs.readFileSync(fixedFilePath, 'utf8');

  assert.ok(report.remediation.patch_summary.some(item => item.includes('reentrancy guard')));
  assert.ok(report.remediation.patch_summary.some(item => item.includes('uint256')));
  assert.match(fixedCode, /modifier nonReentrant/);
  assert.match(fixedCode, /uint256/);
});
