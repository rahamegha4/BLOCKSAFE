import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateRankingMetrics, evaluateRiskRanking } from '../scripts/evaluate-risk-ranking.mjs';

const perfectOrder = [
  { predicted_score: 95, reference_score: 5 },
  { predicted_score: 70, reference_score: 4 },
  { predicted_score: 40, reference_score: 2 }
];

test('ranking metrics reward a perfect priority order', () => {
  const metrics = calculateRankingMetrics(perfectOrder);
  assert.equal(metrics.spearman_rho, 1);
  assert.equal(metrics.ndcg_at_k, 1);
  assert.equal(metrics.pairwise_accuracy, 1);
});

test('ranking metrics penalize an inverted order', () => {
  const metrics = calculateRankingMetrics([
    { predicted_score: 10, reference_score: 5 },
    { predicted_score: 50, reference_score: 3 },
    { predicted_score: 90, reference_score: 1 }
  ]);
  assert.equal(metrics.spearman_rho, -1);
  assert.ok(metrics.ndcg_at_k < 1);
  assert.equal(metrics.pairwise_accuracy, 0);
});

test('reference evaluation requires matching external labels', () => {
  const report = {
    analyzed_file: 'Vault',
    vulnerabilities: [
      { type: 'Reentrancy vulnerability', function: 'withdraw', line: 12, risk_score: 23, fuzzy_risk_score: 89.4 },
      { type: 'Access control issue', function: 'adminWithdraw', line: 24, risk_score: 19, fuzzy_risk_score: 73.8 }
    ]
  };
  const annotations = [
    { contract: 'Vault.sol', type: 'Reentrancy vulnerability', function: 'withdraw', line: 12, reference_score: 9.8, reference_type: 'CVSS 3.1' },
    { contract: 'Vault.sol', type: 'Access control issue', function: 'adminWithdraw', line: 24, reference_score: 7.5, reference_type: 'CVSS 3.1' }
  ];
  const result = evaluateRiskRanking(report, annotations);
  assert.equal(result.status, 'evaluated');
  assert.equal(result.matched_findings, 2);
  assert.equal(result.metrics.spearman_rho, 1);
});

test('no independent annotations means no performance claim', () => {
  const result = evaluateRiskRanking({ contracts: [] }, []);
  assert.equal(result.status, 'awaiting_reference_labels');
  assert.equal(result.metrics, null);
});

test('CVSS and auditor-priority scales are not combined', () => {
  const report = {
    contracts: [{
      contractFile: 'Vault.sol',
      vulnerabilities: [
        { type: 'Reentrancy vulnerability', function: 'withdraw', line: 12, fuzzy_risk_score: 89 },
        { type: 'Access control issue', function: 'adminWithdraw', line: 24, fuzzy_risk_score: 70 }
      ]
    }]
  };
  const result = evaluateRiskRanking(report, [
    { contract: 'Vault.sol', type: 'Reentrancy vulnerability', function: 'withdraw', line: 12, reference_score: 9.8, reference_type: 'CVSS 3.1' },
    { contract: 'Vault.sol', type: 'Access control issue', function: 'adminWithdraw', line: 24, reference_score: 4, reference_type: 'auditor_priority' }
  ]);
  assert.equal(result.status, 'mixed_reference_scales');
  assert.equal(result.metrics, null);
});
