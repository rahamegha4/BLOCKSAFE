import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateWeightedCohenKappa, bootstrapRankingMetrics, evaluateRiskRanking } from '../scripts/evaluate-risk-ranking.mjs';

const report = {
  contracts: [{
    contractFile: 'review-set/alpha.sol',
    vulnerabilities: [
      { review_id: 'alpha|reentrancy|withdraw|10', type: 'Reentrancy vulnerability', function: 'withdraw', line: 10, fuzzy_risk_score: 90, risk_factors: { impact: 5, exploitability: 5, scope: 4 } },
      { review_id: 'alpha|access|admin|20', type: 'Access control issue', function: 'admin', line: 20, fuzzy_risk_score: 29.6, risk_factors: { impact: 1, exploitability: 1, scope: 4 } },
      { review_id: 'alpha|overflow|increase|30', type: 'Arithmetic overflow', function: 'increase', line: 30, fuzzy_risk_score: 16, risk_factors: { impact: 1, exploitability: 3, scope: 1 } }
    ]
  }]
};

const packet = (ratings) => ratings.map(([finding_id, rating]) => ({ finding_id, rating, rationale: 'independent review' }));

test('quadratic weighted Cohen kappa is 1 for identical raters', () => {
  assert.equal(calculateWeightedCohenKappa([1, 3, 5], [1, 3, 5]), 1);
});

test('paired review reports agreement and shows fuzzy-versus-linear ranker ablation', () => {
  const ids = ['alpha|reentrancy|withdraw|10', 'alpha|access|admin|20', 'alpha|overflow|increase|30'];
  const ratings = [[ids[0], 5], [ids[1], 4], [ids[2], 2]];
  const result = evaluateRiskRanking(report, packet(ratings), packet(ratings));
  assert.equal(result.status, 'paired_review_evaluated');
  assert.equal(result.matched_double_rated_findings, 3);
  assert.equal(result.agreement.weighted_cohens_kappa_quadratic, 1);
  assert.ok(result.ablation.fuzzy_mamdani_per_finding_factors.spearman_rho > result.ablation.linear_weighted_score.spearman_rho);
  assert.ok(Number.isFinite(result.ablation.linear_weighted_score.ndcg_at_k));
});

test('paired review refuses incomplete or invalid double ratings', () => {
  const raterA = packet([['alpha|reentrancy|withdraw|10', 5], ['alpha|access|admin|20', 0]]);
  const raterB = packet([['alpha|reentrancy|withdraw|10', 4], ['alpha|access|admin|20', 3]]);
  const result = evaluateRiskRanking(report, raterA, raterB);
  assert.equal(result.status, 'awaiting_two_raters');
  assert.equal(result.matched_double_rated_findings, 1);
  assert.equal(result.invalid_annotations.length, 1);
  assert.equal(result.ranking_metrics, null);
});

test('paired review counts a mutually abstained case without inventing a rating', () => {
  const ids = ['alpha|reentrancy|withdraw|10'];
  const result = evaluateRiskRanking(report, packet([[ids[0], null]]), packet([[ids[0], null]]));
  assert.equal(result.matched_double_rated_findings, 0);
  assert.equal(result.abstentions.length, 1);
  assert.equal(result.ranking_metrics, null);
});

test('rater aliases join separate opaque IDs to the private report finding', () => {
  const aliasedReport = {
    ...report,
    review_aliases: {
      'rater-a': { 'opaque-a': 'alpha|reentrancy|withdraw|10' },
      'rater-b': { 'opaque-b': 'alpha|reentrancy|withdraw|10' }
    }
  };
  const result = evaluateRiskRanking(aliasedReport, packet([['opaque-a', 5]]), packet([['opaque-b', 5]]));
  assert.equal(result.status, 'awaiting_two_raters');
  assert.equal(result.matched_double_rated_findings, 1);
});

test('bootstrap returns 95 percent intervals and per-category kappa is reported', () => {
  const rows = [
    { finding_id: 'a', predicted_score: 90, reference_score: 5, relevance: 5 },
    { finding_id: 'b', predicted_score: 70, reference_score: 4, relevance: 4 },
    { finding_id: 'c', predicted_score: 50, reference_score: 3, relevance: 3 }
  ];
  const bootstrap = bootstrapRankingMetrics(rows, 1000, 'test-bootstrap');
  assert.equal(bootstrap.resamples_requested, 1000);
  assert.ok(Array.isArray(bootstrap.spearman_rho.ci95));

  const ids = ['alpha|reentrancy|withdraw|10', 'alpha|access|admin|20', 'alpha|overflow|increase|30'];
  const result = evaluateRiskRanking(report, packet(ids.map((id, index) => [id, 5 - index])), packet(ids.map((id, index) => [id, 5 - index])));
  assert.ok(result.agreement.per_category);
  assert.equal(Object.keys(result.agreement.per_category).length, 3);
});
