import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const featureMatrixPath = path.join(repoRoot, 'reports', 'feature-matrix.json');
const outputPath = path.join(repoRoot, 'reports', 'phase2-risk-ranking.json');

const clamp = (value, min, max) => Math.min(Math.max(value, min), max);

const computeMetrics = (actual, predicted) => {
  const tp = actual.filter((value, index) => value === 1 && predicted[index] === 1).length;
  const tn = actual.filter((value, index) => value === 0 && predicted[index] === 0).length;
  const fp = actual.filter((value, index) => value === 0 && predicted[index] === 1).length;
  const fn = actual.filter((value, index) => value === 1 && predicted[index] === 0).length;

  const accuracy = ((tp + tn) / actual.length) * 100;
  const precision = tp + fp === 0 ? 0 : (tp / (tp + fp)) * 100;
  const recall = tp + fn === 0 ? 0 : (tp / (tp + fn)) * 100;
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall / (precision + recall));

  return { tp, tn, fp, fn, accuracy, precision, recall, f1 };
};

const buildRiskRanking = () => {
  const matrix = JSON.parse(fs.readFileSync(featureMatrixPath, 'utf8'));

  const ranked = matrix.features
    .map((item) => {
      const familyWeights = {
        reentrancy: 35,
        access_control: 30,
        arithmetic_overflow: 25,
        unknown: 5
      };

      const base = familyWeights[item.vulnerability_family] ?? 5;
      const score =
        base +
        (item.slither_hits * 12) +
        (item.mythril_hits * 15) +
        (item.native_hits * 10) +
        (item.detector_agreement * 8) +
        (item.feature_vector.slither_flag * 8) +
        (item.feature_vector.mythril_flag * 10) +
        (item.feature_vector.native_flag * 5);

      return {
        id: item.id,
        contract: item.contract,
        expected_label: item.expected_label,
        vulnerability_family: item.vulnerability_family,
        detector_agreement: item.detector_agreement,
        slither_hits: item.slither_hits,
        mythril_hits: item.mythril_hits,
        native_hits: item.native_hits,
        heuristic_score: clamp(Math.round(score), 0, 100),
        predicted_label: clamp(Math.round(score), 0, 100) >= 50 ? 1 : 0,
        risk_bucket: clamp(Math.round(score), 0, 100) >= 70 ? 'high' : clamp(Math.round(score), 0, 100) >= 40 ? 'medium' : 'low'
      };
    })
    .sort((a, b) => b.heuristic_score - a.heuristic_score);

  const actual = ranked.map((item) => item.expected_label);
  const predicted = ranked.map((item) => item.predicted_label);
  const metrics = computeMetrics(actual, predicted);

  const payload = {
    dataset: matrix.dataset,
    generated_at: new Date().toISOString(),
    model: {
      name: 'evidence-weighted-risk-ranker',
      threshold: 50,
      feature_weights: {
        reentrancy: 35,
        access_control: 30,
        arithmetic_overflow: 25,
        slither_hits: 12,
        mythril_hits: 15,
        native_hits: 10,
        detector_agreement: 8,
        feature_flags: 8
      }
    },
    metrics,
    ranked_contracts: ranked.map((item) => ({
      rank: ranked.indexOf(item) + 1,
      contract: item.contract,
      risk_score: item.heuristic_score,
      risk_bucket: item.risk_bucket,
      vulnerability_family: item.vulnerability_family,
      expected_label: item.expected_label,
      predicted_label: item.predicted_label,
      slither_hits: item.slither_hits,
      mythril_hits: item.mythril_hits,
      native_hits: item.native_hits,
      detector_agreement: item.detector_agreement
    }))
  };

  fs.writeFileSync(outputPath, JSON.stringify(payload, null, 2));
  return payload;
};

const result = buildRiskRanking();
console.log(JSON.stringify({
  output: 'reports/phase2-risk-ranking.json',
  threshold: result.model.threshold,
  accuracy: Number(result.metrics.accuracy).toFixed(2),
  precision: Number(result.metrics.precision).toFixed(2),
  recall: Number(result.metrics.recall).toFixed(2),
  f1: Number(result.metrics.f1).toFixed(2),
  top_contract: result.ranked_contracts[0]?.contract,
  top_score: result.ranked_contracts[0]?.risk_score
}, null, 2));
