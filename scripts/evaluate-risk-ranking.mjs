import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentFile = fileURLToPath(import.meta.url);
const rootDir = path.resolve(path.dirname(currentFile), '..');

export function findingKey(finding) {
  if (finding.finding_id || finding.review_id) return String(finding.finding_id || finding.review_id).toLowerCase();
  let contract = String(finding.contractFile || finding.contract || finding.analyzed_file || '').replace(/^contracts\//, '');
  if (contract && !contract.toLowerCase().endsWith('.sol')) contract += '.sol';
  const type = String(finding.type || '');
  const functionName = String(finding.function || '');
  const line = String(finding.line ?? '');
  return [contract, type, functionName, line].join('|').toLowerCase();
}

function averageRanks(values) {
  const indexed = values.map((value, index) => ({ value, index })).sort((a, b) => a.value - b.value);
  const ranks = new Array(values.length);
  let start = 0;
  while (start < indexed.length) {
    let end = start + 1;
    while (end < indexed.length && indexed[end].value === indexed[start].value) end += 1;
    const averageRank = ((start + 1) + end) / 2;
    for (let index = start; index < end; index += 1) ranks[indexed[index].index] = averageRank;
    start = end;
  }
  return ranks;
}

function pearsonCorrelation(left, right) {
  const leftMean = left.reduce((sum, value) => sum + value, 0) / left.length;
  const rightMean = right.reduce((sum, value) => sum + value, 0) / right.length;
  let covariance = 0;
  let leftVariance = 0;
  let rightVariance = 0;
  for (let index = 0; index < left.length; index += 1) {
    const x = left[index] - leftMean;
    const y = right[index] - rightMean;
    covariance += x * y;
    leftVariance += x * x;
    rightVariance += y * y;
  }
  const denominator = Math.sqrt(leftVariance * rightVariance);
  return denominator > 0 ? covariance / denominator : null;
}

function normalizedRelevance(annotation) {
  const score = Number(annotation.reference_score);
  const type = String(annotation.reference_type || '').toLowerCase();
  if (type.includes('cvss')) return Math.max(0, Math.min(5, score / 2));
  return Math.max(0, Math.min(5, score));
}

function dcg(items, k) {
  return items.slice(0, k).reduce((sum, item, index) => {
    const gain = (2 ** item.relevance) - 1;
    return sum + gain / Math.log2(index + 2);
  }, 0);
}

export function calculateRankingMetrics(rows, k = 5) {
  if (rows.length < 2) {
    return { sample_count: rows.length, spearman_rho: null, ndcg_at_k: null, pairwise_accuracy: null, k };
  }

  const predictedRanks = averageRanks(rows.map((row) => row.predicted_score));
  const referenceRanks = averageRanks(rows.map((row) => row.reference_score));
  const rankedPredicted = [...rows].sort((a, b) => b.predicted_score - a.predicted_score);
  const relevanceRows = rows.map((row) => ({ ...row, relevance: row.relevance ?? row.reference_score }));
  const ideal = [...relevanceRows].sort((a, b) => b.relevance - a.relevance);
  const actualDcg = dcg(rankedPredicted.map((row) => ({ ...row, relevance: row.relevance ?? row.reference_score })), k);
  const idealDcg = dcg(ideal, k);

  let concordant = 0;
  let comparable = 0;
  for (let left = 0; left < rows.length; left += 1) {
    for (let right = left + 1; right < rows.length; right += 1) {
      const referenceDelta = rows[left].reference_score - rows[right].reference_score;
      if (referenceDelta === 0) continue;
      comparable += 1;
      const predictedDelta = rows[left].predicted_score - rows[right].predicted_score;
      concordant += predictedDelta === 0 ? 0.5 : Math.sign(referenceDelta) === Math.sign(predictedDelta) ? 1 : 0;
    }
  }

  return {
    sample_count: rows.length,
    spearman_rho: pearsonCorrelation(predictedRanks, referenceRanks),
    ndcg_at_k: idealDcg > 0 ? actualDcg / idealDcg : null,
    pairwise_accuracy: comparable > 0 ? concordant / comparable : null,
    k
  };
}

export function calculateWeightedCohenKappa(ratingsA, ratingsB, levels = 5) {
  if (ratingsA.length !== ratingsB.length || ratingsA.length === 0) return null;
  const observed = Array.from({ length: levels }, () => Array(levels).fill(0));
  const rowTotals = Array(levels).fill(0);
  const columnTotals = Array(levels).fill(0);
  for (let index = 0; index < ratingsA.length; index += 1) {
    const row = ratingsA[index] - 1;
    const column = ratingsB[index] - 1;
    observed[row][column] += 1;
    rowTotals[row] += 1;
    columnTotals[column] += 1;
  }

  const total = ratingsA.length;
  let observedAgreement = 0;
  let expectedAgreement = 0;
  for (let row = 0; row < levels; row += 1) {
    for (let column = 0; column < levels; column += 1) {
      const agreementWeight = 1 - ((row - column) ** 2 / ((levels - 1) ** 2));
      observedAgreement += agreementWeight * observed[row][column] / total;
      expectedAgreement += agreementWeight * rowTotals[row] * columnTotals[column] / (total ** 2);
    }
  }
  return expectedAgreement === 1 ? null : (observedAgreement - expectedAgreement) / (1 - expectedAgreement);
}

function ratingValue(item) {
  return Number(item?.rating ?? item?.priority_score ?? item?.reference_score);
}

function scorePairedRaters(report, annotationsA, annotationsB) {
  const findings = flattenReport(report);
  const byKey = new Map(findings.map((finding) => [findingKey(finding), finding]));
  const aliases = report.review_aliases || {};
  const normalizeA = (id) => normalizeRaterFindingId(id, 'rater-a', aliases);
  const normalizeB = (id) => normalizeRaterFindingId(id, 'rater-b', aliases);
  const mapA = new Map(annotationsA.map((item) => [normalizeA(findingKey(item)), item]));
  const mapB = new Map(annotationsB.map((item) => [normalizeB(findingKey(item)), item]));
  const ids = [...new Set([...mapA.keys(), ...mapB.keys()])];
  const pairs = [];
  const unmatched = [];
  const invalid = [];
  const abstained = [];

  for (const id of ids) {
    const first = mapA.get(id);
    const second = mapB.get(id);
    if (!first || !second) {
      unmatched.push({ finding_id: id, missing_rater: first ? 'rater-b' : 'rater-a' });
      continue;
    }
    const scoreA = ratingValue(first);
    const scoreB = ratingValue(second);
    if (first.rating === null || second.rating === null || first.rating === '' || second.rating === '') {
      abstained.push({ finding_id: id, rater_a_abstained: first.rating === null || first.rating === '', rater_b_abstained: second.rating === null || second.rating === '' });
      continue;
    }
    if (![scoreA, scoreB].every((score) => Number.isInteger(score) && score >= 1 && score <= 5)) {
      invalid.push({ finding_id: id, reason: 'Both raters must provide an integer priority from 1 to 5.' });
      continue;
    }
    const finding = byKey.get(id);
    if (!finding) {
      unmatched.push({ finding_id: id, missing_from_report: true });
      continue;
    }
    const factors = finding.risk_factors || {};
    const linearRaw = 2 * Number(factors.impact || 0)
      + 2 * Number(factors.exploitability || 0)
      + Number(factors.scope || 0);
    pairs.push({
      finding_id: id,
      rater_a_score: scoreA,
      rater_b_score: scoreB,
      mean_priority: (scoreA + scoreB) / 2,
      fuzzy_score: Number(finding.fuzzy_risk_score ?? Number(finding.risk_score || 0) * 4),
      linear_score: linearRaw * 4,
      category_default_score: Number(finding.category_default_score ?? (finding.risk_score || 0) * 4),
      source_type: finding.type,
      source_dataset: finding.dataset || null
    });
  }

  const raterA = pairs.map((pair) => pair.rater_a_score);
  const raterB = pairs.map((pair) => pair.rater_b_score);
  const referenceRows = pairs.map((pair) => ({ finding_id: pair.finding_id, reference_score: pair.mean_priority, relevance: pair.mean_priority }));
  const fuzzyRows = pairs.map((pair, index) => ({ ...referenceRows[index], predicted_score: pair.fuzzy_score }));
  const linearRows = pairs.map((pair, index) => ({ ...referenceRows[index], predicted_score: pair.linear_score }));
  const categoryDefaultRows = pairs.map((pair, index) => ({ ...referenceRows[index], predicted_score: pair.category_default_score }));
  const complete = pairs.length >= 2;

  const categoryAgreement = {};
  for (const type of [...new Set(pairs.map((pair) => pair.source_type).filter(Boolean))]) {
    const subset = pairs.filter((pair) => pair.source_type === type);
    if (subset.length) {
      const a = subset.map((pair) => pair.rater_a_score);
      const b = subset.map((pair) => pair.rater_b_score);
      categoryAgreement[type] = {
        item_count: subset.length,
        weighted_cohens_kappa_quadratic: calculateWeightedCohenKappa(a, b),
        exact_agreement_rate: a.filter((score, index) => score === b[index]).length / subset.length,
        within_one_point_rate: a.filter((score, index) => Math.abs(score - b[index]) <= 1).length / subset.length
      };
    }
  }

  const bootstrap = complete ? bootstrapRankingMetrics(fuzzyRows, 1000, 'blocksafe-ranking-bootstrap-v1') : null;
  if (bootstrap) {
    bootstrap.spearman_rho.point_estimate = calculateRankingMetrics(fuzzyRows).spearman_rho;
    bootstrap.ndcg_at_k.point_estimate = calculateRankingMetrics(fuzzyRows).ndcg_at_k;
    bootstrap.pairwise_accuracy.point_estimate = calculateRankingMetrics(fuzzyRows).pairwise_accuracy;
  }

  return {
    status: complete ? 'paired_review_evaluated' : 'awaiting_two_raters',
    ranking_model: 'mamdani-v1',
    reference_type: 'mean_two_rater_priority_1_to_5',
    annotation_count: ids.length,
    matched_double_rated_findings: pairs.length,
    agreement: {
      weighted_cohens_kappa_quadratic: raterA.length ? calculateWeightedCohenKappa(raterA, raterB) : null,
      exact_agreement_rate: pairs.length ? raterA.filter((score, index) => score === raterB[index]).length / pairs.length : null,
      within_one_point_rate: pairs.length ? raterA.filter((score, index) => Math.abs(score - raterB[index]) <= 1).length / pairs.length : null,
      item_count: pairs.length,
      per_category: categoryAgreement,
      note: 'Quadratic-weighted Cohen kappa overall and per vulnerability category.'
    },
    ranking_metrics: complete ? calculateRankingMetrics(fuzzyRows) : null,
    bootstrap_95_ci: bootstrap,
    ablation: complete ? {
      fuzzy_mamdani_per_finding_factors: calculateRankingMetrics(fuzzyRows),
      fuzzy_mamdani_category_defaults: calculateRankingMetrics(categoryDefaultRows),
      linear_weighted_score: calculateRankingMetrics(linearRows),
      comparison: 'The first isolates per-finding factor estimation versus category-default fuzzy scoring; the linear column compares a linear score using per-finding factors.'
    } : null,
    unmatched_annotations: unmatched,
    invalid_annotations: invalid,
    abstentions: abstained,
    paired_findings: pairs,
    note: complete
      ? 'Exploratory expert-priority ranking metrics on a coverage sample. Confidence intervals use 1000 finding-level bootstrap resamples.'
      : 'At least two matched findings with valid ratings from both independent raters are required.'
  };
}

function flattenReport(report) {
  if (Array.isArray(report.contracts)) {
    return report.contracts.flatMap((contract) => (contract.vulnerabilities || []).map((finding) => ({
      ...finding,
      contractFile: contract.contractFile || contract.analyzed_file
    })));
  }
  return (report.vulnerabilities || []).map((finding) => ({
    ...finding,
    contractFile: report.analyzed_file || report.contractFile
  }));
}

export function evaluateRiskRanking(report, annotations, secondRaterAnnotations = null) {
  if (Array.isArray(secondRaterAnnotations)) return scorePairedRaters(report, annotations, secondRaterAnnotations);
  const findings = flattenReport(report);
  const byKey = new Map(findings.map((finding) => [findingKey(finding), finding]));
  const matched = [];
  const unmatched = [];
  const invalid = [];

  for (const annotation of annotations) {
    const key = findingKey(annotation);
    const finding = byKey.get(key);
    const referenceScore = Number(annotation.reference_score);
    const isCvss = String(annotation.reference_type || '').toLowerCase().includes('cvss');
    const minimumScore = isCvss ? 0 : 1;
    const maximumScore = isCvss ? 10 : 5;
    if (!Number.isFinite(referenceScore) || referenceScore < minimumScore || referenceScore > maximumScore) {
      invalid.push({ key, reason: isCvss ? 'CVSS reference_score must be between 0 and 10.' : 'Auditor reference_score must be between 1 and 5.' });
      continue;
    }
    if (!finding) {
      unmatched.push(key);
      continue;
    }
    const fuzzyScore = Number(finding.fuzzy_risk_score ?? Number(finding.risk_score || 0) * 4);
    matched.push({
      finding_id: key,
      predicted_score: fuzzyScore,
      reference_score: normalizedRelevance(annotation),
      relevance: normalizedRelevance(annotation),
      reference_type: annotation.reference_type || 'auditor_priority'
    });
  }

  const referenceTypes = [...new Set(matched.map((row) => row.reference_type))];
  const referenceScales = new Set(referenceTypes.map((type) => String(type).toLowerCase().includes('cvss') ? 'cvss' : 'auditor'));
  const mixedScales = referenceScales.size > 1;
  const metrics = calculateRankingMetrics(matched);
  return {
    status: mixedScales ? 'mixed_reference_scales' : matched.length >= 2 ? 'evaluated' : 'awaiting_reference_labels',
    ranking_model: 'mamdani-v1',
    reference_types: referenceTypes,
    annotation_count: annotations.length,
    matched_findings: matched.length,
    unmatched_annotations: unmatched,
    invalid_annotations: invalid,
    metrics: matched.length >= 2 && !mixedScales ? metrics : null,
    note: mixedScales
      ? 'CVSS scores and auditor-priority scores use incompatible scales; evaluate them in separate runs.'
      : matched.length >= 2
      ? 'Metrics compare finding order against supplied auditor priorities or CVSS references; labels are external to the fuzzy scorer.'
      : 'At least two matched, independently labeled findings are required. No ranking-quality metric is reported until reference labels are supplied.'
  };
}

function deterministicSeed(seedText) {
  let seed = 2166136261;
  for (let index = 0; index < seedText.length; index += 1) {
    seed ^= seedText.charCodeAt(index);
    seed = Math.imul(seed, 16777619);
  }
  return seed >>> 0;
}

function mulberry32(seed) {
  return function random() {
    let value = seed += 0x6D2B79F5;
    value = Math.imul(value ^ value >>> 15, value | 1);
    value ^= value + Math.imul(value ^ value >>> 7, value | 61);
    return ((value ^ value >>> 14) >>> 0) / 4294967296;
  };
}

function percentile(sortedValues, percentileValue) {
  if (!sortedValues.length) return null;
  const index = (sortedValues.length - 1) * percentileValue;
  const lower = Math.floor(index);
  const upper = Math.ceil(index);
  if (lower === upper) return sortedValues[lower];
  return sortedValues[lower] + (sortedValues[upper] - sortedValues[lower]) * (index - lower);
}

export function bootstrapRankingMetrics(rows, resamples = 1000, seedText = 'blocksafe-ranking-bootstrap-v1') {
  if (rows.length < 2) return null;
  const random = mulberry32(deterministicSeed(seedText));
  const estimates = { spearman_rho: [], ndcg_at_k: [], pairwise_accuracy: [] };
  for (let sample = 0; sample < resamples; sample += 1) {
    const resampled = [];
    for (let index = 0; index < rows.length; index += 1) {
      resampled.push(rows[Math.floor(random() * rows.length)]);
    }
    const uniqueCount = new Set(resampled.map((row) => row.finding_id || JSON.stringify(row))).size;
    if (uniqueCount < 2) continue;
    const metrics = calculateRankingMetrics(resampled);
    for (const key of Object.keys(estimates)) {
      if (Number.isFinite(metrics[key])) estimates[key].push(metrics[key]);
    }
  }
  const summarize = (values) => {
    values.sort((a, b) => a - b);
    return {
      point_estimate: null,
      ci95: values.length ? [Number(percentile(values, 0.025).toFixed(4)), Number(percentile(values, 0.975).toFixed(4))] : null,
      resamples_used: values.length
    };
  };
  return {
    method: 'paired finding bootstrap with replacement',
    resamples_requested: resamples,
    seed: seedText,
    spearman_rho: summarize(estimates.spearman_rho),
    ndcg_at_k: summarize(estimates.ndcg_at_k),
    pairwise_accuracy: summarize(estimates.pairwise_accuracy)
  };
}

function main() {
  const reportPath = process.argv[2] ? path.resolve(process.argv[2]) : path.join(rootDir, 'reports', 'report.json');
  const annotationPath = process.argv[3] ? path.resolve(process.argv[3]) : path.join(rootDir, 'data', 'risk-priority-annotations.json');
  const secondAnnotationPath = process.argv[4] ? path.resolve(process.argv[4]) : null;
  const outputPath = path.join(rootDir, 'reports', 'risk-ranking-evaluation.json');
  const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  const annotations = fs.existsSync(annotationPath) ? JSON.parse(fs.readFileSync(annotationPath, 'utf8')) : [];
  const secondAnnotations = secondAnnotationPath && fs.existsSync(secondAnnotationPath)
    ? JSON.parse(fs.readFileSync(secondAnnotationPath, 'utf8'))
    : null;
  const getItems = (value) => Array.isArray(value) ? value : Array.isArray(value?.items) ? value.items : [];
  const result = evaluateRiskRanking(
    report,
    getItems(annotations),
    secondAnnotations ? getItems(secondAnnotations) : null
  );
  result.report_path = path.relative(rootDir, reportPath);
  result.annotation_path = path.relative(rootDir, annotationPath);
  if (secondAnnotationPath) result.second_rater_annotation_path = path.relative(rootDir, secondAnnotationPath);
  result.generated_at = new Date().toISOString();
  fs.writeFileSync(outputPath, JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ output: path.relative(rootDir, outputPath), ...result }, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === currentFile) main();

function normalizeRaterFindingId(id, rater, aliases) {
  return aliases?.[rater]?.[id] || id;
}
