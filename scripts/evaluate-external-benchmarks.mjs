import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { inferVulnerabilities } from '../.agents/skills/analyzer.js';

const currentFile = fileURLToPath(import.meta.url);
const rootDir = path.resolve(path.dirname(currentFile), '..');
const externalRoot = path.join(rootDir, 'data', 'external');
const supportedTypes = ['reentrancy', 'access_control', 'arithmetic_overflow'];
const typeAliases = {
  reentrancy: 'reentrancy',
  're-entrancy': 'reentrancy',
  access_control: 'access_control',
  'access control': 'access_control',
  'tx.origin': 'access_control',
  arithmetic: 'arithmetic_overflow',
  overflow: 'arithmetic_overflow',
  underflow: 'arithmetic_overflow',
  'overflow-underflow': 'arithmetic_overflow',
  'integer overflow': 'arithmetic_overflow',
  arithmetic_overflow: 'arithmetic_overflow'
};
const predictionAliases = {
  'Reentrancy vulnerability': 'reentrancy',
  'Access control issue': 'access_control',
  'Arithmetic overflow': 'arithmetic_overflow'
};

function normalizeLabel(label) {
  const normalized = String(label || '').trim().toLowerCase().replace(/\s+/g, ' ');
  return typeAliases[normalized] || null;
}

function computeBinaryMetrics(tp, fp, fn, tn) {
  const total = tp + fp + fn + tn;
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  return {
    TP: tp,
    FP: fp,
    FN: fn,
    TN: tn,
    precision: Number((precision * 100).toFixed(2)),
    recall: Number((recall * 100).toFixed(2)),
    f1_score: Number((precision + recall ? 2 * precision * recall / (precision + recall) * 100 : 0).toFixed(2)),
    support: tp + fn,
    total_type_decisions: total
  };
}

export function evaluateExternalSamples(records, { readSource, detect = inferVulnerabilities } = {}) {
  const byDataset = new Map();
  const duplicateHashes = new Map();
  const sampleResults = [];
  const unsupportedLabelCounts = {};
  let missingFiles = 0;

  for (const record of records) {
    let source;
    try {
      source = readSource(record);
    } catch (error) {
      missingFiles += 1;
      sampleResults.push({ dataset: record.dataset, contract: record.contract, status: 'missing_source', error: error.message });
      continue;
    }

    const hash = createHash('sha256').update(source).digest('hex');
    duplicateHashes.set(hash, (duplicateHashes.get(hash) || 0) + 1);
    const truth = new Set((record.labels || []).map(normalizeLabel).filter(Boolean));
    for (const label of record.labels || []) {
      if (!normalizeLabel(label)) unsupportedLabelCounts[label] = (unsupportedLabelCounts[label] || 0) + 1;
    }
    const findings = detect(source);
    const predicted = new Set(findings.map((finding) => predictionAliases[finding.type]).filter(Boolean));
    const datasetName = record.dataset || 'unknown';
    if (!byDataset.has(datasetName)) byDataset.set(datasetName, []);
    byDataset.get(datasetName).push({ record, truth, predicted, findings });

    sampleResults.push({
      dataset: datasetName,
      contract: record.contract,
      source_sha256: hash,
      expected_vulnerable: Boolean(record.expected_vulnerable),
      ground_truth_types: [...truth],
      predicted_types: [...predicted],
      unsupported_ground_truth_types: (record.labels || []).filter((label) => !normalizeLabel(label)),
      status: 'ok'
    });
  }

  const datasetReports = Object.fromEntries([...byDataset.entries()].map(([dataset, samples]) => {
    const typeMetrics = Object.fromEntries(supportedTypes.map((type) => {
      let tp = 0; let fp = 0; let fn = 0; let tn = 0;
      for (const sample of samples) {
        const actual = sample.truth.has(type);
        const predicted = sample.predicted.has(type);
        if (actual && predicted) tp += 1;
        else if (!actual && predicted) fp += 1;
        else if (actual && !predicted) fn += 1;
        else tn += 1;
      }
      return [type, computeBinaryMetrics(tp, fp, fn, tn)];
    }));

    const totals = Object.values(typeMetrics).reduce((sum, metric) => ({
      tp: sum.tp + metric.TP,
      fp: sum.fp + metric.FP,
      fn: sum.fn + metric.FN,
      tn: sum.tn + metric.TN
    }), { tp: 0, fp: 0, fn: 0, tn: 0 });
    const supportedLabels = samples.filter((sample) => sample.truth.size > 0).length;
    const unsupportedOnly = samples.filter((sample) => !(sample.record.labels || []).some((label) => normalizeLabel(label))).length;
    const macroF1 = Object.values(typeMetrics).reduce((sum, metric) => sum + metric.f1_score, 0) / supportedTypes.length;

    return [dataset, {
      contracts: samples.length,
      labeled_with_supported_types: supportedLabels,
      unsupported_only_contracts: unsupportedOnly,
      type_level_metrics: typeMetrics,
      macro_average_f1: Number(macroF1.toFixed(2)),
      micro_average_supported_types: computeBinaryMetrics(totals.tp, totals.fp, totals.fn, totals.tn),
      caveat: 'Metrics cover only the supported mapping (reentrancy, access control, arithmetic overflow); other dataset categories are reported as unsupported and are not represented as negatives.'
    }];
  }));

  const uniqueHashes = duplicateHashes.size;
  const duplicatedSamples = [...duplicateHashes.values()].reduce((sum, count) => sum + Math.max(0, count - 1), 0);
  return {
    status: records.length && !missingFiles ? 'completed' : 'incomplete',
    model: 'BLOCKSAFE native heuristic detector',
    source_manifest: 'data/external/manifest.json',
    dataset_count: Object.keys(datasetReports).length,
    input_contracts: records.length,
    analyzed_contracts: sampleResults.filter((sample) => sample.status === 'ok').length,
    missing_source_files: missingFiles,
    unique_source_hashes: uniqueHashes,
    duplicate_source_instances: duplicatedSamples,
    supported_types: supportedTypes,
    unsupported_label_counts: unsupportedLabelCounts,
    datasets: datasetReports,
    samples: sampleResults,
    methodology: 'Each external source contract is read without modification; source is passed to the native detector directly (no generated test execution or source patching). Ground-truth vulnerability categories are mapped only to detector-supported families; type-level binary metrics are reported per dataset.',
    fixed_seed: true,
    sample_size_limit: records.length
  };
}

export function deterministicExternalSample(records, seedText, limit) {
  const keyed = records.map((record, index) => ({
    record,
    hash: createHash('sha256').update(`${seedText}:${record.dataset}:${record.contract}:${index}`).digest('hex')
  }));
  keyed.sort((a, b) => a.hash.localeCompare(b.hash));
  return keyed.slice(0, limit || keyed.length).map((item) => item.record);
}

function main() {
  const manifestArg = process.argv[2] && !process.argv[2].startsWith('--') ? process.argv[2] : null;
  const manifestPath = manifestArg ? path.resolve(manifestArg) : path.join(externalRoot, 'manifest.json');
  const outputPath = path.join(rootDir, 'reports', 'external-benchmark-evaluation.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error('External benchmark manifest is missing. Run npm run benchmark:external:prepare first.');
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const args = process.argv.slice(2);
  const seedArg = args.find((arg) => arg.startsWith('--seed='));
  const sampleArg = args.find((arg) => arg.startsWith('--sample-size='));
  const seedText = seedArg ? seedArg.split('=')[1] : 'blocksafe-external-evaluation-v1';
  const sampleSize = sampleArg ? Number(sampleArg.split('=')[1]) : (manifest.records || []).length;
  const selectedRecords = deterministicExternalSample(manifest.records || [], seedText, sampleSize);
  let result = evaluateExternalSamples(selectedRecords, {
    readSource: (record) => {
      const sourcePath = path.resolve(externalRoot, record.path);
      const relative = path.relative(externalRoot, sourcePath);
      if (relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) throw new Error('Manifest path escapes data/external.');
      return fs.readFileSync(sourcePath, 'utf8');
    }
  });
  result.source_revisions = manifest.source_revisions || {};
  result.dataset_provenance = manifest.datasets || [];
  result.generated_at = new Date().toISOString();
  result.sampling = {
    method: 'deterministic_hash_sort',
    fixed_seed: seedText,
    sample_size_limit: sampleSize,
    contracts_selected: selectedRecords.length
  };
  fs.writeFileSync(outputPath, JSON.stringify(result, null, 2));
  console.log(JSON.stringify({
    output: path.relative(rootDir, outputPath),
    status: result.status,
    input_contracts: result.input_contracts,
    analyzed_contracts: result.analyzed_contracts,
    duplicate_source_instances: result.duplicate_source_instances,
    datasets: Object.fromEntries(Object.entries(result.datasets).map(([name, report]) => [name, { contracts: report.contracts, type_level_metrics: report.type_level_metrics }]))
  }, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === currentFile) main();
