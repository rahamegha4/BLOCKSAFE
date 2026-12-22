import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const csvPath = path.join(rootDir, 'data', 'smart-contract-vulnerability-benchmark.csv');
const slitherPath = path.join(rootDir, 'reports', 'slither-all.txt');
const mythrilMetricsPath = path.join(rootDir, 'reports', 'mythril-benchmark-metrics.json');
const nativeMetricsPath = path.join(rootDir, 'reports', 'native-benchmark-metrics.json');
const outputPath = path.join(rootDir, 'reports', 'detector-comparison.json');

const parseCsv = (text) => {
  const rows = text.trim().split(/\r?\n/).filter(Boolean);
  if (rows.length < 2) return [];
  const headers = rows[0].split(',').map((value) => value.trim());
  return rows.slice(1).map((line) => {
    const values = line.split(',');
    const row = {};
    headers.forEach((header, index) => {
      row[header] = (values[index] ?? '').trim();
    });
    return row;
  });
};

const getSlitherMetrics = () => {
  const rows = parseCsv(fs.readFileSync(csvPath, 'utf8'));
  const lines = fs.readFileSync(slitherPath, 'utf8').split(/\r?\n/);
  let currentHeader = null;
  let currentContent = [];
  const blocks = [];

  for (const line of lines) {
    const match = line.match(/^=====\s*(.+?)\s*=====$/);
    if (match) {
      if (currentHeader && currentContent.length) blocks.push({ header: currentHeader, content: currentContent.join('\n').trim() });
      currentHeader = (match[1] || '').trim();
      currentContent = [];
      continue;
    }
    if (currentHeader) currentContent.push(line);
  }
  if (currentHeader && currentContent.length) blocks.push({ header: currentHeader, content: currentContent.join('\n').trim() });

  const lookup = {};
  for (const block of blocks) {
    const name = String(block.header || '').replace(/\.sol$/i, '').split('/').pop();
    try {
      const parsed = JSON.parse(block.content);
      lookup[name] = Array.isArray(parsed?.results?.detectors) ? parsed.results.detectors.length : 0;
    } catch {
      lookup[name] = 0;
    }
  }

  let tp = 0, tn = 0, fp = 0, fn = 0;
  for (const row of rows) {
    const contractName = row.Contract;
    const detected = Number(lookup[contractName] || 0) > 0;
    const vulnerable = String(row['Ground truth']).toLowerCase() === 'vulnerable';
    if (vulnerable && detected) tp += 1;
    if (vulnerable && !detected) fn += 1;
    if (!vulnerable && detected) fp += 1;
    if (!vulnerable && !detected) tn += 1;
  }

  const total = rows.length;
  const accuracy = (tp + tn) / total * 100;
  const precision = (tp + fp) > 0 ? (tp / (tp + fp)) * 100 : 0;
  const recall = (tp + fn) > 0 ? (tp / (tp + fn)) * 100 : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall / (precision + recall)) : 0;

  return {
    detector: 'slither',
    total_contracts: total,
    confusion_matrix: { TP: tp, FP: fp, FN: fn, TN: tn },
    metrics: {
      accuracy: Number(accuracy.toFixed(2)),
      precision: Number(precision.toFixed(2)),
      recall: Number(recall.toFixed(2)),
      f1_score: Number(f1.toFixed(2))
    }
  };
};

const getJson = (filePath) => JSON.parse(fs.readFileSync(filePath, 'utf8'));

const comparison = {
  dataset: 'Smart Contract Vulnerability Benchmark',
  total_contracts: parseCsv(fs.readFileSync(csvPath, 'utf8')).length,
  generated_at: new Date().toISOString(),
  detectors: {
    slither: getSlitherMetrics(),
    mythril: getJson(mythrilMetricsPath),
    native: getJson(nativeMetricsPath)
  }
};

fs.writeFileSync(outputPath, JSON.stringify(comparison, null, 2));
console.log(JSON.stringify({
  output: 'reports/detector-comparison.json',
  slither: comparison.detectors.slither.metrics,
  mythril: comparison.detectors.mythril.metrics,
  native: comparison.detectors.native.metrics
}, null, 2));
