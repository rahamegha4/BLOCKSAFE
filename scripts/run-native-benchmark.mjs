import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const csvPath = path.join(rootDir, 'data', 'smart-contract-vulnerability-benchmark.csv');
const reportPath = path.join(rootDir, 'reports', 'report.json');
const metricsPath = path.join(rootDir, 'reports', 'native-benchmark-metrics.json');
const rawResultsPath = path.join(rootDir, 'reports', 'native-all.json');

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

const metrics = (tp, tn, fp, fn, total) => {
  const accuracy = total > 0 ? ((tp + tn) / total) * 100 : 0;
  const precision = tp + fp > 0 ? (tp / (tp + fp)) * 100 : 0;
  const recall = tp + fn > 0 ? (tp / (tp + fn)) * 100 : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall / (precision + recall)) : 0;
  return { accuracy, precision, recall, f1 };
};

const run = () => {
  const rows = parseCsv(fs.readFileSync(csvPath, 'utf8'));
  const results = [];
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;

  for (const row of rows) {
    const contractName = row.Contract;
    const contractFileName = contractName.endsWith('.sol') ? contractName : `${contractName}.sol`;
    const contractPath = path.join('contracts', contractFileName);
    const absoluteContractPath = path.join(rootDir, contractPath);

    if (!fs.existsSync(absoluteContractPath)) {
      results.push({
        contract: contractName,
        file: contractPath,
        ground_truth: row['Ground truth'],
        predicted: 0,
        detected: false,
        vulnerabilities: [],
        status: 'missing_contract',
        reason: 'File not found'
      });
      continue;
    }

    try {
      execSync(`node .agents/skills/analyzer.js ${JSON.stringify(contractPath)}`, {
        cwd: rootDir,
        stdio: 'pipe'
      });

      const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
      const vulnerabilities = Array.isArray(report?.vulnerabilities) ? report.vulnerabilities : [];
      const detected = vulnerabilities.length > 0;
      const groundTruth = row['Ground truth'] === 'Vulnerable' ? 1 : 0;
      const predicted = detected ? 1 : 0;

      if (groundTruth === 1 && predicted === 1) tp += 1;
      if (groundTruth === 0 && predicted === 0) tn += 1;
      if (groundTruth === 0 && predicted === 1) fp += 1;
      if (groundTruth === 1 && predicted === 0) fn += 1;

      results.push({
        contract: contractName,
        file: contractPath,
        ground_truth: row['Ground truth'],
        predicted,
        detected,
        vulnerabilities: vulnerabilities.map((item) => ({
          type: item.type,
          category: item.category,
          severity: item.severity,
          function: item.function,
          line: item.line,
          risk_score: item.risk_score
        })),
        status: 'ok'
      });
    } catch (error) {
      results.push({
        contract: contractName,
        file: contractPath,
        ground_truth: row['Ground truth'],
        predicted: 0,
        detected: false,
        vulnerabilities: [],
        status: 'error',
        reason: String(error?.message || error)
      });
    }
  }

  const total = rows.length;
  const m = metrics(tp, tn, fp, fn, total);

  const payload = {
    dataset: 'Smart Contract Vulnerability Benchmark',
    total_contracts: total,
    confusion_matrix: { TP: tp, FP: fp, FN: fn, TN: tn },
    metrics: {
      accuracy: Number(m.accuracy.toFixed(2)),
      precision: Number(m.precision.toFixed(2)),
      recall: Number(m.recall.toFixed(2)),
      f1_score: Number(m.f1.toFixed(2))
    },
    results
  };

  fs.writeFileSync(rawResultsPath, JSON.stringify(results, null, 2));
  fs.writeFileSync(metricsPath, JSON.stringify(payload, null, 2));

  console.log(JSON.stringify({
    metric_file: 'reports/native-benchmark-metrics.json',
    raw_results_file: 'reports/native-all.json',
    total_contracts: total,
    tp,
    tn,
    fp,
    fn,
    accuracy: Number(m.accuracy.toFixed(2)),
    precision: Number(m.precision.toFixed(2)),
    recall: Number(m.recall.toFixed(2)),
    f1_score: Number(m.f1.toFixed(2))
  }, null, 2));
};

run();
