import { spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const csvPath = path.join(rootDir, 'data', 'smart-contract-vulnerability-benchmark.csv');
const outputTxtPath = path.join(rootDir, 'reports', 'mythril-all.txt');
const metricsPath = path.join(rootDir, 'reports', 'mythril-benchmark-metrics.json');
const pythonPath = path.join(rootDir, '.venv312', 'bin', 'python');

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

const normalizeIssue = (issue) => {
  const title = String(issue?.title || issue?.description || 'Unknown issue');
  const severity = String(issue?.severity || 'unknown').toLowerCase();
  const vulnType = String(issue?.swc_id || issue?.title || 'unknown').toLowerCase();

  return {
    elements: [
      {
        type: 'function',
        name: issue?.function || 'unknown',
        source_mapping: {
          filename_relative: issue?.filename || 'unknown',
          lines: issue?.lineno ? [Number(issue.lineno)] : []
        }
      }
    ],
    description: title,
    markdown: title,
    check: vulnType,
    impact: severity === 'low' ? 'Low' : severity === 'medium' ? 'Medium' : severity === 'high' ? 'High' : 'Informational',
    confidence: 'High',
    function: issue?.function || 'unknown',
    line: issue?.lineno ? Number(issue.lineno) : null
  };
};

const runMythrilForFile = (filePath, timeoutMs = 30000) => new Promise((resolve) => {
  const child = spawn(pythonPath, ['-m', 'mythril', 'analyze', filePath, '--outform', 'json', '--max-depth', '20', '--execution-timeout', '15'], { stdio: ['pipe', 'pipe', 'pipe'] });

  let stdout = '';
  let stderr = '';

  const timer = setTimeout(() => {
    child.kill('SIGKILL');
    resolve({ issues: [], error: `timeout after ${timeoutMs}ms`, timedOut: true, stdout, stderr });
  }, timeoutMs);

  child.stdout.on('data', (chunk) => {
    stdout += String(chunk);
  });

  child.stderr.on('data', (chunk) => {
    stderr += String(chunk);
  });

  child.on('close', (code) => {
    clearTimeout(timer);
    try {
      const parsed = JSON.parse(stdout || '{}');
      const issues = Array.isArray(parsed?.issues) ? parsed.issues.filter((issue) => {
        const title = String(issue?.title || issue?.description || '');
        const lower = title.toLowerCase();
        return !lower.includes('solc version') && !lower.includes('solc-version') && !lower.includes('pragma');
      }) : [];
      resolve({ issues, error: parsed?.error ?? null, timedOut: false, stdout, stderr, code });
    } catch {
      resolve({ issues: [], error: stderr || stdout || 'Could not parse Mythril output', timedOut: false, stdout, stderr, code });
    }
  });
});

const run = async () => {
  if (!existsSync(csvPath)) {
    throw new Error(`Benchmark CSV not found: ${csvPath}`);
  }

  const rows = parseCsv(readFileSync(csvPath, 'utf8'));
  const outputBlocks = [];
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const row of rows) {
    const contractName = row.Contract;
    const filePath = path.join(rootDir, 'contracts', `${contractName}.sol`);

    if (!existsSync(filePath)) {
      outputBlocks.push(`===== contracts/${contractName}.sol =====\n${JSON.stringify({ success: false, error: 'Contract file missing', results: { detectors: [] } }, null, 2)}`);
      continue;
    }

    const result = await runMythrilForFile(filePath, 30000);
    const issues = Array.isArray(result?.issues) ? result.issues : [];
    const detectors = issues.map(normalizeIssue);
    const detected = detectors.length > 0;
    const groundTruth = String(row['Ground truth']).toLowerCase();

    if (groundTruth === 'vulnerable') {
      if (detected) tp += 1; else fn += 1;
    } else {
      if (detected) fp += 1; else tn += 1;
    }

    outputBlocks.push(`===== contracts/${contractName}.sol =====\n${JSON.stringify({ success: true, error: result?.error ?? null, results: { detectors } }, null, 2)}`);
  }

  const total = rows.length;
  const accuracy = total > 0 ? ((tp + tn) / total) * 100 : 0;
  const precision = (tp + fp) > 0 ? (tp / (tp + fp)) * 100 : 0;
  const recall = (tp + fn) > 0 ? (tp / (tp + fn)) * 100 : 0;
  const f1Score = (precision > 0 || recall > 0) ? (2 * precision * recall / (precision + recall)) : 0;

  const metrics = {
    dataset: 'Smart Contract Vulnerability Benchmark',
    total_contracts: total,
    confusion_matrix: { TP: tp, FP: fp, FN: fn, TN: tn },
    metrics: {
      accuracy: Number(accuracy.toFixed(2)),
      precision: Number(precision.toFixed(2)),
      recall: Number(recall.toFixed(2)),
      f1_score: Number(f1Score.toFixed(2))
    },
    details: rows.map((row) => {
      const contractName = row.Contract;
      const filePath = path.join(rootDir, 'contracts', `${contractName}.sol`);
      const rawResult = outputBlocks.find((block) => block.includes(`contracts/${contractName}.sol`));
      let parsedResult = { results: { detectors: [] } };
      if (rawResult) {
        const marker = `===== contracts/${contractName}.sol =====\n`;
        const jsonText = rawResult.replace(marker, '').trim();
        try {
          parsedResult = JSON.parse(jsonText);
        } catch {
          parsedResult = { results: { detectors: [] } };
        }
      }
      const issues = Array.isArray(parsedResult?.results?.detectors) ? parsedResult.results.detectors : [];
      return {
        contract: contractName,
        ground_truth: row['Ground truth'],
        detected: issues.length > 0,
        issues: issues.length,
        status: 'ok'
      };
    })
  };

  writeFileSync(outputTxtPath, outputBlocks.join('\n\n'));
  writeFileSync(metricsPath, JSON.stringify(metrics, null, 2));

  console.log(JSON.stringify({
    mythril_output: outputTxtPath,
    metrics_output: metricsPath,
    total_contracts: total,
    tp,
    fp,
    tn,
    fn,
    accuracy: Number(accuracy.toFixed(2)),
    precision: Number(precision.toFixed(2)),
    recall: Number(recall.toFixed(2)),
    f1_score: Number(f1Score.toFixed(2))
  }, null, 2));
};

run();
