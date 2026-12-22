import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const comparisonPath = path.join(repoRoot, 'reports', 'detector-comparison.json');
const explanationPath = path.join(repoRoot, 'reports', 'phase3-explanation-report.json');
const datasetPath = path.join(repoRoot, 'data', 'smart-contract-vulnerability-benchmark.csv');
const outputHtmlPath = path.join(repoRoot, 'reports', 'final-benchmark-dashboard.html');
const outputJsonPath = path.join(repoRoot, 'reports', 'final-benchmark-summary.json');

function parseCsv(filePath) {
  const text = fs.readFileSync(filePath, 'utf8').trim();
  if (!text) return [];
  const lines = text.split(/\r?\n/).filter(Boolean);
  const headers = lines[0].split(',').map((header) => header.trim());
  return lines.slice(1).map((line) => {
    const values = line.split(',');
    const row = {};
    headers.forEach((header, index) => {
      row[header] = (values[index] || '').trim();
    });
    return row;
  });
}

function scoreCard(label, value, accent = '#2563eb') {
  return `
    <div class="card score-card">
      <div class="label">${label}</div>
      <div class="value" style="color:${accent};">${value}</div>
    </div>
  `;
}

function main() {
  const comparison = JSON.parse(fs.readFileSync(comparisonPath, 'utf8'));
  const explanation = JSON.parse(fs.readFileSync(explanationPath, 'utf8'));
  const dataset = parseCsv(datasetPath);
  const rows = dataset.length;

  const detectors = comparison.detectors || {};
  const native = detectors.native?.metrics || {};
  const slither = detectors.slither?.metrics || {};
  const mythril = detectors.mythril?.metrics || {};

  const findings = explanation.findings || [];

  const tableRows = findings.map((item) => `
    <tr>
      <td>${item.contract}</td>
      <td>${item.ground_truth}</td>
      <td>${item.issue_type}</td>
      <td>${item.function}</td>
      <td>${item.severity}</td>
      <td>${item.risk_score}</td>
      <td>${item.remediation_recommendation}</td>
    </tr>
  `).join('');

  const metricRows = [
    ['Slither', slither.accuracy ?? 'N/A', slither.precision ?? 'N/A', slither.recall ?? 'N/A', slither.f1_score ?? 'N/A'],
    ['Mythril', mythril.accuracy ?? 'N/A', mythril.precision ?? 'N/A', mythril.recall ?? 'N/A', mythril.f1_score ?? 'N/A'],
    ['Blocksafe Native', native.accuracy ?? 'N/A', native.precision ?? 'N/A', native.recall ?? 'N/A', native.f1_score ?? 'N/A']
  ].map(([name, acc, prec, rec, f1]) => `
    <tr>
      <td>${name}</td>
      <td>${acc}</td>
      <td>${prec}</td>
      <td>${rec}</td>
      <td>${f1}</td>
    </tr>
  `).join('');

  const summary = {
    evaluation_status: 'historical_detector_only_not_mamdani_ranking',
    evaluation_note: 'Archived binary detector comparison. Not an evaluation of Mamdani-v1 risk ranking; Slither/Mythril comparison is not guaranteed to use the same corpus or current revisions.',
    dataset: 'Smart Contract Vulnerability Benchmark',
    total_contracts: rows,
    total_findings: findings.length,
    detectors: {
      slither: detectors.slither?.metrics,
      mythril: detectors.mythril?.metrics,
      native: detectors.native?.metrics
    },
    generated_at: new Date().toISOString()
  };

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Blocksafe Final Benchmark Dashboard</title>
  <style>
    :root {
      --bg: #f8fafc;
      --panel: #ffffff;
      --ink: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --blue: #2563eb;
      --green: #16a34a;
      --red: #dc2626;
      --amber: #d97706;
      --shadow: rgba(15, 23, 42, 0.08);
    }
    * { box-sizing: border-box; }
    body { font-family: Arial, sans-serif; background: var(--bg); color: var(--ink); margin: 0; padding: 28px; }
    .container { max-width: 1300px; margin: 0 auto; }
    h1 { margin-bottom: 8px; }
    .subtitle { color: var(--muted); margin-bottom: 24px; }
    .historical-warning { border: 1px solid #f59e0b; background: #fffbeb; color: #78350f; border-radius: 12px; padding: 14px 16px; margin: 0 0 20px; line-height: 1.5; font-weight: 700; }
    .dashboard { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; box-shadow: 0 6px 18px var(--shadow); }
    .score-card { padding: 18px; }
    .label { color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; font-size: 12px; }
    .value { margin-top: 8px; font-size: 28px; font-weight: 700; }
    .section { margin-top: 28px; }
    .section h2 { margin-bottom: 14px; }
    table { width: 100%; border-collapse: collapse; background: var(--panel); border-radius: 12px; overflow: hidden; box-shadow: 0 6px 18px var(--shadow); }
    th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border); }
    th { background: #0f172a; color: #fff; }
    tr:nth-child(even) td { background: #f8fafc; }
    .pill { display: inline-block; padding: 4px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; }
    .critic { background: #fee2e2; color: #991b1b; }
    .high { background: #fef3c7; color: #92400e; }
    .low { background: #dcfce7; color: #166534; }
    .recommendation { max-width: 360px; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Blocksafe Final Benchmark Dashboard</h1>
    <div class="subtitle">Smart Contract Vulnerability Benchmark • ${rows} total contracts • generated ${new Date().toISOString()}</div>
    <div class="historical-warning">HISTORICAL / NOT CURRENT MODEL EVALUATION. The metrics below are an older binary detector comparison, not a Mamdani-v1 fuzzy-ranking result. The revised detector evaluation is in reports/external-benchmark-evaluation.json; independent ranking labels are still being collected.</div>

    <div class="dashboard">
      ${scoreCard('Blocksafe Accuracy', `${native.accuracy ?? 'N/A'}%`, '#16a34a')}
      ${scoreCard('Blocksafe Precision', `${native.precision ?? 'N/A'}%`, '#2563eb')}
      ${scoreCard('Blocksafe Recall', `${native.recall ?? 'N/A'}%`, '#d97706')}
      ${scoreCard('Blocksafe F1', `${native.f1_score ?? 'N/A'}%`, '#7c3aed')}
    </div>

    <div class="section">
      <h2>Detector Comparison</h2>
      <table>
        <thead>
          <tr>
            <th>Detector</th>
            <th>Accuracy</th>
            <th>Precision</th>
            <th>Recall</th>
            <th>F1</th>
          </tr>
        </thead>
        <tbody>
          ${metricRows}
        </tbody>
      </table>
    </div>

    <div class="section">
      <h2>Detected Findings</h2>
      <table>
        <thead>
          <tr>
            <th>Contract</th>
            <th>Ground Truth</th>
            <th>Issue Type</th>
            <th>Function</th>
            <th>Severity</th>
            <th>Risk</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${tableRows}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>`;

  fs.writeFileSync(outputHtmlPath, html, 'utf8');
  fs.writeFileSync(outputJsonPath, JSON.stringify(summary, null, 2), 'utf8');

  console.log(JSON.stringify({
    output_html: 'reports/final-benchmark-dashboard.html',
    output_json: 'reports/final-benchmark-summary.json',
    total_findings: findings.length,
    native_metrics: summary.detectors.native
  }, null, 2));
}

main();
