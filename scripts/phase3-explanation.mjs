import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { getIssueMetadata } from '../.agents/skills/issue-metadata.js';
import { callLLMProvider, parseJsonResponse } from '../.agents/skills/llm-provider.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const datasetPath = path.join(repoRoot, 'data', 'smart-contract-vulnerability-benchmark.csv');
const nativeReportPath = path.join(repoRoot, 'reports', 'native-benchmark-metrics.json');
const comparisonPath = path.join(repoRoot, 'reports', 'detector-comparison.json');
const outputJsonPath = path.join(repoRoot, 'reports', 'phase3-explanation-report.json');
const outputHtmlPath = path.join(repoRoot, 'reports', 'phase3-explanation-report.html');

dotenv.config({ path: path.join(repoRoot, '.env') });

function parseCsv(filePath) {
  const text = fs.readFileSync(filePath, 'utf8').trim();
  if (!text) return [];
  const lines = text.split(/\r?\n/).filter(Boolean);
  const headers = lines[0].split(',').map((header) => header.trim());
  return lines.slice(1).map((line) => {
    const cells = line.split(',');
    const row = {};
    headers.forEach((header, index) => {
      row[header] = (cells[index] || '').trim();
    });
    return row;
  });
}

function buildEvidencePrompt(contract) {
  const summary = JSON.stringify({
    contract: contract.contract,
    file: contract.file,
    ground_truth: contract.ground_truth,
    issue_type: contract.issue_type,
    severity: contract.severity,
    function: contract.function,
    line: contract.line,
    risk_score: contract.risk_score,
    explanation: contract.explanation,
    attack_interpretation: contract.attack_interpretation,
    remediation_recommendation: contract.remediation_recommendation
  }, null, 2);

  return `You are analyzing a Solidity smart contract vulnerability report.\n\nEvidence:\n${summary}\n\nTask:\n1. Explain the root cause in clear language.\n2. Describe the attack path.\n3. Recommend a remediation strategy.\n4. State the security impact and why the issue matters.`;
}

function inferAttackInterpretation(issueType, contractName) {
  const normalized = String(issueType || '').toLowerCase();
  if (normalized.includes('reentr')) {
    return `An attacker can call ${contractName || 'the vulnerable function'} repeatedly before the balance state is finalized, re-enter the contract, and drain funds from the victim account.`;
  }
  if (normalized.includes('access')) {
    return `An unauthorized caller can reach privileged functionality and perform actions meant only for the contract owner or admin roles.`;
  }
  if (normalized.includes('overflow')) {
    return `The contract accepts values large enough to wrap around arithmetic, causing a reduced value or incorrect balance calculation that can be exploited for state manipulation.`;
  }
  if (normalized.includes('oracle')) {
    return `An attacker can influence price data or stale feed values to make the contract compute faulty collateral or valuation decisions.`;
  }
  return `A malicious caller can trigger the vulnerable execution path and push the contract into an unsafe state that violates the intended trust and access model.`;
}

function inferRemediation(issueType, functionName) {
  const metadata = getIssueMetadata(issueType) || {};
  if (metadata.fix) return metadata.fix;
  const safeFunction = functionName ? `Use strict authorization checks around ${functionName} and validate every external input before state changes.` : 'Use strict validation and reward-safe state transitions before external calls.';
  return safeFunction;
}

function buildExplanation(entry) {
  const metadata = getIssueMetadata(entry.vulnerabilities?.[0]?.type || 'Reentrancy vulnerability') || {};
  const issue = Array.isArray(entry.vulnerabilities) && entry.vulnerabilities.length > 0 ? entry.vulnerabilities[0] : {};
  const issueType = issue.type || 'Unknown issue';
  const functionName = issue.function || 'target function';
  const explanation = metadata.explanation || `The contract is vulnerable to ${issueType}. This issue occurs because the contract does not enforce the expected safety checks before external interaction or state mutation.`;
  const attackInterpretation = inferAttackInterpretation(issueType, functionName);
  const remediationRecommendation = inferRemediation(issueType, functionName);

  return {
    contract: entry.contract,
    file: entry.file,
    ground_truth: entry.ground_truth,
    issue_type: issueType,
    severity: issue.severity || 'High',
    risk_score: issue.risk_score || 0,
    function: functionName,
    line: issue.line || null,
    category: issue.category || metadata.category || 'Security',
    explanation,
    attack_interpretation: attackInterpretation,
    remediation_recommendation: remediationRecommendation,
    llm_prompt: buildEvidencePrompt({
      contract: entry.contract,
      file: entry.file,
      ground_truth: entry.ground_truth,
      issue_type: issueType,
      severity: issue.severity || 'High',
      function: functionName,
      line: issue.line || null,
      risk_score: issue.risk_score || 0,
      explanation,
      attack_interpretation: attackInterpretation,
      remediation_recommendation: remediationRecommendation
    })
  };
}

function renderHtml(report, comparison) {
  const detectorSummary = comparison?.detectors || {};
  const rows = report.findings.map((finding) => `
    <article class="finding-card">
      <div class="finding-header">
        <h3>${finding.contract}</h3>
        <span class="severity ${finding.severity.toLowerCase()}">${finding.severity}</span>
      </div>
      <div class="meta"><strong>Type:</strong> ${finding.issue_type} • <strong>Function:</strong> ${finding.function} • <strong>Risk:</strong> ${finding.risk_score}</div>
      <p><strong>Explanation:</strong> ${finding.explanation}</p>
      <p><strong>Attack interpretation:</strong> ${finding.attack_interpretation}</p>
      <p><strong>Recommendation:</strong> ${finding.remediation_recommendation}</p>
      <pre>${finding.llm_prompt}</pre>
    </article>
  `).join('');

  const native = detectorSummary.native?.metrics || { accuracy: 'N/A', precision: 'N/A', recall: 'N/A', f1_score: 'N/A' };
  const slither = detectorSummary.slither?.metrics || { accuracy: 'N/A', precision: 'N/A', recall: 'N/A', f1_score: 'N/A' };
  const mythril = detectorSummary.mythril?.metrics || { accuracy: 'N/A', precision: 'N/A', recall: 'N/A', f1_score: 'N/A' };

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Blocksafe Explanation Report</title>
  <style>
    :root { --bg: #0f172a; --card: #ffffff; --muted: #475569; --accent: #2563eb; --danger: #dc2626; --warn: #d97706; --good: #16a34a; --border: #e2e8f0; }
    body { font-family: Arial, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 28px; }
    .container { max-width: 1200px; margin: 0 auto; }
    h1 { margin: 0 0 8px; }
    .subtitle { color: var(--muted); margin-bottom: 24px; }
    .historical-warning { border: 1px solid #f59e0b; background: #fffbeb; color: #78350f; border-radius: 12px; padding: 14px 16px; margin: 0 0 20px; line-height: 1.5; font-weight: 700; }
    .score-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px,1fr)); gap: 16px; margin-bottom: 24px; }
    .score-card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; box-shadow: 0 6px 18px rgba(15,23,42,0.06); }
    .score-card .label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
    .score-card .value { font-size: 28px; font-weight: 700; margin-top: 8px; }
    .finding-card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 18px; box-shadow: 0 6px 18px rgba(15,23,42,0.06); }
    .finding-header { display: flex; justify-content: space-between; gap: 12px; align-items: center; }
    .severity { padding: 6px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }
    .severity.high { background: #fee2e2; color: #991b1b; }
    .severity.medium { background: #fef3c7; color: #92400e; }
    .severity.low { background: #dcfce7; color: #166534; }
    .meta { color: var(--muted); margin: 10px 0; }
    pre { white-space: pre-wrap; background: #0f172a; color: #f8fafc; padding: 12px; border-radius: 8px; overflow: auto; font-size: 12px; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Blocksafe Explanation & Remediation Report</h1>
    <div class="subtitle">Generated from the native benchmark evidence for ${report.total_findings} detected vulnerable contracts.</div>
    <div class="historical-warning">HISTORICAL / NOT CURRENT MODEL EVALUATION. The summary metrics below are an older binary detector benchmark, not an evaluation of Mamdani-v1 ranking. See reports/external-benchmark-evaluation.json for the revised independent type-level detector evaluation; independent priority labels are pending.</div>

    <div class="score-grid">
      <div class="score-card"><div class="label">Blocksafe Accuracy</div><div class="value">${native.accuracy}%</div></div>
      <div class="score-card"><div class="label">Blocksafe Precision</div><div class="value">${native.precision}%</div></div>
      <div class="score-card"><div class="label">Blocksafe Recall</div><div class="value">${native.recall}%</div></div>
      <div class="score-card"><div class="label">Blocksafe F1</div><div class="value">${native.f1_score}%</div></div>
    </div>

    <div class="score-grid">
      <div class="score-card"><div class="label">Slither Accuracy</div><div class="value">${slither.accuracy}%</div></div>
      <div class="score-card"><div class="label">Mythril Accuracy</div><div class="value">${mythril.accuracy}%</div></div>
    </div>

    ${rows}
  </div>
</body>
</html>`;
}

async function enhanceWithLLM(finding) {
  const prompt = `${finding.llm_prompt}\n\nReturn JSON fields: {"rootCause":"...","attackPath":"...","remediation":"...","impact":"...","confidence":"low|medium|high"}`;
  const result = await callLLMProvider('Reporter', prompt);

  if (!result.ok) {
    return { llm_status: result.status, llm_error: result.error || null };
  }

  const parsed = parseJsonResponse(result.content);
  if (!parsed || typeof parsed !== 'object') {
    return { llm_status: 'invalid-json', llm_error: 'Model response was not valid JSON.' };
  }

  return {
    llm_status: 'success',
    llm_provider: result.provider,
    llm_model: result.model,
    llm_usage: result.usage,
    llm: parsed
  };
}

async function main() {
  const datasetRows = parseCsv(datasetPath);
  const groundTruthMap = new Map(datasetRows.map((row) => [row.Contract, row['Ground truth']]));
  const nativeReport = JSON.parse(fs.readFileSync(nativeReportPath, 'utf8'));
  const comparison = JSON.parse(fs.readFileSync(comparisonPath, 'utf8'));

  const detectedContracts = (nativeReport.results || []).filter((entry) => entry.detected === true);
  const findings = (await Promise.all(detectedContracts.map(async (entry) => {
    const groundTruth = groundTruthMap.get(entry.contract) || entry.ground_truth || 'Unknown';
    const contractEntry = {
      contract: entry.contract,
      file: entry.file,
      ground_truth: groundTruth,
      vulnerabilities: entry.vulnerabilities || []
    };

    if (!contractEntry.vulnerabilities.length) {
      return null;
    }

    const issue = contractEntry.vulnerabilities[0];
    const finding = buildExplanation(contractEntry, issue);
    return { ...finding, ...(await enhanceWithLLM(finding)) };
  }))).filter(Boolean);

  const report = {
    evaluation_status: 'historical_detector_only_not_mamdani_ranking',
    evaluation_note: 'These legacy binary detector metrics predate the current source-derived factors and are not an evaluation of Mamdani-v1 ranking. Independent auditor/CVSS priority labels are not yet available.',
    dataset: 'Smart Contract Vulnerability Benchmark',
    total_contracts: datasetRows.length,
    total_findings: findings.length,
    generated_at: new Date().toISOString(),
    benchmark: comparison?.detectors?.native?.metrics || null,
    findings
  };

  fs.writeFileSync(outputJsonPath, JSON.stringify(report, null, 2));
  fs.writeFileSync(outputHtmlPath, renderHtml(report, comparison), 'utf8');

  console.log(JSON.stringify({
    output_json: 'reports/phase3-explanation-report.json',
    output_html: 'reports/phase3-explanation-report.html',
    total_findings: findings.length,
    native_metrics: report.benchmark
  }, null, 2));
}

main();
