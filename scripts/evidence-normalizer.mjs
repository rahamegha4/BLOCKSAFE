import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { calculateFuzzyRisk } from '../.agents/skills/fuzzy-risk-scorer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const benchmarkCsvPath = path.join(rootDir, 'data', 'smart-contract-vulnerability-benchmark.csv');
const reportJsonPath = path.join(rootDir, 'reports', 'report.json');
const benchmarkReportPath = path.join(rootDir, 'reports', 'smart-contract-vulnerability-benchmark.json');
const slitherReportPath = path.join(rootDir, 'reports', 'slither-all.txt');
const mythrilReportPath = path.join(rootDir, 'reports', 'mythril-all.txt');
const outputPath = path.join(rootDir, 'reports', 'evidence-pipeline.json');
const supportedRiskTypes = new Set(['reentrancy', 'access_control', 'arithmetic_overflow', 'oracle_manipulation']);

const withFuzzyRisk = (finding, impact = undefined) => {
  if (!supportedRiskTypes.has(finding.vulnerability_type)) return finding;

  return {
    ...finding,
    ...calculateFuzzyRisk({
      vulnerability_type: finding.vulnerability_type,
      impact,
      confidence: finding.confidence
    })
  };
};

const normalizeVulnerabilityType = (value = '') => {
  const normalized = String(value).toLowerCase();

  if (!normalized || normalized === 'none' || normalized === 'safe') return 'none';
  if (normalized.includes('reentr')) return 'reentrancy';
  if (normalized.includes('access') || normalized.includes('auth')) return 'access_control';
  if (normalized.includes('overflow') || normalized.includes('arithmetic')) return 'arithmetic_overflow';
  if (normalized.includes('oracle')) return 'oracle_manipulation';
  if (normalized.includes('locked')) return 'locked_ether';
  return 'unknown';
};

const toTitleCase = (value = '') => {
  if (!value) return 'Unknown';
  return String(value)
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .split(' ')
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(' ');
};

const parseCsv = (csvText) => {
  const lines = csvText.split(/\r?\n/).filter((line) => line.trim().length > 0);
  if (lines.length < 2) return [];

  const headers = lines[0].split(',').map((header) => header.trim());

  return lines.slice(1).map((line) => {
    const values = line.split(',');
    const row = {};
    headers.forEach((header, index) => {
      row[header] = (values[index] ?? '').trim();
    });
    return row;
  });
};

const safeJsonRead = (filePath) => {
  if (!existsSync(filePath)) return null;

  try {
    return JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
};

const extractNativeAnalysisMap = () => {
  const map = new Map();

  const report = safeJsonRead(reportJsonPath);
  const benchmarkReport = safeJsonRead(benchmarkReportPath);

  if (report) {
    const candidates = Array.isArray(report.contracts) ? report.contracts : [];
    for (const item of candidates) {
      const contractName = item.contractFile || item.analyzed_file || item.contract || item.name;
      if (contractName) {
        map.set(String(contractName).replace(/\.sol$/i, ''), item);
      }
    }

    if (report.vulnerabilities && Array.isArray(report.vulnerabilities)) {
      const contractName = report.analyzed_file || report.contract || 'unknown';
      map.set(String(contractName).replace(/\.sol$/i, ''), report);
    }
  }

  if (benchmarkReport && Array.isArray(benchmarkReport.samples)) {
    for (const sample of benchmarkReport.samples) {
      const contractName = sample.Contract || sample.contract || sample.name;
      if (contractName) {
        map.set(String(contractName).replace(/\.sol$/i, ''), {
          ...sample,
          benchmark: true
        });
      }
    }
  }

  return map;
};

const parseToolBlocks = (filePath) => {
  if (!existsSync(filePath)) return [];

  const text = readFileSync(filePath, 'utf8');
  const lines = text.split(/\r?\n/);
  const blocks = [];

  let currentHeader = null;
  let currentContent = [];

  for (const line of lines) {
    const match = line.match(/^=====\s*(.+?)\s*=====$/);
    if (match) {
      if (currentHeader && currentContent.length > 0) {
        blocks.push({ header: currentHeader, content: currentContent.join('\n').trim() });
      }
      currentHeader = (match[1] || '').trim();
      currentContent = [];
      continue;
    }

    if (currentHeader) {
      currentContent.push(line);
    }
  }

  if (currentHeader && currentContent.length > 0) {
    blocks.push({ header: currentHeader, content: currentContent.join('\n').trim() });
  }

  return blocks;
};

const parseToolJsonBlock = (block, toolName) => {
  const raw = block.content;

  try {
    const parsed = JSON.parse(raw);
    const contractName = path.basename(block.header || 'unknown').replace(/\.sol$/i, '');
    const detectors = parsed?.results?.detectors || [];

    if (toolName === 'mythril' && Array.isArray(parsed?.issues)) {
      return parsed.issues
        .filter((issue) => !String(issue?.title || issue?.description || '').toLowerCase().includes('solc version'))
        .map((issue) => {
          const description = issue.description || issue.title || 'unknown';
          const functionName = issue.function || 'unknown';
          const line = issue.lineno ? Number(issue.lineno) : null;
          const fallbackType = issue.swc_id || issue.title || description;

          return withFuzzyRisk({
            contract: contractName,
            function: functionName,
            vulnerability_type: normalizeVulnerabilityType(fallbackType),
            severity: String(issue.severity || 'unknown').toLowerCase(),
            confidence: issue.confidence || 'medium',
            line,
            root_cause: description,
            attack_flow: description,
            source_snippet: description,
            evidence_source: toolName,
            raw_detector: issue
          }, issue.severity);
        });
    }

    return detectors.map((detector) => {
      const description = detector.description || detector.markdown || detector.check || 'unknown';
      const functionalElement = (detector.elements || []).find((el) => el.type === 'function' || el.type === 'node');
      const sourceMapping = functionalElement?.source_mapping || {};
      const lines = Array.isArray(sourceMapping.lines) ? sourceMapping.lines : [];
      const line = lines.length > 0 ? Number(lines[0]) : null;

      const fallbackType = detector.check || detector.id || description;
      return withFuzzyRisk({
        contract: contractName,
        function: functionalElement?.name || 'unknown',
        vulnerability_type: normalizeVulnerabilityType(fallbackType),
        severity: String(detector.impact || 'unknown').toLowerCase(),
        confidence: String(detector.confidence || 'medium').toLowerCase(),
        line,
        root_cause: description,
        attack_flow: description,
        source_snippet: description,
        evidence_source: toolName,
        raw_detector: detector
      }, detector.impact);
    });
  } catch {
    return [];
  }
};

const buildNormalizedFinding = (row, nativeEntry = null) => {
  const contractName = row.Contract || row.contract || 'unknown';
  const groundTruth = (row['Ground truth'] || row.ground_truth || 'Unknown').trim();
  const vulnerability = row.Vulnerability || row.vulnerability || 'Unknown';

  const nativeVulnerabilities = Array.isArray(nativeEntry?.vulnerabilities)
    ? nativeEntry.vulnerabilities
    : Array.isArray(nativeEntry?.findings)
      ? nativeEntry.findings
      : [];

  const issue = nativeVulnerabilities[0] || {};
  const typeFromIssue = normalizeVulnerabilityType(issue.type || issue.category || issue.vulnerability || vulnerability);

  const gas = nativeEntry?.gas_analysis || {};

  const normalizedFinding = {
    id: row.ID || row.id || contractName,
    contract: contractName,
    function: issue.function || 'unknown',
    vulnerability_type: typeFromIssue,
    severity: (issue.severity || 'unknown').toLowerCase(),
    line: Number(issue.line ?? 0) || null,
    ground_truth: groundTruth,
    benchmark_vulnerability: toTitleCase(vulnerability),
    root_cause: issue.root_cause || issue.explanation || null,
    attack_flow: issue.attack_flow || null,
    source_snippet: issue.explanation || issue.minimum_condition || null,
    gas: {
      normal_execution: gas.normal_execution ?? null,
      attack_execution: gas.attack_execution ?? null
    },
    evidence_source: nativeVulnerabilities.length ? 'native-analysis' : 'benchmark',
    benchmark_record: {
      id: row.ID || row.id || null,
      contract: contractName,
      ground_truth: groundTruth,
      vulnerability: vulnerability
    }
  };

  return nativeVulnerabilities.length ? withFuzzyRisk(normalizedFinding) : normalizedFinding;
};

const generateEvidencePipeline = () => {
  if (!existsSync(benchmarkCsvPath)) {
    throw new Error(`Benchmark CSV not found: ${benchmarkCsvPath}`);
  }

  const benchmarkRows = parseCsv(readFileSync(benchmarkCsvPath, 'utf8'));
  const analysisMap = extractNativeAnalysisMap();

  const findings = benchmarkRows.map((row) => {
    const contractKey = String((row.Contract || row.contract || '')).replace(/\.sol$/i, '');
    const nativeEntry = analysisMap.get(contractKey) || analysisMap.get(contractKey.toLowerCase()) || null;
    return buildNormalizedFinding(row, nativeEntry);
  });

  const toolFindings = [];

  for (const [toolName, filePath] of [
    ['slither', slitherReportPath],
    ['mythril', mythrilReportPath]
  ]) {
    for (const block of parseToolBlocks(filePath)) {
      const parsed = parseToolJsonBlock(block, toolName);
      toolFindings.push(...parsed);
    }
  }

  const uniqueToolFindings = toolFindings.filter((entry, index, arr) => {
    const key = `${entry.contract}|${entry.function}|${entry.vulnerability_type}|${entry.line ?? 'n/a'}|${entry.evidence_source}`;
    return arr.findIndex((item) => `${item.contract}|${item.function}|${item.vulnerability_type}|${item.line ?? 'n/a'}|${item.evidence_source}` === key) === index;
  });

  const toolNames = ['slither', 'mythril'];
  const toolDistribution = toolNames.reduce((acc, toolName) => {
    acc[toolName] = uniqueToolFindings.filter((item) => item.evidence_source === toolName).length;
    return acc;
  }, {});

  const summary = {
    total_records: findings.length,
    vulnerable: findings.filter((item) => (item.ground_truth || '').toLowerCase() === 'vulnerable').length,
    safe: findings.filter((item) => (item.ground_truth || '').toLowerCase() === 'safe').length,
    vulnerability_distribution: findings.reduce((acc, item) => {
      const key = item.vulnerability_type === 'none' ? 'none' : item.vulnerability_type;
      acc[key] = (acc[key] || 0) + 1;
      return acc;
    }, {}),
    tool_finding_count: uniqueToolFindings.length,
    tool_distribution: toolDistribution,
    tool_status: toolNames.reduce((acc, toolName) => {
      const hasBlocks = parseToolBlocks(toolName === 'slither' ? slitherReportPath : mythrilReportPath).length > 0;
      acc[toolName] = hasBlocks ? (toolDistribution[toolName] > 0 ? 'parsed_with_findings' : 'parsed_no_findings') : 'missing_file';
      return acc;
    }, {})
  };

  const payload = {
    dataset: 'smart-contract-vulnerability-benchmark',
    source_file: 'data/smart-contract-vulnerability-benchmark.csv',
    generated_at: new Date().toISOString(),
    summary,
    findings,
    tool_findings: uniqueToolFindings
  };

  writeFileSync(outputPath, JSON.stringify(payload, null, 2));

  return payload;
};

const main = () => {
  const result = generateEvidencePipeline();
  console.log(JSON.stringify({
    path: 'reports/evidence-pipeline.json',
    total_records: result.summary.total_records,
    tool_finding_count: result.summary.tool_finding_count,
    vulnerable: result.summary.vulnerable,
    safe: result.summary.safe
  }, null, 2));
};

main();
