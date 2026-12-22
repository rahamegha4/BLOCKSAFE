import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const datasetPath = path.join(repoRoot, 'data', 'smart-contract-vulnerability-benchmark.csv');
const slitherPath = path.join(repoRoot, 'reports', 'slither-all.txt');
const mythrilPath = path.join(repoRoot, 'reports', 'mythril-all.txt');
const reportJsonPath = path.join(repoRoot, 'reports', 'report.json');
const outputPath = path.join(repoRoot, 'reports', 'feature-matrix.json');

const parseCsv = (filePath) => {
  const text = fs.readFileSync(filePath, 'utf8').trim();
  if (!text) return [];

  const lines = text.split(/\r?\n/).filter(Boolean);
  const headers = lines[0].split(',').map((value) => value.trim());

  return lines.slice(1).map((line) => {
    const values = line.split(',');
    const row = {};
    headers.forEach((header, index) => {
      row[header] = (values[index] ?? '').trim();
    });
    return row;
  });
};

const parseToolBlocks = (filePath) => {
  if (!fs.existsSync(filePath)) return [];

  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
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

    if (currentHeader) currentContent.push(line);
  }

  if (currentHeader && currentContent.length > 0) {
    blocks.push({ header: currentHeader, content: currentContent.join('\n').trim() });
  }

  return blocks;
};

const contractNameFromHeader = (header) => String(header || '').replace(/\.sol$/i, '').split('/').pop();

const parseToolCounts = (filePath, toolName) => {
  const counts = {};
  for (const block of parseToolBlocks(filePath)) {
    const name = contractNameFromHeader(block.header);
    try {
      const parsed = JSON.parse(block.content);
      const detectors = Array.isArray(parsed?.results?.detectors) ? parsed.results.detectors : [];
      const issues = Array.isArray(parsed?.issues) ? parsed.issues : [];
      const count = Math.max(detectors.length, issues.length);
      if (name) counts[name] = count;
      if (toolName === 'mythril' && count === 0) counts[name] = 0;
    } catch {
      if (name) counts[name] = 0;
    }
  }
  return counts;
};

const normalizeVulnerability = (value = '') => {
  const normalized = String(value).toLowerCase();
  if (normalized.includes('reentr')) return 'reentrancy';
  if (normalized.includes('access') || normalized.includes('auth')) return 'access_control';
  if (normalized.includes('overflow') || normalized.includes('arith')) return 'arithmetic_overflow';
  if (normalized.includes('oracle')) return 'oracle_manipulation';
  return 'unknown';
};

const loadNativeCounts = () => {
  if (!fs.existsSync(reportJsonPath)) return {};

  try {
    const data = JSON.parse(fs.readFileSync(reportJsonPath, 'utf8'));
    const native = {};
    const contractName = data?.analyzed_file || data?.contractFile || 'unknown';
    if (contractName) native[String(contractName).replace(/\.sol$/i, '')] = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities.length : 0;
    return native;
  } catch {
    return {};
  }
};

const buildFeatureMatrix = () => {
  const rows = parseCsv(datasetPath);
  const slitherCounts = parseToolCounts(slitherPath, 'slither');
  const mythrilCounts = parseToolCounts(mythrilPath, 'mythril');
  const nativeCounts = loadNativeCounts();

  const features = rows.map((row) => {
    const contract = row.Contract;
    const groundTruth = String(row['Ground truth'] || '').trim();
    const family = normalizeVulnerability(row.Vulnerability || '');
    const slitherHits = Number(slitherCounts[contract] || 0);
    const mythrilHits = Number(mythrilCounts[contract] || 0);
    const nativeHits = Number(nativeCounts[contract] || 0);
    const detectionAgreement = Number([slitherHits > 0, mythrilHits > 0, nativeHits > 0].filter(Boolean).length);
    const vulnerabilityScore = (slitherHits * 4) + (mythrilHits * 3) + (nativeHits * 2) + (groundTruth.toLowerCase() === 'vulnerable' ? 3 : 0);
    const suspiciousness = Math.min(100, Math.round((vulnerabilityScore / 18) * 100));
    const label = groundTruth.toLowerCase() === 'vulnerable' ? 1 : 0;

    return {
      id: row.ID,
      contract,
      ground_truth: groundTruth,
      expected_label: label,
      vulnerability_family: family,
      expected_vulnerability: row.Vulnerability || 'Unknown',
      slither_hits: slitherHits,
      mythril_hits: mythrilHits,
      native_hits: nativeHits,
      detector_agreement: detectionAgreement,
      feature_vector: {
        is_reentrancy: family === 'reentrancy' ? 1 : 0,
        is_access_control: family === 'access_control' ? 1 : 0,
        is_arithmetic_overflow: family === 'arithmetic_overflow' ? 1 : 0,
        slither_flag: slitherHits > 0 ? 1 : 0,
        mythril_flag: mythrilHits > 0 ? 1 : 0,
        native_flag: nativeHits > 0 ? 1 : 0,
        agreement_count: detectionAgreement
      },
      suspiciousness_score: suspiciousness,
      risk_bucket: suspiciousness >= 70 ? 'high' : suspiciousness >= 40 ? 'medium' : 'low'
    };
  });

  const ranked = [...features].sort((a, b) => b.suspiciousness_score - a.suspiciousness_score);

  const summary = {
    total_contracts: features.length,
    vulnerable_contracts: features.filter((item) => item.expected_label === 1).length,
    safe_contracts: features.filter((item) => item.expected_label === 0).length,
    high_risk_contracts: features.filter((item) => item.risk_bucket === 'high').length,
    medium_risk_contracts: features.filter((item) => item.risk_bucket === 'medium').length,
    low_risk_contracts: features.filter((item) => item.risk_bucket === 'low').length
  };

  const payload = {
    dataset: 'Smart Contract Vulnerability Benchmark',
    generated_at: new Date().toISOString(),
    summary,
    features,
    ranked_contracts: ranked.slice(0, 10).map((item) => ({
      contract: item.contract,
      suspiciousness_score: item.suspiciousness_score,
      risk_bucket: item.risk_bucket,
      vulnerability_family: item.vulnerability_family,
      expected_label: item.expected_label
    }))
  };

  fs.writeFileSync(outputPath, JSON.stringify(payload, null, 2));
  return payload;
};

const result = buildFeatureMatrix();
console.log(JSON.stringify({
  output: 'reports/feature-matrix.json',
  total_contracts: result.summary.total_contracts,
  high_risk_contracts: result.summary.high_risk_contracts,
  medium_risk_contracts: result.summary.medium_risk_contracts,
  low_risk_contracts: result.summary.low_risk_contracts
}, null, 2));
