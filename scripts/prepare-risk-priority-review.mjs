import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { inferVulnerabilities } from '../.agents/skills/analyzer.js';
import { estimateFindingFactors } from '../.agents/skills/risk-factor-estimator.js';
import { calculateFuzzyRisk } from '../.agents/skills/fuzzy-risk-scorer.js';

const currentFile = fileURLToPath(import.meta.url);
const rootDir = path.resolve(path.dirname(currentFile), '..');
const externalRoot = path.join(rootDir, 'data', 'external');
const supported = new Set(['Reentrancy vulnerability', 'Access control issue', 'Arithmetic overflow']);
const EXTERNAL_LIMIT = 60;
const LOCAL_LIMIT = 30;
const LOCAL_SAMPLE_SEED = 'blocksafe-local-priority-v1';
const EXTERNAL_SAMPLE_SEED = 'blocksafe-external-priority-v1';

function findingKey(record, finding) {
  const identity = [record.dataset, record.contract, finding.type, finding.function, finding.line].join('|').toLowerCase();
  return `case-${createHash('sha256').update(identity).digest('hex').slice(0, 20)}`;
}

function seededOrder(items, seed) {
  return [...items].sort((a, b) => {
    const hashA = createHash('sha256').update(`${seed}:${a.finding_id}`).digest('hex');
    const hashB = createHash('sha256').update(`${seed}:${b.finding_id}`).digest('hex');
    return hashA.localeCompare(hashB);
  });
}

function excerpt(source, line) {
  const commentsRemoved = source
    .replace(/\/\*([\s\S]*?)\*\//g, (comment) => comment.replace(/[^\r\n]/g, ' '))
    .replace(/(^|[^:])\/\/[^\r\n]*/gm, (_match, prefix) => prefix);
  const lines = commentsRemoved.split(/\r?\n/);
  const center = Number(line);
  if (!Number.isInteger(center) || center < 1) return lines.slice(0, 40).map((text, index) => `  ${index + 1}: ${text}`).join('\n');
  const first = Math.max(1, center - 12);
  const last = Math.min(lines.length, center + 12);
  return lines.slice(first - 1, last).map((text, index) => `${first + index === center ? '>>' : '  '} ${first + index}: ${text}`).join('\n');
}

function collectCandidates(manifest) {
  const byStratum = new Map();
  const seen = new Set();
  for (const record of manifest.records || []) {
    const sourcePath = path.resolve(externalRoot, record.path);
    const relative = path.relative(externalRoot, sourcePath);
    if (relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative) || !fs.existsSync(sourcePath)) continue;
    const source = fs.readFileSync(sourcePath, 'utf8');
    const sourceHash = createHash('sha256').update(source).digest('hex');
    for (const finding of inferVulnerabilities(source)) {
      if (!supported.has(finding.type)) continue;
      const key = `${sourceHash}|${finding.type}|${finding.function}|${finding.line}`.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      const factors = estimateFindingFactors(finding, source);
      const score = calculateFuzzyRisk({ ...finding, ...factors });
      const candidate = {
        finding_id: findingKey(record, finding),
        dataset: record.dataset,
        contract: record.contract,
        source_path: record.path,
        source_sha256: sourceHash,
        type: finding.type,
        function: finding.function,
        line: finding.line,
        context: excerpt(source, finding.line),
        model_scores: {
          fuzzy_risk_score: score.fuzzy_risk_score,
          linear_risk_score: 4 * (2 * factors.impact + 2 * factors.exploitability + factors.scope),
          severity: score.severity,
          factors: score.risk_factors,
          factor_evidence: score.risk_factor_evidence || factors.risk_factor_evidence,
          risk_model: score.risk_model
        }
      };
      const stratum = `${record.dataset}|${finding.type}`;
      if (!byStratum.has(stratum)) byStratum.set(stratum, []);
      byStratum.get(stratum).push(candidate);
    }
  }
  return byStratum;
}

function selectExternalCoverageSample(strata, limit) {
  const selected = [];
  const quotas = {
    'SmartBugs-Curated|Reentrancy vulnerability': 7,
    'SmartBugs-Curated|Arithmetic overflow': 6,
    'SWC Registry|Reentrancy vulnerability': 6,
    'SolidiFI|Access control issue': 20,
    'SolidiFI|Arithmetic overflow': 21
  };
  for (const [stratum, quota] of Object.entries(quotas)) {
    selected.push(...seededOrder(strata.get(stratum) || [], EXTERNAL_SAMPLE_SEED).slice(0, quota));
  }

  const selectedKeys = new Set(selected.map((candidate) => candidate.finding_id));
  const remaining = [...strata.entries()]
    .flatMap(([stratum, candidates]) => seededOrder(candidates, `${EXTERNAL_SAMPLE_SEED}:${stratum}`))
    .filter((candidate) => !selectedKeys.has(candidate.finding_id));
  selected.push(...remaining.slice(0, Math.max(0, limit - selected.length)));
  return selected.slice(0, limit);
}

function collectLocalCandidates() {
  const csvPath = path.join(rootDir, 'data', 'smart-contract-vulnerability-benchmark.csv');
  const rows = fs.readFileSync(csvPath, 'utf8').trim().split(/\r?\n/).slice(1);
  const strata = new Map();

  for (const row of rows) {
    const [id, contract, truth, ...labelParts] = row.split(',');
    if (truth !== 'Vulnerable') continue;
    const label = labelParts.join(',').trim().toLowerCase();
    const findingType = label.includes('reentr') ? 'Reentrancy vulnerability'
      : label.includes('access') ? 'Access control issue'
        : label.includes('overflow') || label.includes('arithmetic') ? 'Arithmetic overflow' : null;
    if (!findingType) continue;

    const contractFile = contract.endsWith('.sol') ? contract : `${contract}.sol`;
    const sourcePath = path.join(rootDir, 'contracts', contractFile);
    if (!fs.existsSync(sourcePath)) continue;
    const source = fs.readFileSync(sourcePath, 'utf8');
    const findings = inferVulnerabilities(source).filter((finding) => supported.has(finding.type));

    for (const finding of findings) {
      if (finding.type !== findingType) continue;
      const factors = estimateFindingFactors(finding, source);
      const score = calculateFuzzyRisk({ ...finding, ...factors });
      const identity = `local|${id}|${contractFile}|${finding.type}|${finding.function}|${finding.line}`;
      const candidate = {
        finding_id: `case-${createHash('sha256').update(identity).digest('hex').slice(0, 20)}`,
        dataset: 'Local 160-contract benchmark',
        contract: contractFile,
        source_path: `contracts/${contractFile}`,
        source_sha256: createHash('sha256').update(source).digest('hex'),
        type: finding.type,
        function: finding.function,
        line: finding.line,
        context: excerpt(source, finding.line),
        model_scores: {
          fuzzy_risk_score: score.fuzzy_risk_score,
          category_default_score: calculateFuzzyRisk({ type: finding.type }).fuzzy_risk_score,
          linear_risk_score: 4 * (2 * factors.impact + 2 * factors.exploitability + factors.scope),
          severity: score.severity,
          factors: score.risk_factors,
          factor_evidence: score.risk_factor_evidence || factors.risk_factor_evidence,
          risk_model: score.risk_model
        }
      };
      const stratum = `Local 160-contract benchmark|${finding.type}`;
      if (!strata.has(stratum)) strata.set(stratum, []);
      strata.get(stratum).push(candidate);
    }
  }
  return strata;
}

function selectLocalCoverageSample(strata) {
  const quotas = {
    'Local 160-contract benchmark|Reentrancy vulnerability': 10,
    'Local 160-contract benchmark|Access control issue': 10,
    'Local 160-contract benchmark|Arithmetic overflow': 10
  };
  return Object.entries(quotas).flatMap(([stratum, quota]) =>
    seededOrder(strata.get(stratum) || [], LOCAL_SAMPLE_SEED).slice(0, quota)
  );
}

function packetCase(candidate, rater) {
  return {
    finding_id: candidate[`${rater.replace('-', '_')}_finding_id`],
    context: candidate.context,
    rating: null,
    rationale: ''
  };
}

function main() {
  const manifestPath = path.join(externalRoot, 'manifest.json');
  if (!fs.existsSync(manifestPath)) throw new Error('Run npm run benchmark:external:prepare before generating review packets.');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  const externalCandidates = selectExternalCoverageSample(collectCandidates(manifest), EXTERNAL_LIMIT);
  const localCandidates = selectLocalCoverageSample(collectLocalCandidates());
  const candidates = [...externalCandidates, ...localCandidates];

  if (candidates.length !== EXTERNAL_LIMIT + LOCAL_LIMIT) {
    throw new Error(`Expected ${EXTERNAL_LIMIT + LOCAL_LIMIT} review cases but found ${candidates.length}.`);
  }

  const raterAliases = { 'rater-a': {}, 'rater-b': {} };
  for (const candidate of candidates) {
    for (const rater of ['rater-a', 'rater-b']) {
      const opaqueId = `case-${createHash('sha256').update(`${rater}:${candidate.finding_id}`).digest('hex').slice(0, 20)}`;
      raterAliases[rater][opaqueId] = candidate.finding_id;
      candidate[`${rater.replace('-', '_')}_finding_id`] = opaqueId;
    }
  }

  const outputDir = path.join(externalRoot, 'risk-priority-review');
  const privateEvaluationDir = path.join(externalRoot, 'private-risk-evaluation');
  fs.mkdirSync(outputDir, { recursive: true });
  fs.mkdirSync(privateEvaluationDir, { recursive: true });

  const rubricExamples = {
    '1': 'Example: a harmless view-only getter or defensive arithmetic with no practical contract impact.',
    '2': 'Example: a state value can become incorrect, but attacker impact is constrained or requires unusual preconditions.',
    '3': 'Example: an externally callable function can change an account balance or privileged state under bounded conditions.',
    '4': 'Example: an external-call/reentrancy or authorization flaw can transfer meaningful funds or lock contract behavior.',
    '5': 'Example: an unauthenticated privileged withdrawal or reentrant call can drain the contract-wide balance immediately.'
  };
  const sharedInstructions = {
    rating_scale: {
      '1': 'Very low urgency; limited practical impact or difficult to exploit.',
      '2': 'Low urgency; constrained impact or meaningful preconditions.',
      '3': 'Moderate urgency; plausible issue with bounded impact.',
      '4': 'High urgency; likely material impact and credible exploit path.',
      '5': 'Urgent; severe, broadly scoped, and readily exploitable.'
    },
    rubric_examples: rubricExamples,
    instruction: 'Independently assess practical remediation priority near the line marked >>. Do not consult vulnerability labels, the other rater, or model scores. Add a brief rationale. Use 1–5 integers; leave blank if evidence is insufficient and explain why.',
    sampling: `Deterministic sample: ${EXTERNAL_LIMIT} external + ${LOCAL_LIMIT} local cases. External seed=${EXTERNAL_SAMPLE_SEED}; local seed=${LOCAL_SAMPLE_SEED}. This is a coverage sample, not prevalence-weighted.`,
    leakage_audit: {
      category_hints_removed: true,
      dataset_identity_removed: true,
      model_scores_removed: true,
      rater_specific_opaque_ids: true
    }
  };

  for (const rater of ['rater-a', 'rater-b']) {
    const items = seededOrder(candidates, rater).map((candidate) => packetCase(candidate, rater));
    fs.writeFileSync(path.join(outputDir, `${rater}.json`), JSON.stringify({ ...sharedInstructions, rater_id: rater, items }, null, 2));
  }

  const candidateReport = {
    timestamp: new Date().toISOString(),
    batch_mode: true,
    report_purpose: 'blinded expert-priority ranking evaluation; scores withheld from rating packets',
    total_contracts: candidates.length,
    review_aliases: raterAliases,
    contracts: candidates.map((candidate) => ({
      contractFile: `${candidate.dataset}/${candidate.contract}`,
      vulnerabilities: [{
        type: candidate.type,
        function: candidate.function,
        line: candidate.line,
        severity: candidate.model_scores.severity,
        risk_score: candidate.model_scores.factors.impact * 2 + candidate.model_scores.factors.exploitability * 2 + candidate.model_scores.factors.scope,
        fuzzy_risk_score: candidate.model_scores.fuzzy_risk_score,
        linear_risk_score: candidate.model_scores.linear_risk_score,
        category_default_score: candidate.model_scores.category_default_score ?? null,
        risk_factors: candidate.model_scores.factors,
        risk_factor_evidence: candidate.model_scores.factor_evidence,
        risk_model: candidate.model_scores.risk_model,
        review_id: candidate.finding_id,
        source_sha256: candidate.source_sha256,
        dataset: candidate.dataset
      }]
    }))
  };
  fs.writeFileSync(path.join(privateEvaluationDir, 'model-candidate-report.json'), JSON.stringify(candidateReport, null, 2));

  const strataCounts = Object.fromEntries([...new Set(candidates.map((candidate) => `${candidate.dataset}|${candidate.type}`))]
    .map((stratum) => [stratum, candidates.filter((candidate) => `${candidate.dataset}|${candidate.type}` === stratum).length]));
  fs.writeFileSync(path.join(outputDir, 'review-protocol.json'), JSON.stringify({
    generated_at: new Date().toISOString(),
    items: candidates.length,
    external_items: externalCandidates.length,
    local_items: localCandidates.length,
    source_revisions: manifest.source_revisions || {},
    seeds: { external: EXTERNAL_SAMPLE_SEED, local: LOCAL_SAMPLE_SEED },
    strata_counts: strataCounts,
    leakage_audit: {
      rater_packets_contain_only_context_and_opaque_id: true,
      rater_a_and_b_ids_differ: true,
      all_supported_categories_included: ['Reentrancy vulnerability', 'Access control issue', 'Arithmetic overflow'].every((type) => candidates.some((candidate) => candidate.type === type)),
      local_and_external_cases_included: candidates.some((candidate) => candidate.dataset.startsWith('Local')) && candidates.some((candidate) => candidate.dataset !== 'Local 160-contract benchmark'),
      category_hint_in_comments: 'must be manually checked during human pilot'
    },
    files: ['rater-a.json', 'rater-b.json'],
    private_evaluation_report: 'data/external/private-risk-evaluation/model-candidate-report.json',
    privacy_note: 'These files contain third-party Solidity excerpts. They remain under ignored data/external/ and are not intended for redistribution.'
  }, null, 2));

  console.log(JSON.stringify({ output_directory: 'data/external/risk-priority-review', items: candidates.length, external_items: externalCandidates.length, local_items: localCandidates.length, seeds: { external: EXTERNAL_SAMPLE_SEED, local: LOCAL_SAMPLE_SEED }, strata_counts: strataCounts }, null, 2));
}

main();
