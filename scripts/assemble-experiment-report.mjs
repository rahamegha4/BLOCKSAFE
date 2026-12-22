import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const currentFile = fileURLToPath(import.meta.url);
const rootDir = path.resolve(path.dirname(currentFile), '..');
const reportDir = path.join(rootDir, 'reports');

function readJson(name) {
  const file = path.join(reportDir, name);
  return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null;
}

function main() {
  const batch = readJson('report.json');
  const external = readJson('external-benchmark-evaluation.json');
  const ranking = readJson('risk-ranking-evaluation.json');
  const agentic = readJson('agentic-workflow.json');
  const slitherSubset = readJson('slither-external-subset.json');
  const mythrilAttempt = readJson('mythril-install-attempt.json');
  const protocolPath = path.join(rootDir, 'data', 'external', 'risk-priority-review', 'review-protocol.json');
  const packetProtocol = fs.existsSync(protocolPath) ? JSON.parse(fs.readFileSync(protocolPath, 'utf8')) : null;
  if (!batch?.batch_mode || !external) throw new Error('A current batch report and external benchmark evaluation are required.');

  const result = {
    generated_at: new Date().toISOString(),
    report_status: 'complete_static_and_external_detection_run',
    current_model: 'mamdani-v1',
    batch: {
      timestamp: batch.timestamp,
      requested_contracts: batch.requested_contracts,
      analyzed_contracts: batch.total_contracts,
      failed_contracts: batch.validation_scope?.failed_contracts || [],
      finding_count: batch.summary?.total_vulnerabilities || 0,
      severity_counts: {
        critical: batch.summary?.critical_count || 0,
        high: batch.summary?.high_count || 0,
        medium: batch.summary?.medium_count || 0,
        low: batch.summary?.low_count || 0
      },
      average_fuzzy_risk_score: batch.summary?.average_fuzzy_risk_score ?? null,
      macro_precision: batch.experimental_evaluation?.macro_precision ?? null,
      macro_recall: batch.experimental_evaluation?.macro_recall ?? null,
      macro_f1: batch.experimental_evaluation?.macro_f1 ?? null,
      type_level_detector_evaluation: batch.experimental_evaluation,
      validation_scope: batch.validation_scope
    },
    independent_external_evaluation: {
      status: external.status,
      datasets: external.dataset_count,
      contracts: external.analyzed_contracts,
      unique_source_files: external.unique_source_hashes,
      duplicate_source_instances: external.duplicate_source_instances,
      supported_types: external.supported_types,
      per_dataset: Object.fromEntries(Object.entries(external.datasets || {}).map(([name, dataset]) => [name, {
        contracts: dataset.contracts,
        supported_label_cases: dataset.labeled_with_supported_types,
        macro_f1: dataset.macro_average_f1,
        per_type: dataset.type_level_metrics
      }])),
      source_revisions: external.source_revisions,
      unsupported_label_counts: external.unsupported_label_counts,
      caveat: 'These are type-level detector results, not risk-ranking quality. Unsupported categories are not counted as negatives.'
    },
    risk_ranking_and_ablation: {
      status: ranking?.status || 'not_run',
      matched_double_rated_findings: ranking?.matched_double_rated_findings || 0,
      ranking_metrics: ranking?.ranking_metrics || null,
      ablation: ranking?.ablation || null,
      note: ranking?.note || 'Independent two-rater review is required before ranking performance can be measured.'
    },
    agentic_workflow: agentic ? {
      status: agentic.status,
      llm_enabled: agentic.llm?.enabled ?? false,
      successful_role_calls: agentic.llm?.successfulCalls ?? 0,
      failed_role_calls: agentic.llm?.failedCalls ?? 0,
      compiler_validation: agentic.validation?.status || 'not_run',
      validation_passed: agentic.summary?.validationPassed ?? false,
      finding_count: agentic.summary?.totalFindings ?? 0
    } : null,
    slither_subset: slitherSubset ? {
      target_contracts: slitherSubset.target_contracts,
      completed: slitherSubset.completed_contracts,
      failed_or_unanalyzable: slitherSubset.failed_or_unanalyzable_contracts,
      fixed_seed: slitherSubset.fixed_seed,
      status: 'attempted_external_subset_not_claimed_as_comparison'
    } : null,
    mythril_attempt: mythrilAttempt,
    rater_packet_protocol: packetProtocol,
    interpretation: 'The batch and external-corpus results evaluate the current static detector, not fuzzy-ranking quality. Rank correlation, nDCG, rater agreement, and fuzzy-versus-linear ablation remain pending independent ratings in the blinded review packets.'
  };

  const output = path.join(reportDir, 'complete-experiment-summary.json');
  fs.writeFileSync(output, JSON.stringify(result, null, 2));
  console.log(JSON.stringify({ output: 'reports/complete-experiment-summary.json', batch_contracts: result.batch.analyzed_contracts, batch_findings: result.batch.finding_count, external_contracts: result.independent_external_evaluation.contracts, ranking_status: result.risk_ranking_and_ablation.status, agentic_compile: result.agentic_workflow?.compiler_validation }, null, 2));
}

main();
