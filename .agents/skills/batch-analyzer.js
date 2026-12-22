import fs from "fs";
import path from "path";
import { execSync } from "child_process";
import { getFixedContractSuffix } from "./issue-metadata.js";

/* ✅ REQUIRE FILE INPUT */
const contractsDir = "contracts";
const args = process.argv.slice(2);
const applyFix = args.includes("--apply-fix");
const explicitContract = args.find((arg, index) => args[index - 1] === "--contract") || null;
const excludedContracts = new Set([
  'FlashLoanOracleAttack.sol',
  'PriceOracleManipulation.sol'
]);

if (!fs.existsSync(contractsDir)) {
  console.error("❌ Contracts directory not found");
  process.exit(1);
}

/* ✅ GET ALL .sol FILES */
const solFiles = explicitContract
  ? [explicitContract]
  : fs.readdirSync(contractsDir)
      .filter(file =>
        file.endsWith('.sol') &&
        !file.startsWith('Attack') &&
        !file.endsWith(getFixedContractSuffix()) &&
        !excludedContracts.has(file)
      )
      .map(file => path.join(contractsDir, file));

console.log(`🔍 Found ${solFiles.length} contracts to analyze...`);

/* ✅ ANALYZE EACH CONTRACT */
async function batchAnalyze() {

  const allReports = [];
  const failedContracts = [];

  for (const contractFile of solFiles) {
    const fileName = path.basename(contractFile);
    console.log(`\n⏳ Analyzing ${fileName}...`);

    try {
      const applyFixFlag = applyFix ? " --apply-fix" : "";
      // Run analyzer for each contract
      execSync(`node .agents/skills/analyzer.js ${JSON.stringify(contractFile)}${applyFixFlag} --skip-validation`, {
        stdio: 'inherit',
        cwd: '.'
      });

      // Read the generated report
      const reportPath = "reports/report.json";
      const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
      
      // Store report with contract info
      allReports.push({
        contractFile: fileName,
        ...report
      });

      console.log(`✅ ${fileName} analyzed`);

    } catch (err) {
      console.error(`❌ Error analyzing ${fileName}:`, err.message);
      failedContracts.push({ contractFile: fileName, error: err.message });
    }
  }

  function parseBenchmarkLabels() {
    const csvPath = path.join('data', 'smart-contract-vulnerability-benchmark.csv');
    if (!fs.existsSync(csvPath)) return new Map();
    const [headerLine, ...lines] = fs.readFileSync(csvPath, 'utf8').trim().split(/\r?\n/);
    const headers = headerLine.split(',').map(value => value.trim());
    const contractIndex = headers.indexOf('Contract');
    const labelIndex = headers.indexOf('Vulnerability');
    return new Map(lines.map(line => {
      const values = line.split(',');
      const contract = path.basename(values[contractIndex] || '').replace(/\.sol$/i, '').toLowerCase();
      const label = String(values[labelIndex] || '').trim().toLowerCase();
      const type = label.includes('reentr') ? 'reentrancy'
        : label.includes('access') || label.includes('auth') ? 'access_control'
          : label.includes('overflow') || label.includes('arithmetic') ? 'arithmetic_overflow' : null;
      return [contract, type];
    }));
  }

  function computeExperimentalEvaluation(reports) {
    const labels = parseBenchmarkLabels();
    const typeMap = {
      'Reentrancy vulnerability': 'reentrancy',
      'Access control issue': 'access_control',
      'Arithmetic overflow': 'arithmetic_overflow'
    };
    const types = Object.values(typeMap).filter((value, index, values) => values.indexOf(value) === index);
    const byType = Object.fromEntries(types.map(type => {
      let tp = 0; let fp = 0; let fn = 0; let tn = 0;
      for (const report of reports) {
        const name = path.basename(report.contractFile || report.analyzed_file || '').replace(/\.sol$/i, '').toLowerCase();
        const truth = labels.get(name) === type;
        const predicted = (report.vulnerabilities || []).some(finding => typeMap[finding.type] === type);
        if (truth && predicted) tp += 1;
        else if (!truth && predicted) fp += 1;
        else if (truth && !predicted) fn += 1;
        else tn += 1;
      }
      const precision = tp + fp ? tp / (tp + fp) : 0;
      const recall = tp + fn ? tp / (tp + fn) : 0;
      const f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
      return [type, { TP: tp, FP: fp, FN: fn, TN: tn, precision: Number((precision * 100).toFixed(2)), recall: Number((recall * 100).toFixed(2)), f1_score: Number((f1 * 100).toFixed(2)), support: tp + fn }];
    }));
    const all = Object.values(byType).reduce((sum, item) => ({ TP: sum.TP + item.TP, FP: sum.FP + item.FP, FN: sum.FN + item.FN, TN: sum.TN + item.TN }), { TP: 0, FP: 0, FN: 0, TN: 0 });
    const precision = all.TP + all.FP ? all.TP / (all.TP + all.FP) : 0;
    const recall = all.TP + all.FN ? all.TP / (all.TP + all.FN) : 0;
    const total = all.TP + all.FP + all.FN + all.TN;
    const macroF1 = Object.values(byType).reduce((sum, item) => sum + item.f1_score, 0) / Math.max(1, types.length);
    const macroPrecision = Object.values(byType).reduce((sum, item) => sum + item.precision, 0) / Math.max(1, types.length);
    const macroRecall = Object.values(byType).reduce((sum, item) => sum + item.recall, 0) / Math.max(1, types.length);
    const findingCount = reports.reduce((sum, report) => sum + (report.vulnerabilities || []).length, 0);

    return {
      evaluation_kind: 'type_level_binary_detection',
      dataset: 'Smart Contract Vulnerability Benchmark',
      total_contracts: reports.length,
      labeled_contracts: labels.size,
      total_findings: findingCount,
      supported_types: types,
      per_type: byType,
      micro_average: {
        ...all,
        accuracy: total ? Number(((all.TP + all.TN) / total * 100).toFixed(2)) : 0,
        precision: Number((precision * 100).toFixed(2)),
        recall: Number((recall * 100).toFixed(2)),
        f1_score: Number((precision + recall ? 2 * precision * recall / (precision + recall) * 100 : 0).toFixed(2))
      },
      macro_f1: Number(macroF1.toFixed(2)),
      macro_precision: Number(macroPrecision.toFixed(2)),
      macro_recall: Number(macroRecall.toFixed(2)),
      validation: { per_contract_tests: 'skipped in batch-throughput mode', gas_measurements: 'not collected in batch-throughput mode' },
      caveat: 'Metrics evaluate vulnerability-type detection on the repository template dataset. They are detector metrics, not fuzzy-ranking metrics or independent-contract generalization results.'
    };
  }

  const batchReport = {
    timestamp: new Date(),
    batch_mode: true,
    analysis_mode: 'static-detection-and-mamdani-risk-scoring',
    validation_scope: {
      per_contract_generated_tests: 'skipped for batch throughput',
      gas_measurements: 'not collected in batch mode',
      failed_contracts: failedContracts
    },
    total_contracts: allReports.length,
    requested_contracts: solFiles.length,
    contracts: allReports,
    summary: {
      total_vulnerabilities: allReports.reduce((sum, r) => sum + r.vulnerabilities.length, 0),
      critical_count: allReports.reduce((sum, r) => sum + r.vulnerabilities.filter(v => v.severity === 'Critical').length, 0),
      high_count: allReports.reduce((sum, r) => sum + r.vulnerabilities.filter(v => v.severity === 'High').length, 0),
      medium_count: allReports.reduce((sum, r) => sum + r.vulnerabilities.filter(v => v.severity === 'Medium').length, 0),
      low_count: allReports.reduce((sum, r) => sum + r.vulnerabilities.filter(v => v.severity === 'Low').length, 0),
      average_fuzzy_risk_score: (() => {
        const findings = allReports.flatMap(report => report.vulnerabilities || []);
        return findings.length
          ? Number((findings.reduce((sum, finding) => sum + (finding.fuzzy_risk_score || 0), 0) / findings.length).toFixed(1))
          : 0;
      })(),
    },
    experimental_evaluation: computeExperimentalEvaluation(allReports)
  };

  // Write batch report to both current and compatibility artifact names.
  fs.writeFileSync("reports/report.json", JSON.stringify(batchReport, null, 2));
  fs.writeFileSync("reports/report-batch.json", JSON.stringify(batchReport, null, 2));

  console.log("\n" + "=".repeat(50));
  console.log("✅ BATCH ANALYSIS COMPLETE ✅");
  console.log("=".repeat(50));
  console.log(`📊 Summary:`);
  console.log(`  • Total Contracts: ${batchReport.total_contracts}`);
  console.log(`  • Total Vulnerabilities: ${batchReport.summary.total_vulnerabilities}`);
  console.log(`  • 🔴 Critical: ${batchReport.summary.critical_count}`);
  console.log(`  • 🟠 High: ${batchReport.summary.high_count}`);
  console.log(`  • 🔵 Medium: ${batchReport.summary.medium_count}`);
  console.log("=".repeat(50));
}

batchAnalyze();
