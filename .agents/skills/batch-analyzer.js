import fs from "fs";
import path from "path";
import { execSync } from "child_process";
import { getFixedContractSuffix } from "./issue-metadata.js";

/* ✅ REQUIRE FILE INPUT */
const contractsDir = "contracts";
const args = process.argv.slice(2);
const applyFix = args.includes("--apply-fix");
const explicitContract = args.find((arg, index) => args[index - 1] === "--contract") || null;

if (!fs.existsSync(contractsDir)) {
  console.error("❌ Contracts directory not found");
  process.exit(1);
}

/* ✅ GET ALL .sol FILES */
const solFiles = explicitContract
  ? [explicitContract]
  : fs.readdirSync(contractsDir)
      .filter(file => file.endsWith('.sol') && !file.startsWith('Attack') && !file.endsWith(getFixedContractSuffix()))
      .map(file => path.join(contractsDir, file));

console.log(`🔍 Found ${solFiles.length} contracts to analyze...`);

/* ✅ ANALYZE EACH CONTRACT */
async function batchAnalyze() {

  const allReports = [];

  for (const contractFile of solFiles) {
    const fileName = path.basename(contractFile);
    console.log(`\n⏳ Analyzing ${fileName}...`);

    try {
      const applyFixFlag = applyFix ? " --apply-fix" : "";
      // Run analyzer for each contract
      execSync(`node .agents/skills/analyzer.js ${JSON.stringify(contractFile)}${applyFixFlag}`, { 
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
    }
  }

  /* ✅ COMBINE ALL REPORTS */
  const batchReport = {
    timestamp: new Date(),
    batch_mode: true,
    total_contracts: allReports.length,
    contracts: allReports,
    summary: {
      total_vulnerabilities: allReports.reduce((sum, r) => sum + r.vulnerabilities.length, 0),
      critical_count: allReports.reduce((sum, r) => sum + r.vulnerabilities.filter(v => v.severity === 'Critical').length, 0),
      high_count: allReports.reduce((sum, r) => sum + r.vulnerabilities.filter(v => v.severity === 'High').length, 0),
      medium_count: allReports.reduce((sum, r) => sum + r.vulnerabilities.filter(v => v.severity === 'Medium').length, 0),
    }
  };

  // Write batch report
  fs.writeFileSync("reports/report.json", JSON.stringify(batchReport, null, 2));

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
