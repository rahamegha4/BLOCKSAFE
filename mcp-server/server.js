const express = require("express");
const { exec } = require("child_process");
const cors = require("cors");
const path = require("path");
const fs = require("fs");

const app = express();
const repoRoot = path.join(__dirname, "..");
const reportPath = path.join(repoRoot, "reports", "report.json");
const fixedSuffix = require("../.agents/skills/issue-metadata.js").getFixedContractSuffix();

app.use(cors());

app.get("/", (req, res) => {
  res.sendFile(path.join(repoRoot, "reports", "view.html"));
});

/* ✅ TRACK ANALYSIS STATUS */
let analysisInProgress = false;
let lastAnalysisTime = Date.now();

/* ✅ 0. STATUS ENDPOINT */
app.get("/status", (req, res) => {
  const reportExists = fs.existsSync(reportPath);
  
  res.json({
    analysis_in_progress: analysisInProgress,
    report_exists: reportExists,
    last_analysis_time: lastAnalysisTime,
    server_time: Date.now()
  });
});

/* ✅ CONTRACT LIST */
app.get("/contracts", (req, res) => {
  const contractsDir = path.join(repoRoot, "contracts");
  if (!fs.existsSync(contractsDir)) {
    return res.json([]);
  }

  const contracts = fs.readdirSync(contractsDir)
    .filter((file) => file.endsWith(".sol") && !file.endsWith(fixedSuffix))
    .sort();

  res.json(contracts);
});

app.use(express.static(path.join(repoRoot, "reports")));

/* ✅ 1. STATIC ANALYSIS (SLITHER — FIXED ✅) */
app.get("/scan", (req, res) => {

  const file = req.query.file;

  if (!file) {
    return res.send("❌ No file provided");
  }

  const fileName = path.basename(file);

  console.log("🔍 Slither scanning:", fileName);

  exec(
    `cd temp_contract && slither ${fileName} --exclude-dependencies`,
    { cwd: ".." },
    (err, stdout, stderr) => {
      res.send(stdout || stderr);
    }
  );
});

/* ✅ 2. DYNAMIC TESTING */
app.get("/test", (req, res) => {

  exec(
    "npx hardhat test test/auto_*.test.ts",
    { cwd: repoRoot },
    (err, stdout, stderr) => {
      res.send(stdout || stderr);
    }
  );
});

/* ✅ 3. FULL ANALYSIS PIPELINE */
app.get("/analyze", (req, res) => {

  const file = req.query.file;
  const applyFix = req.query.applyFix === "true" || req.query.applyFix === "1" || req.query.apply_fix === "true";

  if (!file) {
    return res.send("❌ No contract file provided");
  }

  console.log("🚀 Running full analysis on:", file, applyFix ? "(with fix application)" : "");
  analysisInProgress = true;

  const applyFixFlag = applyFix ? " --apply-fix" : "";

  exec(
    `node .agents/skills/analyzer.js ${JSON.stringify(file)}${applyFixFlag}`,
    { cwd: repoRoot },
    (err, stdout, stderr) => {
      analysisInProgress = false;
      lastAnalysisTime = Date.now();
      
      // After analyzing, merge result into batch report if it exists
      try {
        const singleReport = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
        const contractFileName = path.basename(file);
        
        // Try to load existing batch report
        let batchReport = null;
        const backupPath = path.join(repoRoot, "reports", "report-batch.json");
        if (fs.existsSync(backupPath)) {
          try {
            batchReport = JSON.parse(fs.readFileSync(backupPath, 'utf8'));
          } catch (e) {}
        }
        
        // If we have a batch report, update the contract entry and re-save
        if (batchReport && batchReport.batch_mode && Array.isArray(batchReport.contracts)) {
          const contractIndex = batchReport.contracts.findIndex(c => c.contractFile === contractFileName);
          if (contractIndex !== -1) {
            // Merge the single report into the batch report
            batchReport.contracts[contractIndex] = {
              contractFile: contractFileName,
              ...singleReport
            };
            fs.writeFileSync(reportPath, JSON.stringify(batchReport, null, 2));
          }
        }
      } catch (e) {
        // Silently fail if merging doesn't work, the single report is already written
      }
      
      res.send(stdout || stderr);
    }
  );
});

app.get("/fix-patch", (req, res) => {
  const file = req.query.file;

  if (!file) {
    return res.send("❌ No contract file provided");
  }

  console.log("🛠 Running remediation validation for:", file);
  analysisInProgress = true;

  exec(
    `node .agents/skills/analyzer.js ${JSON.stringify(file)} --apply-fix`,
    { cwd: repoRoot },
    (err, stdout, stderr) => {
      analysisInProgress = false;
      lastAnalysisTime = Date.now();
      res.send(stdout || stderr);
    }
  );
});

/* ✅ 4. BATCH ANALYSIS (ALL CONTRACTS) */
app.get("/batch-analyze", (req, res) => {

  const applyFix = req.query.applyFix === "true" || req.query.applyFix === "1" || req.query.apply_fix === "true";
  const applyFixFlag = applyFix ? " --apply-fix" : "";

  console.log("📊 Running batch analysis on all contracts...", applyFix ? "(with fix application)" : "");
  analysisInProgress = true;

  exec(
    `node .agents/skills/batch-analyzer.js${applyFixFlag}`,
    { cwd: repoRoot },
    (err, stdout, stderr) => {
      analysisInProgress = false;
      lastAnalysisTime = Date.now();
      res.send(stdout || stderr);
    }
  );
});

/* ✅ 5. REANALYZE ONE CONTRACT AND REFRESH THE BATCH REPORT */
app.get("/reanalyze-contract", (req, res) => {
  const file = req.query.file;

  if (!file) {
    return res.send("❌ No contract file provided");
  }

  console.log("🔁 Reanalyzing contract and refreshing batch report:", file);
  analysisInProgress = true;

  exec(
    `node .agents/skills/analyzer.js ${JSON.stringify(file)} --apply-fix && node .agents/skills/batch-analyzer.js --apply-fix --contract ${JSON.stringify(file)}`,
    { cwd: repoRoot },
    (err, stdout, stderr) => {
      analysisInProgress = false;
      lastAnalysisTime = Date.now();
      res.send(stdout || stderr);
    }
  );
});

/* ✅ START SERVER */
app.listen(3000, () => {
  console.log("✅ MCP Server running on http://localhost:3000");
});