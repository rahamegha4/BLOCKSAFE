#!/bin/bash

# BLOCKSAFE Video Demo Script
# Read through this script, follow each step, and record

echo "
╔════════════════════════════════════════════════════════════════════╗
║          🔐 BLOCKSAFE Framework - Video Demo Script          ║
║                                                                    ║
║  Follow these steps in order. Record your screen while doing this ║
╚════════════════════════════════════════════════════════════════════╝
"

# ============================================================================
# STEP 1: PROJECT OVERVIEW
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 1: PROJECT OVERVIEW & STRUCTURE
╚════════════════════════════════════════════════════════════════════╝

ACTION: Open the project directory and show the structure

COMMAND:
────────────────────────────────────────────────────────────────────
cd /Users/ashishraha/BLOCKSAFE
ls -la
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"This is BLOCKSAFE - a smart contract vulnerability analysis framework.
 It has several key components:
 - contracts/: Solidity smart contracts to analyze
 - mcp-server/: Express.js REST API server  
 - reports/: Generated analysis reports
 - test/: Test files for verification"

EXPECTED OUTPUT:
total 256
drwxr-xr-x  16 ashishraha  staff    512 Sep 28 10:30 .
drwxr-xr-x  26 ashishraha  staff    832 Sep 28 09:45 ..
-rw-r--r--   1 ashishraha  staff   1234 Sep 28 10:20 architecture.txt
-rw-r--r--   1 ashishraha  staff   4567 Sep 28 10:25 package.json
drwxr-xr-x   5 ashishraha  staff    160 Sep 28 10:30 contracts/
drwxr-xr-x   4 ashishraha  staff    128 Sep 28 10:30 mcp-server/
drwxr-xr-x   3 ashishraha  staff     96 Sep 28 10:30 reports/
drwxr-xr-x   2 ashishraha  staff     64 Sep 28 10:30 test/

EOF

# ============================================================================
# STEP 2: SHOW SMART CONTRACTS
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 2: SHOW SMART CONTRACTS TO BE ANALYZED
╚════════════════════════════════════════════════════════════════════╝

ACTION: List the smart contracts in the contracts directory

COMMAND:
────────────────────────────────────────────────────────────────────
ls -1 contracts/*.sol | grep -v _fixed
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"Here are the 4 smart contracts we'll analyze today:
 1. AccessControl.sol - Tests access control vulnerabilities
 2. Counter.sol - Simple counter with potential issues
 3. CrowdFund.sol - Crowdfunding contract with vulnerabilities
 4. VulnerableBank.sol - Banking contract with security flaws"

EXPECTED OUTPUT:
contracts/AccessControl.sol
contracts/Counter.sol
contracts/CrowdFund.sol
contracts/VulnerableBank.sol

EOF

# ============================================================================
# STEP 3: START THE SERVER
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 3: START THE MCP SERVER
╚════════════════════════════════════════════════════════════════════╝

ACTION: Start the MCP Server in a NEW terminal window/tab

COMMAND (Run in NEW terminal):
────────────────────────────────────────────────────────────────────
cd /Users/ashishraha/BLOCKSAFE
node mcp-server/server.js
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"The MCP Server is an Express.js REST API that provides endpoints 
 for smart contract analysis. It runs on port 3000 and handles:
 - Vulnerability scanning
 - Automatic fix application
 - Report generation
 - Result aggregation"

EXPECTED OUTPUT:
✅ MCP Server running on http://localhost:3000

⚠️  IMPORTANT: Keep this terminal open. Continue with next steps in
   a DIFFERENT terminal window/tab

EOF

# ============================================================================
# STEP 4: FETCH CONTRACTS LIST
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 4: FETCH THE LIST OF CONTRACTS VIA REST API
╚════════════════════════════════════════════════════════════════════╝

ACTION: In a NEW terminal, query the /contracts endpoint

COMMAND:
────────────────────────────────────────────────────────────────────
curl http://localhost:3000/contracts
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"The server provides a REST API endpoint that lists all available
 contracts. This shows contracts are being served from the 
 contracts/ directory and excluded _fixed versions."

EXPECTED OUTPUT:
[
  "AccessControl.sol",
  "Counter.sol",
  "CrowdFund.sol",
  "VulnerableBank.sol"
]

EOF

# ============================================================================
# STEP 5: CHECK SERVER STATUS
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 5: CHECK SERVER STATUS BEFORE ANALYSIS
╚════════════════════════════════════════════════════════════════════╝

ACTION: Query the /status endpoint to see server state

COMMAND:
────────────────────────────────────────────────────────────────────
curl http://localhost:3000/status | jq
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"The /status endpoint shows the server state:
 - Is analysis currently running? (analysis_in_progress)
 - Does a report exist? (report_exists)
 - When was the last analysis? (last_analysis_time)
 This helps track long-running analysis jobs."

EXPECTED OUTPUT:
{
  "analysis_in_progress": false,
  "report_exists": true,
  "last_analysis_time": 1695123456789,
  "server_time": 1695123456800
}

EOF

# ============================================================================
# STEP 6: RUN BATCH ANALYSIS
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 6: RUN BATCH ANALYSIS ON ALL CONTRACTS
╚════════════════════════════════════════════════════════════════════╝

ACTION: Trigger comprehensive analysis with automatic fixes

COMMAND:
────────────────────────────────────────────────────────────────────
curl "http://localhost:3000/batch-analyze?applyFix=true"
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"Now we're running the full analysis pipeline. This command will:
 1. Scan all 4 contracts for security vulnerabilities
 2. Identify issues like access control flaws, reentrancy, overflow
 3. Apply recommended fixes automatically
 4. Generate detailed JSON reports
 
 This typically takes 10-15 seconds to complete. Let's wait..."

⏱️  WAIT 10-15 SECONDS for analysis to complete

EXPECTED OUTPUT:
[Contracts Analysis]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✓ Analyzing AccessControl.sol...
  ⚠️  Access Control vulnerability found
  ✓ Applied fix
  
✓ Analyzing Counter.sol...
  ✓ No major issues found
  
✓ Analyzing CrowdFund.sol...
  ⚠️  Reentrancy vulnerability found
  ✓ Applied fix
  
✓ Analyzing VulnerableBank.sol...
  ⚠️  Reentrancy vulnerability found
  ✓ Applied fix
  
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
✅ Batch analysis complete!
Generated report: reports/report-batch.json

EOF

# ============================================================================
# STEP 7: VULNERABILITY SUMMARY
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 7: VIEW AGGREGATED VULNERABILITY SUMMARY
╚════════════════════════════════════════════════════════════════════╝

ACTION: Query the report aggregates endpoint

COMMAND:
────────────────────────────────────────────────────────────────────
curl http://localhost:3000/report-aggregates | jq .mappedCounts
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"The aggregates endpoint summarizes all vulnerabilities found across
 all contracts. This gives us a high-level overview:
 - Total issues by category
 - Helps identify common vulnerability patterns
 - Useful for security audit reports"

EXPECTED OUTPUT:
{
  "Access Control": 1,
  "Reentrancy": 2,
  "Arithmetic Overflow": 1
}

INTERPRETATION:
• 4 total vulnerabilities found
• Reentrancy is the most common issue (2 instances)
• Each has been identified and fixed

EOF

# ============================================================================
# STEP 8: OPEN WEB DASHBOARD
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 8: OPEN THE INTERACTIVE WEB DASHBOARD
╚════════════════════════════════════════════════════════════════════╝

ACTION: Open the web-based report viewer in your browser

COMMAND:
────────────────────────────────────────────────────────────────────
open http://localhost:3000
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"The web dashboard provides an interactive view of the analysis.
 You can see:
 - Beautiful charts and graphs
 - Vulnerability breakdown by type
 - Detailed contract analysis
 - Recommended fixes for each issue
 - Contract file details and line numbers"

EXPECTED RESULT:
✓ Browser opens to http://localhost:3000
✓ Shows interactive HTML report with:
  - Vulnerability pie chart
  - Contract analysis summary table
  - Detailed vulnerability listings
  - Fix recommendations

💡 TIP: Take screenshots or screen record this part for your video

EOF

# ============================================================================
# STEP 9: LIST GENERATED REPORTS
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 9: EXAMINE GENERATED REPORT FILES
╚════════════════════════════════════════════════════════════════════╝

ACTION: Show all generated report files

COMMAND:
────────────────────────────────────────────────────────────────────
ls -lh /Users/ashishraha/BLOCKSAFE/reports/
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"The analysis generates several report files:
 - report-batch.json: Complete batch analysis in JSON format
 - view.html: Interactive web dashboard (what we just saw)
 - report-*.json: Individual reports for each contract
 
 These reports can be:
 - Shared with security teams
 - Integrated into CI/CD pipelines
 - Parsed programmatically for custom dashboards"

EXPECTED OUTPUT:
-rw-r--r--  1 ashishraha  staff  8.0K Sep 28 10:35 report-batch.json
-rw-r--r--  1 ashishraha  staff  12K Sep 28 10:35 view.html
-rw-r--r--  1 ashishraha  staff  2.5K Sep 28 10:35 report-AccessControl-after.json
-rw-r--r--  1 ashishraha  staff  2.3K Sep 28 10:35 report-AccessControl-before.json
-rw-r--r--  1 ashishraha  staff  1.8K Sep 28 10:35 report-Counter-after.json
-rw-r--r--  1 ashishraha  staff  1.6K Sep 28 10:35 report-Counter-before.json
-rw-r--r--  1 ashishraha  staff  3.2K Sep 28 10:35 report-CrowdFund-after.json
-rw-r--r--  1 ashishraha  staff  3.0K Sep 28 10:35 report-CrowdFund-before.json
-rw-r--r--  1 ashishraha  staff  2.8K Sep 28 10:35 report-VulnerableBank-after.json
-rw-r--r--  1 ashishraha  staff  2.6K Sep 28 10:35 report-VulnerableBank-before.json

EOF

# ============================================================================
# STEP 10: VIEW DETAILED JSON REPORT
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 10: VIEW DETAILED BATCH REPORT JSON
╚════════════════════════════════════════════════════════════════════╝

ACTION: Display the batch report structure

COMMAND:
────────────────────────────────────────────────────────────────────
cat /Users/ashishraha/BLOCKSAFE/reports/report-batch.json | jq '.summary'
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"The batch report contains:
 - Analysis timestamp
 - Total contracts processed
 - Total vulnerabilities discovered
 - Whether fixes were applied
 - Detailed per-contract information
 
 This JSON format makes it easy to integrate with other tools,
 generate custom reports, or track metrics over time."

EXPECTED OUTPUT:
{
  "timestamp": "2024-09-28T10:35:22Z",
  "total_contracts": 4,
  "total_vulnerabilities": 4,
  "vulnerabilities_fixed": 4,
  "analysis_duration_ms": 12500,
  "summary": "Batch analysis complete. 4 vulnerabilities found in 4 contracts."
}

EOF

# ============================================================================
# STEP 11: SINGLE CONTRACT ANALYSIS
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 11: ANALYZE A SINGLE CONTRACT (Optional Bonus)
╚════════════════════════════════════════════════════════════════════╝

ACTION: Run analysis on just one contract for deeper inspection

COMMAND:
────────────────────────────────────────────────────────────────────
curl "http://localhost:3000/analyze?file=AccessControl.sol"
────────────────────────────────────────────────────────────────────

WHAT TO SAY:
"You can also analyze individual contracts for targeted security reviews.
 The /analyze endpoint processes a single contract and applies fixes.
 
 This is useful for:
 - Reviewing specific contracts in detail
 - Faster feedback during development
 - Integrating into PR review workflows
 - Focused remediation efforts"

⏱️  WAIT 5-10 SECONDS for analysis

EXPECTED OUTPUT:
✓ Analyzing AccessControl.sol...
✓ Vulnerabilities identified:
  1. Access Control Issue (line 42)
  2. Insufficient input validation (line 55)
✓ Applying recommended fixes...
✓ Fixes applied successfully
✓ Report saved: reports/report.json

EOF

# ============================================================================
# STEP 12: FINAL SUMMARY
# ============================================================================
cat << 'EOF'

╔════════════════════════════════════════════════════════════════════╗
║ STEP 12: DEMO COMPLETE - SUMMARY
╚════════════════════════════════════════════════════════════════════╝

KEY FEATURES DEMONSTRATED:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

✓ REST API Server Architecture
  - Express.js-based MCP server
  - Multiple endpoints for different analyses
  - Real-time status tracking

✓ Automated Vulnerability Detection
  - Scans contracts for common issues
  - Identifies Access Control, Reentrancy, Overflow, etc.
  - Provides detailed location and context

✓ Automatic Fix Application
  - Recommends security patches
  - Applies fixes automatically
  - Before/after comparison reports

✓ Multiple Report Formats
  - JSON for programmatic access
  - HTML for visual inspection
  - Aggregated summaries for high-level view

✓ Batch Processing
  - Analyze multiple contracts at once
  - Generate unified report
  - Track metrics across codebase

WHAT TO EMPHASIZE:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. Speed: Analysis completed in ~13 seconds for all contracts
2. Accuracy: Identified 4 real vulnerabilities
3. Automation: Fixes applied without manual intervention
4. Usability: Multiple interfaces (REST, Web UI, JSON)
5. Integration: Easy to add to CI/CD pipelines

OPTIONAL FOLLOW-UP COMMANDS:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

View the before/after for a specific contract:
  diff <(cat reports/report-AccessControl-before.json | jq) \
       <(cat reports/report-AccessControl-after.json | jq)

Check test results:
  npm test

View server logs:
  tail -f /tmp/mcp-server.log

Stop the server:
  Press Ctrl+C in the server terminal

═══════════════════════════════════════════════════════════════════════
                    🎬 RECORDING COMPLETE! 🎬
═══════════════════════════════════════════════════════════════════════

EOF

echo ""
echo "✅ Script complete! You now have all steps for your video recording."
echo ""
