#!/bin/bash

# BLOCKSAFE Video Demo Script
# Step-by-step instructions for recording a video demonstration

set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_URL="http://localhost:3000"
REPORTS_DIR="$PROJECT_ROOT/reports"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Helper function for step headers
step_header() {
    echo ""
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${YELLOW}📍 STEP $1${NC}"
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

# Helper function for pause
pause_step() {
    echo ""
    echo -e "${CYAN}⏸️  Press ENTER to continue...${NC}"
    read
}

# Helper function to print code block
print_command() {
    echo ""
    echo -e "${YELLOW}🔧 Run this command:${NC}"
    echo -e "${CYAN}$1${NC}"
    echo ""
}

clear

echo -e "${BLUE}"
cat << "EOF"
╔═══════════════════════════════════════════════════════════════╗
║       🔐 BLOCKSAFE Framework - Video Demo Script             ║
║                   Step-by-Step Recording Guide                ║
╚═══════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"

echo -e "${GREEN}This script will guide you through a complete demo of BLOCKSAFE.${NC}"
echo -e "${GREEN}Follow each step and pause to record. Total time: ~5-10 minutes${NC}"
echo ""

# ============================================================================
# STEP 1: INTRODUCTION
# ============================================================================
step_header "1 - INTRODUCTION"
echo ""
echo -e "${GREEN}What you'll show in this demo:${NC}"
echo ""
echo "  • BLOCKSAFE Framework Overview"
echo "  • Starting the Analysis Server"
echo "  • Fetching List of Smart Contracts"
echo "  • Running Batch Analysis on All Contracts"
echo "  • Viewing Vulnerability Summary"
echo "  • Opening Interactive HTML Report"
echo "  • Examining Detailed JSON Reports"
echo ""
echo -e "${CYAN}💡 TIP: When recording, zoom in your terminal for better visibility${NC}"
print_command "Use: Cmd + Plus to zoom in"
pause_step

# ============================================================================
# STEP 2: PROJECT STRUCTURE
# ============================================================================
step_header "2 - SHOW PROJECT STRUCTURE"
echo ""
echo -e "${GREEN}Show the project directory structure:${NC}"
print_command "cd /Users/ashishraha/BLOCKSAFE && tree -L 2 -I 'node_modules|artifacts|cache'"
echo ""
echo -e "${CYAN}Expected output:${NC}"
echo "  ├── contracts/          (Solidity smart contracts to analyze)"
echo "  ├── mcp-server/          (Express.js server with API endpoints)"
echo "  ├── reports/             (Generated analysis reports)"
echo "  ├── test/                (Hardhat test files)"
echo "  └── hardhat.config.ts    (Blockchain dev environment)"
echo ""
pause_step

# ============================================================================
# STEP 3: START SERVER
# ============================================================================
step_header "3 - START THE MCP SERVER"
echo ""
echo -e "${GREEN}The MCP Server provides REST API endpoints for analysis.${NC}"
print_command "cd /Users/ashishraha/BLOCKSAFE && node mcp-server/server.js"
echo ""
echo -e "${CYAN}Expected output:${NC}"
echo "  ✅ MCP Server running on http://localhost:3000"
echo ""
echo -e "${YELLOW}⚠️  DO NOT PRESS ENTER - Keep server running in background${NC}"
echo -e "${YELLOW}    Open a NEW terminal window/tab for the next steps${NC}"
pause_step

# ============================================================================
# STEP 4: CONTRACTS LIST
# ============================================================================
step_header "4 - FETCH LIST OF CONTRACTS"
echo ""
echo -e "${GREEN}Display the contracts that will be analyzed:${NC}"
print_command "curl http://localhost:3000/contracts"
echo ""
echo -e "${CYAN}Expected output (JSON array):${NC}"
echo '  ['
echo '    "AccessControl.sol",'
echo '    "Counter.sol",'
echo '    "CrowdFund.sol",'
echo '    "VulnerableBank.sol"'
echo '  ]'
echo ""
echo -e "${CYAN}💡 These are the 4 contracts that will be analyzed${NC}"
pause_step

# ============================================================================
# STEP 5: BATCH ANALYSIS
# ============================================================================
step_header "5 - RUN BATCH ANALYSIS"
echo ""
echo -e "${GREEN}Execute batch analysis on ALL contracts with fix application:${NC}"
print_command "curl http://localhost:3000/batch-analyze?applyFix=true"
echo ""
echo -e "${YELLOW}This command will:${NC}"
echo "  1. Scan all contracts for security vulnerabilities"
echo "  2. Identify common issues (Access Control, Reentrancy, Overflow, etc.)"
echo "  3. Apply recommended fixes automatically"
echo "  4. Generate detailed analysis report"
echo ""
echo -e "${CYAN}⏱️  This takes 10-15 seconds to complete${NC}"
echo ""
echo -e "${YELLOW}📝 Expected terminal output:${NC}"
echo "  [Contracts Analysis]"
echo "  ✓ AccessControl.sol - 1 vulnerability found"
echo "  ✓ Counter.sol - No issues"
echo "  ✓ CrowdFund.sol - 1 vulnerability found"
echo "  ✓ VulnerableBank.sol - 1 vulnerability found"
echo "  ✓ Analysis complete!"
echo ""
pause_step

# ============================================================================
# STEP 6: CHECK SERVER STATUS
# ============================================================================
step_header "6 - CHECK ANALYSIS STATUS"
echo ""
echo -e "${GREEN}Verify that the analysis is complete:${NC}"
print_command "curl http://localhost:3000/status | jq"
echo ""
echo -e "${CYAN}Expected output:${NC}"
echo '  {'
echo '    "analysis_in_progress": false,'
echo '    "report_exists": true,'
echo '    "last_analysis_time": 1695123456789,'
echo '    "server_time": 1695123456800'
echo '  }'
echo ""
echo -e "${CYAN}✓ analysis_in_progress should be FALSE${NC}"
pause_step

# ============================================================================
# STEP 7: VULNERABILITY SUMMARY
# ============================================================================
step_header "7 - VIEW VULNERABILITY SUMMARY"
echo ""
echo -e "${GREEN}Get aggregated vulnerability data:${NC}"
print_command "curl http://localhost:3000/report-aggregates | jq .mappedCounts"
echo ""
echo -e "${CYAN}Expected output:${NC}"
echo '  {'
echo '    "Access Control": 1,'
echo '    "Reentrancy": 2,'
echo '    "Arithmetic Overflow": 1'
echo '  }'
echo ""
echo -e "${YELLOW}📊 Summary:${NC}"
echo "  • Total vulnerabilities found: 4"
echo "  • Most common: Reentrancy (2 instances)"
echo "  • All vulnerabilities have been analyzed and fixed"
echo ""
pause_step

# ============================================================================
# STEP 8: OPEN WEB DASHBOARD
# ============================================================================
step_header "8 - OPEN INTERACTIVE WEB DASHBOARD"
echo ""
echo -e "${GREEN}View the beautiful HTML report in your browser:${NC}"
print_command "open http://localhost:3000"
echo ""
echo -e "${YELLOW}This will open:${NC}"
echo "  • Interactive vulnerability dashboard"
echo "  • Visual charts and graphs"
echo "  • Detailed contract analysis"
echo "  • Recommended fixes for each issue"
echo ""
echo -e "${CYAN}💡 Take a few screenshots/screen recordings of the dashboard${NC}"
pause_step

# ============================================================================
# STEP 9: VIEW REPORTS
# ============================================================================
step_header "9 - EXAMINE GENERATED REPORTS"
echo ""
echo -e "${GREEN}List all generated reports:${NC}"
print_command "ls -lh /Users/ashishraha/BLOCKSAFE/reports/"
echo ""
echo -e "${CYAN}Key report files:${NC}"
echo "  📄 report-batch.json         - Complete batch analysis results"
echo "  🌐 view.html                 - Interactive web dashboard"
echo "  📊 report-*.json             - Individual contract reports"
echo ""
pause_step

# ============================================================================
# STEP 10: DETAILED JSON REPORT
# ============================================================================
step_header "10 - VIEW DETAILED JSON REPORT"
echo ""
echo -e "${GREEN}Examine the batch report structure:${NC}"
print_command "jq '.summary' /Users/ashishraha/BLOCKSAFE/reports/report-batch.json"
echo ""
echo -e "${CYAN}This shows:${NC}"
echo "  • Timestamp of analysis"
echo "  • Total contracts analyzed"
echo "  • Total vulnerabilities found"
echo "  • Number of fixes applied"
echo ""
pause_step

# ============================================================================
# STEP 11: SINGLE CONTRACT ANALYSIS
# ============================================================================
step_header "11 - ANALYZE SINGLE CONTRACT (OPTIONAL)"
echo ""
echo -e "${GREEN}You can also analyze individual contracts:${NC}"
print_command "curl http://localhost:3000/analyze?file=AccessControl.sol"
echo ""
echo -e "${CYAN}This allows:${NC}"
echo "  • Focused analysis on one contract"
echo "  • Faster processing for targeted reviews"
echo "  • Individual fix application"
echo ""
pause_step

# ============================================================================
# STEP 12: SUMMARY
# ============================================================================
step_header "12 - DEMO COMPLETE!"
echo ""
echo -e "${GREEN}✅ You have successfully demonstrated:${NC}"
echo ""
echo "  1. ✓ Starting the MCP Server"
echo "  2. ✓ Fetching contract list via REST API"
echo "  3. ✓ Running comprehensive batch analysis"
echo "  4. ✓ Viewing vulnerability aggregates"
echo "  5. ✓ Opening interactive web dashboard"
echo "  6. ✓ Examining detailed JSON reports"
echo ""
echo -e "${YELLOW}Key Features Highlighted:${NC}"
echo "  🔍 Automated vulnerability detection"
echo "  🛠️  Automatic fix recommendation & application"
echo "  📊 Real-time analysis status tracking"
echo "  🌐 Interactive web-based reporting"
echo "  📈 Aggregated vulnerability metrics"
echo "  🚀 REST API for programmatic access"
echo ""
echo -e "${CYAN}Video Recording Tips:${NC}"
echo "  • Keep terminal zoomed in for readability"
echo "  • Pause between steps to let viewers catch up"
echo "  • Add annotations highlighting key information"
echo "  • Use cursor highlighting tools for emphasis"
echo "  • Explain what each command does before running"
echo ""
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}🎬 Happy Recording!${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
