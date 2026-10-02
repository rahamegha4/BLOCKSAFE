#!/bin/bash

# BLOCKSAFE Demo Script
# This script demonstrates the key features of the framework

set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_URL="http://localhost:3000"
REPORTS_DIR="$PROJECT_ROOT/reports"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${BLUE}🔐 BLOCKSAFE Framework Demo${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"

# Check if server is already running
echo -e "${YELLOW}[1/5]${NC} Checking server status..."
if curl -s "$SERVER_URL/status" > /dev/null 2>&1; then
    echo -e "${GREEN}✓ Server is already running${NC}\n"
else
    echo -e "${YELLOW}Starting MCP Server...${NC}"
    cd "$PROJECT_ROOT"
    node mcp-server/server.js > /tmp/mcp-server.log 2>&1 &
    SERVER_PID=$!
    echo "Server PID: $SERVER_PID"
    
    # Wait for server to be ready
    echo -e "${YELLOW}Waiting for server to start...${NC}"
    for i in {1..30}; do
        if curl -s "$SERVER_URL/status" > /dev/null 2>&1; then
            echo -e "${GREEN}✓ Server is ready!${NC}\n"
            break
        fi
        sleep 1
        echo -n "."
    done
fi

# Step 1: Show available contracts
echo -e "${YELLOW}[2/5]${NC} Fetching available contracts..."
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
CONTRACTS=$(curl -s "$SERVER_URL/contracts")
echo "📋 Contracts to analyze:"
echo "$CONTRACTS" | jq -r '.[]' | sed 's/^/   - /'
echo ""

# Step 2: Run batch analysis
echo -e "${YELLOW}[3/5]${NC} Running batch analysis on all contracts..."
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo "⏳ This may take a moment..."

BATCH_START=$(date +%s)
curl -s "$SERVER_URL/batch-analyze?applyFix=true" > /tmp/batch-output.txt
BATCH_END=$(date +%s)
BATCH_DURATION=$((BATCH_END - BATCH_START))

echo -e "${GREEN}✓ Batch analysis complete!${NC}"
echo "  Duration: ${BATCH_DURATION}s"
echo ""

# Step 3: Show report aggregates
echo -e "${YELLOW}[4/5]${NC} Fetching report aggregates..."
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
AGGREGATES=$(curl -s "$SERVER_URL/report-aggregates")
echo "📊 Vulnerability Summary:"
echo "$AGGREGATES" | jq -r '.mappedCounts | to_entries[] | "   \(.key): \(.value)"'
echo ""

# Step 4: Show report details
echo -e "${YELLOW}[5/5]${NC} Report files generated:"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
if [ -f "$REPORTS_DIR/report-batch.json" ]; then
    REPORT_SIZE=$(du -h "$REPORTS_DIR/report-batch.json" | cut -f1)
    echo "📄 report-batch.json ($REPORT_SIZE)"
    
    # Show summary from report
    SUMMARY=$(jq -r '.summary | "   Total Contracts: \(.total_contracts) | Vulnerabilities: \(.total_vulnerabilities) | Fixed: \(.total_fixed)"' "$REPORTS_DIR/report-batch.json" 2>/dev/null || echo "   (Could not parse summary)")
    echo "$SUMMARY"
fi

if [ -f "$REPORTS_DIR/view.html" ]; then
    echo "🌐 view.html (Interactive HTML Report)"
fi

echo ""
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}✅ Demo Complete!${NC}"
echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"

echo "📍 Next Steps:"
echo "   • View interactive report: open $SERVER_URL"
echo "   • View JSON report: cat $REPORTS_DIR/report-batch.json"
echo "   • Check specific contract: curl \"$SERVER_URL/analyze?file=AccessControl.sol\""
echo ""

# Cleanup
if [ ! -z "$SERVER_PID" ] && kill -0 $SERVER_PID 2>/dev/null; then
    read -p "Stop the server? (y/n) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        kill $SERVER_PID
        echo -e "${GREEN}✓ Server stopped${NC}"
    else
        echo -e "${YELLOW}Server still running on $SERVER_URL${NC}"
    fi
fi
