# Smart Contract Analysis Commands

## 🎯 Quick Start

### **Option 1: Terminal - Single Contract**
```bash
node .agents/skills/analyzer.js contracts/OverflowToken.sol
```

### **Option 2: Terminal - All Contracts at Once** ⭐
```bash
node .agents/skills/batch-analyzer.js
```

### **Option 3: Browser UI**
Open `reports/view.html` in a browser
- Click **"🚀 Analyze Single"** to test one contract
- Click **"📊 Analyze All"** to test all contracts at once

---

## 📊 Analysis Modes

### **Single Contract Mode**
```bash
node .agents/skills/analyzer.js contracts/CrowdFund.sol
```

**What it does:**
- Analyzes ONE contract
- Generates report.json with single contract data
- Updates UI to show only that contract's vulnerabilities

**Terminal Output:**
```
🔍 Selected contract: /path/to/contracts/CrowdFund.sol
✅ Detected Issues: [ 'Reentrancy vulnerability' ]
✅ Analysis complete ✅
```

---

### **Batch Mode** (Analyze All)
```bash
node .agents/skills/batch-analyzer.js
```

**What it does:**
- Analyzes ALL contracts (5 total)
- Generates combined report.json
- Summary statistics included

**Terminal Output:**
```
🔍 Found 5 contracts to analyze...
⏳ Analyzing AccessControl.sol...
✅ AccessControl.sol analyzed
⏳ Analyzing Counter.sol...
✅ Counter.sol analyzed
[... 3 more contracts ...]

==================================================
✅ BATCH ANALYSIS COMPLETE ✅
==================================================
📊 Summary:
  • Total Contracts: 5
  • Total Vulnerabilities: 4
  • 🔴 Critical: 2
  • 🟠 High: 1
  • 🔵 Medium: 1
==================================================
```

---

## 🖥️ Browser UI Guide

### **Starting Analysis**

**After page load:**
```
1. Select a contract from dropdown (e.g., "OverflowToken")
2. Click "🚀 Analyze Single" 
   OR
3. Click "📊 Analyze All"
```

### **Single Mode (After Analyze Single)**
- Shows contract selector at top
- Displays only selected contract's vulnerabilities
- Switch contracts anytime from dropdown
- Each selection runs fresh analysis

### **Batch Mode (After Analyze All)**
- Shows contract selector + filter tabs
- Tab 1: "📊 All Contracts" - Summary view
- Tabs 2-6: Individual contract reports
- Click any tab to switch views instantly

---

## ⚠️ Troubleshooting

### **Issue: "⚠️ Report generation issue. Try running single analysis again."**

**Causes:**
- Just ran batch analysis, then clicked single
- Analysis still running (takes 5-10 seconds)
- Test execution timed out

**Solutions:**
1. **Wait longer** - Analysis can take 5-10 seconds
2. **Refresh page** - Click 🔄 Refresh button in error message
3. **Check console** - Press F12 to see detailed logs
4. **Run terminal command** - `node .agents/skills/analyzer.js contracts/ContractName.sol`

### **Issue: "⚠️ Report mismatch: Expected X, got Y"**

**Causes:**
- Old report still cached
- Wrong contract analyzed

**Solution:**
- Click 🔄 Refresh button to reload report
- Or refresh entire page (Cmd+R / Ctrl+R)

---

## 📁 Report Structure

### **Single Mode Report**
```json
{
  "timestamp": "2026-06-22T17:00:00.000Z",
  "analyzed_file": "CrowdFund.sol",
  "vulnerabilities": [
    {
      "type": "Reentrancy vulnerability",
      "severity": "Critical",
      "category": "State Management",
      ...
    }
  ],
  "attack_inference": "Reentrancy vulnerability Possible",
  "proof": [...]
}
```

### **Batch Mode Report**
```json
{
  "timestamp": "2026-06-22T17:00:00.000Z",
  "batch_mode": true,
  "total_contracts": 5,
  "summary": {
    "total_vulnerabilities": 4,
    "critical_count": 2,
    "high_count": 1,
    "medium_count": 1
  },
  "contracts": [
    { "contractFile": "AccessControl.sol", ... },
    { "contractFile": "Counter.sol", ... },
    ...
  ]
}
```

---

## 📝 Contracts Analyzed

| Contract | Vulnerability | Severity |
|----------|---|---|
| **AccessControl.sol** | Access control issue | 🟠 High |
| **Counter.sol** | None | ✅ Safe |
| **CrowdFund.sol** | Reentrancy vulnerability | 🔴 Critical |
| **OverflowToken.sol** | Arithmetic overflow | 🔵 Medium |
| **VulnerableBank.sol** | Reentrancy vulnerability | 🔴 Critical |

---

## 🔄 Switching Between Modes

| From | To | Action |
|------|------|--------|
| Batch | Single | Click "🚀 Analyze Single" (wait 5-10 sec) |
| Single | Batch | Click "📊 Analyze All" (wait 15-20 sec) |
| Any | Any | Refresh page (Cmd+R / Ctrl+R) |

---

## ✅ Expected Results by Contract

### **OverflowToken.sol**
- **Vulnerability:** Arithmetic overflow
- **Severity:** Medium
- **Fix:** Use Solidity ^0.8.x

### **VulnerableBank.sol**  
- **Vulnerability:** Reentrancy vulnerability
- **Severity:** Critical
- **Fix:** Use checks-effects-interactions pattern

### **CrowdFund.sol**
- **Vulnerability:** Reentrancy vulnerability
- **Severity:** Critical
- **Fix:** Use checks-effects-interactions pattern

### **AccessControl.sol**
- **Vulnerability:** Access control issue
- **Severity:** High
- **Fix:** Add `require(msg.sender == owner)`

### **Counter.sol**
- **Status:** No vulnerabilities found ✅

---

## 🎯 Pro Tips

1. **Batch analysis first** - Get overall picture with "📊 Analyze All"
2. **Then drill down** - Use tabs to inspect individual contracts
3. **Terminal for scripting** - Use batch command in CI/CD pipelines
4. **Browser for exploration** - Use UI for detailed vulnerability review
5. **Check console logs** - F12 → Console tab shows detailed retry logic

---

## 📊 Performance Notes

- **Single analysis:** ~2-5 seconds
- **Batch analysis:** ~15-20 seconds (5 contracts)
- **UI load:** Instant once report generated
- **Tab switching:** Instant (no re-analysis needed)

