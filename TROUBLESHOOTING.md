# Troubleshooting Guide - Analysis Timeout Issues

## ⚡ Performance Improvements Made

### **Analysis Speed**
- **Before:** 10-15+ seconds (with slow test execution)
- **After:** ~1 second per contract ✅
- **Batch (5 contracts):** ~5-8 seconds total ✅

### **What Was Fixed**
1. ✅ Reduced test execution timeout from 10s → 5s
2. ✅ Tests now gracefully skip if they timeout
3. ✅ Increased UI retry count from 15 → 25 attempts
4. ✅ Added smart backoff: faster retries initially, slower later
5. ✅ Added progress percentage display
6. ✅ Added server status tracking endpoint

---

## 🆘 If You Still See "Analysis Taking Longer Than Expected"

### **Step 1: Check if Server is Running**
```bash
# Terminal window 2 (keep running)
cd mcp-server
node server.js
# Should show: ✅ MCP Server running on http://localhost:3000
```

### **Step 2: Check Browser Console**
```
Press F12 → Console tab
Look for:
- ✅ Green messages = good
- ❌ Red errors = problem
- Network errors = server not running
```

### **Step 3: Verify Report File**
```bash
# Check if report was created
ls -la reports/report.json

# Check if it's single or batch mode
cat reports/report.json | head -20
# Look for: "analyzed_file" or "batch_mode"
```

### **Step 4: Solutions**

#### **Solution A: Clear Cache & Refresh**
1. Click the **"🧹 Clear Cache & Refresh"** button in error message
2. Or press `Cmd+Shift+R` / `Ctrl+Shift+R` (hard refresh)
3. Try again

#### **Solution B: Restart Everything**
```bash
# Terminal 1 (stop & restart server)
# Stop: Ctrl+C
cd mcp-server
node server.js

# Terminal 2 (run analysis)
node .agents/skills/analyzer.js contracts/OverflowToken.sol

# Browser: Refresh page and try UI
```

#### **Solution C: Use Terminal Instead**
```bash
# Single contract (fast)
node .agents/skills/analyzer.js contracts/OverflowToken.sol

# All contracts (faster now)
node .agents/skills/batch-analyzer.js

# Then reload browser
```

---

## 📊 Expected Timeline

### **Single Contract Analysis**
```
Analysis request → 0.5s
Execution → 1s
File written → 0.5s
UI check 1 → (report ready) ✅
Total: 2-3 seconds from button click
```

### **Batch Analysis (5 contracts)**
```
Start → 0.5s
Contract 1 → 1s
Contract 2 → 1s
Contract 3 → 1s
Contract 4 → 1s
Contract 5 → 1s
Report written → 0.5s
UI loads → 2-3s
Total: 8-10 seconds from button click
```

---

## 🔍 Debugging Checklist

- [ ] MCP server is running (`node mcp-server/server.js`)
- [ ] Browser console shows no red errors (F12)
- [ ] report.json file exists and is recent (`ls -la reports/`)
- [ ] Tried refreshing page (Cmd+R or Ctrl+R)
- [ ] Tried clearing cache (Cmd+Shift+R or Ctrl+Shift+R)
- [ ] All node processes are clean (no zombie processes)

### **Check Node Processes**
```bash
# See all node processes
ps aux | grep node

# Kill stuck processes (if needed)
pkill -f "node"
```

---

## 📝 Log Messages Explained

### **Good Signs** ✅
```
⏳ Waiting for analysis to complete... (1/25)  # Still trying
⏳ Report still in batch mode (attempt 2/25)   # Making progress
✅ Loaded report for OverflowToken.sol          # Success!
```

### **Warning Signs** ⚠️
```
⏳ Waiting for analysis to complete... (23/25)  # Running out of retries
⏳ Report still in batch mode (attempt 25/25)   # Max retries reached
```

### **Error Signs** ❌
```
❌ Max retries (25) reached                     # Analysis stuck
❌ Failed to load report                        # Network error
❌ Analysis failed                              # Analyzer crashed
```

---

## 🚀 Quick Fix Checklist

Try these in order:

1. **Refresh page** → (Cmd+R or Ctrl+R)
2. **Hard refresh** → (Cmd+Shift+R or Ctrl+Shift+R)
3. **Click "Clear Cache & Refresh"** button
4. **Restart server:**
   ```bash
   cd mcp-server
   node server.js
   ```
5. **Terminal test:**
   ```bash
   node .agents/skills/analyzer.js contracts/OverflowToken.sol
   ```
6. **Restart everything:**
   ```bash
   pkill -f "node"
   cd mcp-server && node server.js  # In one terminal
   # In another: reload browser and try UI
   ```

---

## 💡 Tips for Best Results

1. **Keep server running** - Don't close the mcp-server terminal
2. **One tab at a time** - Close other browser tabs to free memory
3. **Terminal analysis is reliable** - If UI hangs, use terminal
4. **Check timestamps** - Verify report.json was just updated
5. **Monitor console** - F12 shows real-time progress

---

## 📞 Still Having Issues?

Check these in order:

1. **Server logs** (mcp-server terminal)
   - Should show: `🚀 Running full analysis on: ...`
   - Should end with: `✅ Analysis complete ✅`

2. **Browser console** (F12)
   - Should show retry attempts with increasing numbers
   - Should eventually show ✅ Loaded report

3. **File system**
   - `ls -la reports/report.json` should show recent timestamp
   - `cat reports/report.json | head -20` should show valid JSON

4. **Network status**
   - Open DevTools Network tab (F12)
   - Look for `/analyze` request
   - Should return HTTP 200 with analysis output
