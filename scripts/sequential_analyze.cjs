#!/usr/bin/env node
const axios = require('axios');
const fs = require('fs');
const path = require('path');

const SERVER = 'http://localhost:3000';
const REPORT = path.join(process.cwd(), 'reports', 'report.json');

async function sleep(ms){ return new Promise(r=>setTimeout(r,ms)); }

async function getContracts(){
  const res = await axios.get(`${SERVER}/contracts`);
  return res.data;
}

async function pollStatus(timeout = 60000){
  const start = Date.now();
  while(Date.now() - start < timeout){
    try{
      const r = await axios.get(`${SERVER}/status`);
      const s = r.data;
      if(!s.analysis_in_progress && s.report_exists) return true;
    }catch(e){}
    await sleep(1000);
  }
  throw new Error('Timeout waiting for report');
}

async function analyzeContract(file, applyFix=false){
  console.log(`${applyFix? 'Applying patch & re-analyzing' : 'Analyzing'}: ${file}`);
  try{
    await axios.get(`${SERVER}/analyze`, { params: { file: `contracts/${file}`, applyFix: applyFix ? 'true' : 'false' }, timeout: 30000 });
  }catch(e){
    // ignore - endpoint may return before work is done
  }
  await pollStatus(120000);
}

async function main(){
  if(!fs.existsSync(path.join(process.cwd(),'reports'))){ fs.mkdirSync(path.join(process.cwd(),'reports')); }

  const contracts = await getContracts();
  console.log('Found contracts:', contracts.join(', '));

  for(const c of contracts){
    try{
      // analyze pre-patch
      await analyzeContract(c, false);
      const before = `reports/report-${c.replace(/\.sol$/,'')}-before.json`;
      if(fs.existsSync(REPORT)) fs.copyFileSync(REPORT, path.join(process.cwd(), before));

      // apply patch and re-analyze
      await analyzeContract(c, true);
      const after = `reports/report-${c.replace(/\.sol$/,'')}-after.json`;
      if(fs.existsSync(REPORT)) fs.copyFileSync(REPORT, path.join(process.cwd(), after));

      console.log(`Saved reports for ${c}:`, before, after);
    }catch(e){
      console.error('Error for', c, e.message);
    }
  }

  console.log('Done. Reports saved in reports/');
}

main().catch(e=>{ console.error(e); process.exit(1); });
