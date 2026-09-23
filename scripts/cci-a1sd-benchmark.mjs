import fs from 'node:fs';
import path from 'node:path';

function parseCsv(filePath) {
  const text = fs.readFileSync(filePath, 'utf8');
  const lines = text.trim().split('\n');
  const headers = lines[0].split(',').map(h => h.trim().replace(/\r/g, ''));

  return lines.slice(1).filter(Boolean).map(line => {
    const values = line.split(',');
    const row = {};
    headers.forEach((header, idx) => {
      row[header] = (values[idx] || '').trim();
    });
    return row;
  });
}

function summarizeDataset(filePath) {
  const rows = parseCsv(filePath);
  const counts = { normal: 0, dos: 0, covert: 0 };
  const attackWindows = [];

  let currentWindow = [];
  let currentType = null;

  for (const row of rows) {
    const label = (row.label || '').toLowerCase().replace(/\s+/g, '');
    if (!label) continue;

    if (counts[label] !== undefined) {
      counts[label] += 1;
    }

    if (label === 'normal') {
      if (currentType && currentWindow.length >= 2) {
        attackWindows.push({ type: currentType, count: currentWindow.length, start: currentWindow[0].timestamp, end: currentWindow[currentWindow.length - 1].timestamp });
      }
      currentWindow = [];
      currentType = null;
      continue;
    }

    if (label === 'dos' || label === 'covert') {
      if (currentType && currentType !== label) {
        if (currentWindow.length >= 2) {
          attackWindows.push({ type: currentType, count: currentWindow.length, start: currentWindow[0].timestamp, end: currentWindow[currentWindow.length - 1].timestamp });
        }
        currentWindow = [];
      }
      currentType = label;
      currentWindow.push(row);
    }
  }

  if (currentType && currentWindow.length >= 2) {
    attackWindows.push({ type: currentType, count: currentWindow.length, start: currentWindow[0].timestamp, end: currentWindow[currentWindow.length - 1].timestamp });
  }

  const payloadValues = rows.map(r => Number(r.payload_size || 0)).filter(n => !Number.isNaN(n));
  const latencyValues = rows.map(r => Number(r.response_latency || 0)).filter(n => !Number.isNaN(n));

  const avgPayload = payloadValues.reduce((s, v) => s + v, 0) / Math.max(payloadValues.length, 1);
  const avgLatency = latencyValues.reduce((s, v) => s + v, 0) / Math.max(latencyValues.length, 1);

  const riskScore = Math.round(
    (counts.dos * 2.5 + counts.covert * 2.2 + attackWindows.length * 12 + avgLatency / 5)
  );

  return {
    file: path.basename(filePath),
    totalMessages: rows.length,
    counts,
    attackTypes: [...new Set(attackWindows.map(w => w.type))],
    attackWindows,
    summary: {
      avgPayload,
      avgLatency,
      riskScore,
      status: riskScore > 80 ? 'High risk' : riskScore > 40 ? 'Elevated risk' : 'Baseline'
    }
  };
}

export default summarizeDataset;

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const target = process.argv[2] || path.resolve('data/cci-a1sd-sample.csv');
  console.log(JSON.stringify(summarizeDataset(target), null, 2));
}

function fileURLToPath(url) {
  return new URL(url).pathname;
}
