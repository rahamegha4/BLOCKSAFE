import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const currentFile = fileURLToPath(import.meta.url);
const rootDir = path.resolve(path.dirname(currentFile), '..');
const externalRoot = path.join(rootDir, 'data', 'external');
const seed = 'blocksafe-slither-subset-v1';
const limit = 30;

function slitherType(detectorName) {
  const name = String(detectorName || '').toLowerCase();
  if (name.includes('reentr')) return 'reentrancy';
  if (name.includes('arbitrary') || name.includes('tx-origin') || name.includes('access')) return 'access_control';
  if (name.includes('integer') || name.includes('overflow') || name.includes('underflow')) return 'arithmetic_overflow';
  return null;
}

function compilerVersionForSource(source) {
  const pragma = String(source.match(/pragma\s+solidity[^;]+;/i)?.[0] || '').toLowerCase();
  const exact = pragma.match(/(?:^|\s)(0\.4\.\d+|0\.5\.\d+)(?=\s*;)/);
  if (exact) return exact[1];
  if (pragma.includes('0.5.') || pragma.includes('<0.6') || pragma.includes('^0.5')) return '0.5.17';
  if (pragma.includes('0.4.') || pragma.includes('<0.5')) {
    if (pragma.includes('0.4.21')) return '0.4.21';
    if (pragma.includes('0.4.24')) return '0.4.24';
    if (pragma.includes('0.4.25')) return '0.4.25';
    return '0.4.26';
  }
  return '0.5.17';
}

function main() {
  const manifest = JSON.parse(fs.readFileSync(path.join(externalRoot, 'manifest.json'), 'utf8'));
  const sample = (manifest.records || []).map((record, index) => ({
    record,
    hash: createHash('sha256').update(`${seed}:${record.dataset}:${record.contract}:${index}`).digest('hex')
  })).sort((a, b) => a.hash.localeCompare(b.hash)).slice(0, limit).map((item) => item.record);

  const results = [];
  for (const record of sample) {
    const sourcePath = path.resolve(externalRoot, record.path);
    const relative = path.relative(externalRoot, sourcePath);
    if (relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative) || !fs.existsSync(sourcePath)) {
      results.push({ dataset: record.dataset, contract: record.contract, status: 'missing_source' });
      continue;
    }
    let compiler = 'unknown';
    try {
      const source = fs.readFileSync(sourcePath, 'utf8');
      compiler = compilerVersionForSource(source);
      execFileSync('solc-select', ['use', compiler], { cwd: rootDir, stdio: 'ignore', env: { ...process.env, PATH: `${path.join(process.env.HOME, '.local', 'bin')}:${process.env.PATH || ''}` } });
      const stdout = execFileSync('slither', [sourcePath, '--json', '-'], {
        cwd: rootDir,
        encoding: 'utf8',
        timeout: 120000,
        maxBuffer: 20 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: slitherEnv
      });
      const parsed = JSON.parse(stdout);
      const detectors = Array.isArray(parsed?.results?.detectors) ? parsed.results.detectors : [];
      const types = [...new Set(detectors.map((detector) => slitherType(detector.check)).filter(Boolean))];
      results.push({ dataset: record.dataset, contract: record.contract, compiler, status: 'completed', detected_types: types, detector_count: detectors.length });
    } catch (error) {
      const stdout = error.stdout ? String(error.stdout) : '';
      let parsed = null;
      try { parsed = stdout ? JSON.parse(stdout) : null; } catch {}
      const detectors = Array.isArray(parsed?.results?.detectors) ? parsed.results.detectors : [];
      results.push({
        dataset: record.dataset,
        contract: record.contract,
        compiler,
        status: detectors.length ? 'completed_with_compile_or_tool_warning' : 'failed',
        detected_types: [...new Set(detectors.map((detector) => slitherType(detector.check)).filter(Boolean))],
        detector_count: detectors.length,
        error: (error.stderr ? String(error.stderr) : error.message).slice(0, 500)
      });
    }
  }

  const payload = {
    generated_at: new Date().toISOString(),
    fixed_seed: seed,
    target_contracts: limit,
    completed_contracts: results.filter((item) => item.status === 'completed').length,
    failed_or_unanalyzable_contracts: results.filter((item) => item.status !== 'completed').length,
    results
  };
  const output = path.join(rootDir, 'reports', 'slither-external-subset.json');
  fs.writeFileSync(output, JSON.stringify(payload, null, 2));
  console.log(JSON.stringify({ output: 'reports/slither-external-subset.json', target_contracts: limit, completed: payload.completed_contracts, failed: payload.failed_or_unanalyzable_contracts }, null, 2));
}

main();
