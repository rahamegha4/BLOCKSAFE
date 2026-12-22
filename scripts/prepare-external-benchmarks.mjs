import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const currentFile = fileURLToPath(import.meta.url);
const rootDir = path.resolve(path.dirname(currentFile), '..');
const externalRoot = path.join(rootDir, 'data', 'external');
const repositories = [
  { key: 'smartbugs-curated', url: 'https://github.com/smartbugs/smartbugs-curated.git', directory: 'smartbugs-curated', sparse: ['dataset'], branch: 'main' },
  { key: 'solidifi', url: 'https://github.com/DependableSystemsLab/SolidiFI-benchmark.git', directory: 'solidifi', sparse: ['buggy_contracts'], branch: 'master' },
  { key: 'swc-registry', url: 'https://github.com/SmartContractSecurity/SWC-registry.git', directory: 'swc-registry', sparse: ['entries/docs'], branch: 'master' }
];

const SWC_TYPE = { 'SWC-101': 'arithmetic_overflow', 'SWC-104': 'unchecked_low_level_calls', 'SWC-105': 'access_control', 'SWC-107': 'reentrancy' };
const SOLIDIFI_TYPE = {
  'Re-entrancy': 'reentrancy',
  'Overflow-Underflow': 'arithmetic_overflow',
  'tx.origin': 'access_control',
  'Unchecked-Send': 'unchecked_low_level_calls',
  'Unhandled-Exceptions': 'unchecked_low_level_calls',
  TOD: 'transaction_order_dependence',
  'Timestamp-Dependency': 'time_manipulation'
};

function runGit(args, options = {}) {
  return execFileSync('git', args, { stdio: 'pipe', encoding: 'utf8', ...options });
}

function ensureRepository(repository) {
  const destination = path.join(externalRoot, repository.directory, 'source');
  if (!fs.existsSync(destination)) {
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    runGit(['clone', '--depth', '1', '--filter=blob:none', '--sparse', '--branch', repository.branch, repository.url, destination]);
    runGit(['sparse-checkout', 'set', ...repository.sparse], { cwd: destination });
  } else if (!fs.existsSync(path.join(destination, '.git'))) {
    throw new Error(`Dataset path exists but is not a Git checkout: ${destination}`);
  }
  return destination;
}

function writeRootFile(repositoryPath, repoName, fileName) {
  try {
    const contents = runGit(['show', `HEAD:${fileName}`], { cwd: repositoryPath });
    fs.writeFileSync(path.join(externalRoot, repoName, fileName), contents);
  } catch {
    // Some upstream sources can move/remove a root-level file; source and manifest remain usable.
  }
}

function safeDestination(base, relativePath) {
  const destination = path.resolve(base, relativePath);
  const relative = path.relative(base, destination);
  if (relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) throw new Error(`Unsafe dataset path: ${relativePath}`);
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  return destination;
}

function collectSmartBugs(repositoryPath) {
  const manifest = JSON.parse(runGit(['show', 'HEAD:vulnerabilities.json'], { cwd: repositoryPath }));
  const datasetRoot = path.join(repositoryPath, 'dataset');
  return manifest.flatMap((entry) => {
    const absolute = path.resolve(repositoryPath, entry.path);
    if (!absolute.startsWith(`${datasetRoot}${path.sep}`) || !fs.existsSync(absolute)) return [];
    return [{
      dataset: 'SmartBugs-Curated',
      contract: entry.name,
      path: path.relative(externalRoot, absolute),
      labels: [...new Set((entry.vulnerabilities || []).map((vulnerability) => vulnerability.category).filter(Boolean))],
      expected_vulnerable: (entry.vulnerabilities || []).length > 0,
      source_url: entry.source || 'https://github.com/smartbugs/smartbugs-curated',
      annotation_lines: [...new Set((entry.vulnerabilities || []).flatMap((vulnerability) => vulnerability.lines || []))]
    }];
  });
}

function collectSolidiFI(repositoryPath) {
  const root = path.join(repositoryPath, 'buggy_contracts');
  const records = [];
  for (const [directory, vulnerabilityType] of Object.entries(SOLIDIFI_TYPE)) {
    const categoryPath = path.join(root, directory);
    if (!fs.existsSync(categoryPath)) continue;
    for (const file of fs.readdirSync(categoryPath).filter((name) => name.endsWith('.sol')).sort()) {
      records.push({
        dataset: 'SolidiFI',
        contract: file,
        path: path.relative(externalRoot, path.join(categoryPath, file)),
        labels: [vulnerabilityType],
        expected_vulnerable: true,
        source_url: 'https://github.com/DependableSystemsLab/SolidiFI-benchmark',
        injection_log: path.relative(externalRoot, path.join(categoryPath, `BugLog_${file.match(/(\d+)/)?.[1]}.csv`))
      });
    }
  }
  return records;
}

function collectSwcExamples(repositoryPath) {
  const docsRoot = path.join(repositoryPath, 'entries', 'docs');
  const outputRoot = path.join(externalRoot, 'swc-registry', 'extracted-contracts');
  const records = [];
  for (const [swcId, vulnerabilityType] of Object.entries(SWC_TYPE)) {
    const markdownPath = path.join(docsRoot, `${swcId}.md`);
    if (!fs.existsSync(markdownPath)) continue;
    const markdown = fs.readFileSync(markdownPath, 'utf8');
    const sampleRegex = /#{2,4}\s+([^\n`]+\.sol)\s*\n\s*```(?:solidity)?\s*\n([\s\S]*?)\n```/gi;
    let match;
    let index = 0;
    while ((match = sampleRegex.exec(markdown)) !== null) {
      const sampleName = path.basename(match[1].trim());
      const code = `${match[2].trim()}\n`;
      if (!/\bcontract\s+[A-Za-z_$][\w$]*/.test(code)) continue;
      index += 1;
      const extractedName = `${swcId}-${String(index).padStart(3, '0')}-${sampleName}`;
      const destination = safeDestination(outputRoot, extractedName);
      fs.writeFileSync(destination, code);
      const fixed = /[_-]fixed\.sol$/i.test(sampleName);
      records.push({
        dataset: 'SWC Registry',
        contract: extractedName,
        path: path.relative(externalRoot, destination),
        labels: fixed ? [] : [vulnerabilityType],
        expected_vulnerable: !fixed,
        source_url: `https://github.com/SmartContractSecurity/SWC-registry/blob/master/entries/docs/${swcId}.md`,
        swc_id: swcId,
        sample_name: sampleName,
        annotation_lines: []
      });
    }
  }
  return records;
}

function main() {
  fs.mkdirSync(externalRoot, { recursive: true });
  const paths = Object.fromEntries(repositories.map((repository) => [repository.key, ensureRepository(repository)]));
  for (const repository of repositories) {
    writeRootFile(paths[repository.key], repository.directory, 'LICENSE');
    writeRootFile(paths[repository.key], repository.directory, 'README.md');
  }

  const records = [
    ...collectSmartBugs(paths['smartbugs-curated']),
    ...collectSolidiFI(paths.solidifi),
    ...collectSwcExamples(paths['swc-registry'])
  ];
  const revisions = Object.fromEntries(repositories.map((repository) => [
    repository.key,
    runGit(['rev-parse', 'HEAD'], { cwd: paths[repository.key] }).trim()
  ]));
  const payload = {
    generated_at: new Date().toISOString(),
    source_revisions: revisions,
    datasets: [
      { name: 'SmartBugs-Curated', repository: 'https://github.com/smartbugs/smartbugs-curated', license: 'See data/external/smartbugs-curated/LICENSE and per-contract source notices; upstream retains original contract licenses.', annotation_source: 'upstream vulnerabilities.json' },
      { name: 'SolidiFI', repository: 'https://github.com/DependableSystemsLab/SolidiFI-benchmark', license: 'See data/external/solidifi/LICENSE.', annotation_source: 'upstream category folders and corresponding BugLog files' },
      { name: 'SWC Registry', repository: 'https://github.com/SmartContractSecurity/SWC-registry', license: 'MIT; see data/external/swc-registry/LICENSE. Upstream notes the registry is no longer actively maintained.', annotation_source: 'upstream SWC documentation sample sections; `_fixed.sol` samples are controls where present' }
    ],
    total_contracts: records.length,
    counts_by_dataset: Object.fromEntries([...new Set(records.map((record) => record.dataset))].map((dataset) => [dataset, records.filter((record) => record.dataset === dataset).length])),
    records
  };
  fs.writeFileSync(path.join(externalRoot, 'manifest.json'), JSON.stringify(payload, null, 2));
  console.log(JSON.stringify({ manifest: 'data/external/manifest.json', total_contracts: payload.total_contracts, counts_by_dataset: payload.counts_by_dataset }, null, 2));
}

main();
