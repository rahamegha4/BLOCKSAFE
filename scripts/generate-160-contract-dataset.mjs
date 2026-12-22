import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const contractsDir = path.join(repoRoot, 'contracts');
const csvPath = path.join(repoRoot, 'data', 'smart-contract-vulnerability-benchmark.csv');

const seedRows = fs.readFileSync(csvPath, 'utf8').trim().split(/\r?\n/);
const originalSeedRows = seedRows.slice(0, 25);

function reentrancyContract(name, safe, index) {
  const identifier = name.replace(/[^A-Za-z0-9_$]/g, '_');
  const resetBefore = safe ? `        balances[msg.sender] = 0;\n` : '';
  const externalCall = `        (bool success, ) = msg.sender.call{value: amount}("");\n        require(success, "Transfer failed");\n`;
  const resetAfter = safe ? '' : `        balances[msg.sender] = 0;\n`;
  const guard = safe ? `    bool private locked;\n    modifier nonReentrant() {\n        require(!locked, "Reentrant call");\n        locked = true;\n        _;\n        locked = false;\n    }\n\n` : '';
  const modifier = safe ? ' nonReentrant' : '';

  return `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract ${identifier} {
${guard}    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() public${modifier} {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "No balance");
${resetBefore}${externalCall}${resetAfter}    }

    function variantId() public pure returns (uint256) {
        return ${index};
    }
}
`;
}

function accessContract(name, safe, index) {
  const identifier = name.replace(/[^A-Za-z0-9_$]/g, '_');
  const authorization = safe
    ? `        require(msg.sender == owner, "Not authorized");\n`
    : '';
  return `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract ${identifier} {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {}

    function withdraw() public {
${authorization}        uint256 amount = address(this).balance;
        (bool success, ) = payable(msg.sender).call{value: amount}("");
        require(success, "Withdraw failed");
    }

    function variantId() public pure returns (uint256) {
        return ${index};
    }
}
`;
}

function overflowContract(name, safe, index) {
  const identifier = name.replace(/[^A-Za-z0-9_$]/g, '_');
  const integerType = safe ? 'uint256' : 'uint8';
  return `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract ${identifier} {
    ${integerType} public counter;

    function increase(${integerType} amount) public {
        counter += amount;
    }

    function unsafeAdd(${integerType} a, ${integerType} b) public pure returns (${integerType}) {
        return a + b;
    }

    function variantId() public pure returns (uint256) {
        return ${index};
    }
}
`;
}

const augmentedRows = [];
let id = 25;

for (let i = 1; i <= 34; i++, id++) {
  const name = `AugmentedReentrancy-${String(i).padStart(3, '0')}`;
  fs.writeFileSync(path.join(contractsDir, `${name}.sol`), reentrancyContract(name, false, i));
  augmentedRows.push(`C${String(id).padStart(3, '0')},${name},Vulnerable,Reentrancy`);
}

for (let i = 1; i <= 34; i++, id++) {
  const name = `AugmentedAccessControl-${String(i).padStart(3, '0')}`;
  fs.writeFileSync(path.join(contractsDir, `${name}.sol`), accessContract(name, false, i));
  augmentedRows.push(`C${String(id).padStart(3, '0')},${name},Vulnerable,Access Control`);
}

for (let i = 1; i <= 33; i++, id++) {
  const name = `AugmentedOverflow-${String(i).padStart(3, '0')}`;
  fs.writeFileSync(path.join(contractsDir, `${name}.sol`), overflowContract(name, false, i));
  augmentedRows.push(`C${String(id).padStart(3, '0')},${name},Vulnerable,Arithmetic Overflow`);
}

for (let i = 1; i <= 12; i++, id++) {
  const name = `AugmentedSafeReentrancy-${String(i).padStart(3, '0')}`;
  fs.writeFileSync(path.join(contractsDir, `${name}.sol`), reentrancyContract(name, true, i));
  augmentedRows.push(`C${String(id).padStart(3, '0')},${name},Safe,None`);
}

for (let i = 1; i <= 12; i++, id++) {
  const name = `AugmentedSafeAccess-${String(i).padStart(3, '0')}`;
  fs.writeFileSync(path.join(contractsDir, `${name}.sol`), accessContract(name, true, i));
  augmentedRows.push(`C${String(id).padStart(3, '0')},${name},Safe,None`);
}

for (let i = 1; i <= 11; i++, id++) {
  const name = `AugmentedSafeOverflow-${String(i).padStart(3, '0')}`;
  fs.writeFileSync(path.join(contractsDir, `${name}.sol`), overflowContract(name, true, i));
  augmentedRows.push(`C${String(id).padStart(3, '0')},${name},Safe,None`);
}

const header = 'ID,Contract,Ground truth,Vulnerability';
fs.writeFileSync(csvPath, [header, ...originalSeedRows.slice(1), ...augmentedRows].join('\n') + '\n');

console.log(JSON.stringify({
  total: 160,
  vulnerable: 120,
  safe: 40,
  generated_contracts: 136,
  csv: 'data/smart-contract-vulnerability-benchmark.csv'
}, null, 2));
