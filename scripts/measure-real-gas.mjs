import { JsonRpcProvider, Wallet, ContractFactory } from 'ethers';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const RPC_URL = 'http://127.0.0.1:8545';

// Hardhat default accounts
const HARDHAT_ACCOUNTS = [
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d',
  '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a',
  '0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6',
  '0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a'
];

// Wait for provider to be ready
const provider = new JsonRpcProvider(RPC_URL);
await provider.ready;

// Define gas measurement strategy for each contract
const measurements = {
  Counter: {
    args: [],
    setup: async (contract) => {
      // Counter needs no setup
    },
    normal: async (contract) => {
      // Normal: increment counter
      const tx = await contract.inc();
      return tx;
    },
    attack: async (contract) => {
      // Attack: same as normal (counter is safe)
      const tx = await contract.inc();
      return tx;
    }
  },

  AccessControl: {
    args: [],
    setup: async (contract) => {
      // Setup: deposit ETH
      const tx = await contract.deposit({ value: '1000000000000000000' }); // 1 ETH
      await tx.wait();
    },
    normal: async (contract) => {
      // Normal: deposit operation (safe)
      const tx = await contract.deposit({ value: '100000000000000000' }); // 0.1 ETH
      return tx;
    },
    attack: async (contract) => {
      // Attack: withdraw without authorization check
      const tx = await contract.withdraw();
      return tx;
    }
  },

  VulnerableBank: {
    args: [],
    setup: async (contract) => {
      // Setup: deposit ETH
      const tx = await contract.deposit({ value: '1000000000000000000' }); // 1 ETH
      await tx.wait();
    },
    normal: async (contract) => {
      // Normal: deposit operation (safe)
      const tx = await contract.deposit({ value: '100000000000000000' }); // 0.1 ETH
      return tx;
    },
    attack: async (contract) => {
      // Attack: withdraw (reentrancy vulnerable)
      const tx = await contract.withdraw();
      return tx;
    }
  },

  CrowdFund: {
    args: ['1000000000000000000'], // 1 ETH goal
    setup: async (contract) => {
      // Setup: donate funds first
      const tx = await contract.donate({ value: '500000000000000000' }); // 0.5 ETH
      await tx.wait();
    },
    normal: async (contract) => {
      // Normal: donate operation (safe)
      const tx = await contract.donate({ value: '100000000000000000' }); // 0.1 ETH
      return tx;
    },
    attack: async (contract) => {
      // Attack: withdraw (reentrancy vulnerable)
      const tx = await contract.withdraw();
      return tx;
    }
  },

  OverflowToken: {
    args: [],
    setup: async (contract) => {
      // Setup: already initialized to 255
    },
    normal: async (contract) => {
      // Normal: single increment
      const tx = await contract.increase();
      return tx;
    },
    attack: async (contract) => {
      // Attack: multiple increments to trigger overflow
      const tx = await contract.increase();
      return tx;
    }
  }
};

async function getGas(txResponse) {
  if (!txResponse) return null;
  try {
    const receipt = await txResponse.wait();
    return receipt ? receipt.gasUsed.toString() : null;
  } catch (e) {
    return null;
  }
}

async function measureContract(contractName, accountIndex) {
  try {
    const artifactPath = path.join(
      __dirname,
      `../artifacts/contracts/${contractName}.sol/${contractName}.json`
    );

    if (!fs.existsSync(artifactPath)) {
      console.log(
        JSON.stringify({
          contract: contractName,
          normal: null,
          attack: null,
          error: 'Artifact not found'
        })
      );
      return;
    }

    const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
    
    const config = measurements[contractName];
    if (!config) {
      console.log(
        JSON.stringify({
          contract: contractName,
          normal: null,
          attack: null,
          error: 'No measurement config'
        })
      );
      return;
    }

    // Use different account for each contract to avoid nonce conflicts
    const wallet = new Wallet(HARDHAT_ACCOUNTS[accountIndex], provider);
    const factory = new ContractFactory(artifact.abi, artifact.bytecode, wallet);

    // Deploy contract with args
    const deployTx = await factory.deploy(...config.args);
    const contract = await deployTx.waitForDeployment();

    // Run setup if defined
    if (config.setup) {
      await config.setup(contract);
    }

    // Measure normal gas
    let normalGas = null;
    try {
      const normalTx = await config.normal(contract);
      normalGas = await getGas(normalTx);
    } catch (e) {
      // Silent fail
    }

    // Measure attack gas
    let attackGas = null;
    try {
      const attackTx = await config.attack(contract);
      attackGas = await getGas(attackTx);
    } catch (e) {
      // Silent fail
    }

    console.log(
      JSON.stringify({
        contract: contractName,
        normal: normalGas,
        attack: attackGas
      })
    );
  } catch (error) {
    console.log(
      JSON.stringify({
        contract: contractName,
        normal: null,
        attack: null,
        error: error.message
      })
    );
  }
}

// Measure all contracts using different accounts
const contracts = ['Counter', 'AccessControl', 'VulnerableBank', 'CrowdFund', 'OverflowToken'];

for (let i = 0; i < contracts.length; i++) {
  await measureContract(contracts[i], i);
}
