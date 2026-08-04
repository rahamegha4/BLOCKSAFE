import fs from 'fs';
import { ContractFactory, JsonRpcProvider } from 'ethers';

function defaultForType(type, deployerAddress) {
  if (type.startsWith('uint') || type.startsWith('int')) return 0n;
  if (type === 'address') return deployerAddress;
  if (type === 'bool') return false;
  if (type.startsWith('bytes')) return '0x';
  return 0n;
}

async function main() {
  const provider = new JsonRpcProvider('http://127.0.0.1:8545');
  const HARDHAT_PK = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
  const { Wallet } = await import('ethers');
  const signer = new Wallet(HARDHAT_PK, provider);
  const deployerAddress = await signer.getAddress();
  const files = fs.readdirSync('contracts').filter(f => f.endsWith('.sol') && !f.startsWith('Attack'));

  for (const f of files) {
    const name = f.replace('.sol','');
    const artifactPath = `artifacts/contracts/${f}/${name}.json`;
    const out = { contract: name, normal: null, attack: null };
    try {
      const art = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
      const abi = art.abi;
      const bytecode = art.bytecode || art.deployedBytecode || art.bytecode;

      const factory = new ContractFactory(abi, bytecode, signer);
      let inst;
      try {
        inst = await factory.deploy();
      } catch (e) {
        throw e;
      }

      // wait for deployment receipt (poll)
      let depRec = null;
      const txHash = inst.deploymentTransaction?.hash || inst?.hash || null;
      if (txHash) {
        let attempts = 0;
        while (!depRec && attempts < 50) {
          depRec = await provider.getTransactionReceipt(txHash).catch(()=>null);
          if (depRec) break;
          await new Promise(r=>setTimeout(r,200));
          attempts++;
        }
      }
      if (depRec && depRec.gasUsed) out.normal = Number(depRec.gasUsed.toString());

      // try first non-view function
      const fn = abi.find(a => a.type === 'function' && a.stateMutability !== 'view');
      if (fn) {
        try {
          const params = (fn.inputs || []).map(i => defaultForType(i.type, deployerAddress));
          const tx = await inst[fn.name](...params, { gasLimit: 7000000 });
          const rHash = tx.hash || null;
          if (rHash) {
            let rrec = null;
            let att = 0;
            while (!rrec && att < 50) {
              rrec = await provider.getTransactionReceipt(rHash).catch(()=>null);
              if (rrec) break;
              await new Promise(r=>setTimeout(r,200));
              att++;
            }
            if (rrec && rrec.gasUsed) out.normal = Math.max(out.normal || 0, Number(rrec.gasUsed.toString()));
          }
        } catch (e) { }
      }
    } catch (e) {
      out.error = e.message;
    }

    // attempt attack contract deployment
    try {
      const attackArtifact = `artifacts/contracts/Attack.sol/Attack.json`;
      if (fs.existsSync(attackArtifact)) {
        const artA = JSON.parse(fs.readFileSync(attackArtifact, 'utf8'));
        const factoryA = new ContractFactory(artA.abi, artA.bytecode, signer);
        let instA;
        try { instA = await factoryA.deploy(); } catch (e) { try { instA = await factoryA.deploy(inst.address); } catch (e2) { instA = null; } }
        if (instA) {
          const arHash = instA.deploymentTransaction?.hash || instA?.hash || null;
          if (arHash) {
            let arec = null; let attempts=0;
            while (!arec && attempts < 50) {
              arec = await provider.getTransactionReceipt(arHash).catch(()=>null);
              if (arec) break;
              await new Promise(r=>setTimeout(r,200));
              attempts++;
            }
            if (arec && arec.gasUsed) out.attack = Number(arec.gasUsed.toString());
          }
        }
      }
    } catch (e) { }

    console.log(JSON.stringify(out));
  }
}

main().catch(e => { console.error(e); process.exit(1); });
