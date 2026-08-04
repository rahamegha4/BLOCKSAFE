// dynamic import of hardhat to be robust across environments
let hre;
try { hre = await import('hardhat'); } catch (e) {}

function defaultForType(type, deployerAddress) {
  if (type.startsWith('uint') || type.startsWith('int')) return 0;
  if (type === 'address') return deployerAddress;
  if (type === 'bool') return false;
  if (type.startsWith('bytes')) return '0x';
  return 0;
}

async function main() {
  const contracts = (await import('fs')).readdirSync('contracts')
    .filter(f => f.endsWith('.sol') && !f.startsWith('Attack'))
    .map(f => f.replace('.sol',''));

  const ethers = (hre && (hre.ethers || hre.default?.ethers)) || (await import('hardhat')).ethers;
  const [deployer] = await ethers.getSigners();

  for (const name of contracts) {
    const result = { contract: name, normal: null, attack: null };
    try {
      const Factory = await ethers.getContractFactory(name);
      const inst = await Factory.deploy();
      const dr = await inst.deployTransaction.wait();
      result.normal = dr.gasUsed.toNumber();

      const funcs = Object.values(Factory.interface.functions).filter(f => !f.constant && f.type === 'function');
      for (const f of funcs) {
        try {
          const params = f.inputs.map(i => defaultForType(i.type, deployer.address));
          const tx = await inst[f.name](...params, { gasLimit: 7000000 });
          const r = await tx.wait();
          result.normal = Math.max(result.normal || 0, r.gasUsed.toNumber());
          break;
        } catch (e) { continue; }
      }
    } catch (e) {
      result.error = e.message;
    }

    // try deploy attack
    try {
      let attackFactory = null;
      try { attackFactory = await ethers.getContractFactory('Attack' + name); } catch (e) {}
      if (!attackFactory) {
        try { attackFactory = await ethers.getContractFactory('Attack'); } catch (e) {}
      }

      if (attackFactory) {
        let attackInst = null;
        try {
          attackInst = await attackFactory.deploy();
        } catch (e) {
          try { attackInst = await attackFactory.deploy(inst.address); } catch (e2) { attackInst = null; }
        }

        if (attackInst) {
          const ar = await attackInst.deployTransaction.wait();
          result.attack = ar.gasUsed.toNumber();
          const afuncs = Object.values(attackFactory.interface.functions).filter(f => !f.constant && f.type === 'function');
          for (const f of afuncs) {
            try {
              const params = f.inputs.map(i => defaultForType(i.type, deployer.address));
              const tx = await attackInst[f.name](...params, { gasLimit: 7000000 });
              const r = await tx.wait();
              result.attack = Math.max(result.attack || 0, r.gasUsed.toNumber());
              break;
            } catch (e) { continue; }
          }
        }
      }
    } catch (e) {
      // ignore
    }

    console.log(JSON.stringify(result));
  }
}

main().catch(e => { console.error(e); process.exit(1); });
