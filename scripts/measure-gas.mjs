// dynamic import of hardhat to be compatible with Hardhat 3 ESM changes

function defaultForType(type, deployerAddress) {
  if (type.startsWith('uint') || type.startsWith('int')) return 0;
  if (type === 'address') return deployerAddress;
  if (type === 'bool') return false;
  if (type.startsWith('bytes')) return '0x';
  return 0;
}

async function main() {
  const argv = process.argv;
  const idx = argv.indexOf('--contract');
  const contractName = idx !== -1 ? argv[idx + 1] : (process.env.CONTRACT || argv[2]);

  if (!contractName) {
    console.error('Provide --contract <Name>');
    process.exit(1);
  }

  import hre from 'hardhat';
  const ethers = hre.ethers;
  if (!ethers) {
    console.error('Could not resolve ethers from Hardhat runtime');
    process.exit(1);
  }

  const [deployer] = await ethers.getSigners();

  const result = { normal: null, attack: null };

  try {
    const Factory = await ethers.getContractFactory(contractName);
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
      } catch (e) {
        continue;
      }
    }
  } catch (e) {
    // ignore; leave normal null
  }

    try {
    let attackFactory = null;
    try { attackFactory = await ethers.getContractFactory('Attack' + contractName); } catch (e) {}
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
    // ignore attack failures
  }

  console.log(JSON.stringify(result));
}

main().catch(e => { console.error(e); process.exit(1); });
