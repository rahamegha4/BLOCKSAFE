const fs = require('fs');

describe('Gas measurement', function() {
  it('deploys contracts and logs gas', async function() {
    this.timeout(120000);

    const contracts = fs.readdirSync('contracts')
      .filter(f => f.endsWith('.sol') && !f.startsWith('Attack'))
      .map(f => f.replace('.sol',''));

    for (const name of contracts) {
      try {
        const Factory = await ethers.getContractFactory(name);
        const inst = await Factory.deploy();
        const dr = await inst.deployTransaction.wait();

        let normal = dr.gasUsed.toNumber();

        // try a first callable function if exists
        const funcs = Object.values(Factory.interface.functions).filter(f => f.type === 'function');
        for (const f of funcs) {
          try {
            const params = f.inputs.map(i => 0);
            const tx = await inst[f.name](...params, { gasLimit: 7000000 });
            const r = await tx.wait();
            normal = Math.max(normal, r.gasUsed.toNumber());
            break;
          } catch (e) { continue; }
        }

        // try attack contract
        let attack = null;
        try {
          let attackFactory = null;
          try { attackFactory = await ethers.getContractFactory('Attack' + name); } catch (e) {}
          if (!attackFactory) attackFactory = await ethers.getContractFactory('Attack');
          if (attackFactory) {
            let instA;
            try { instA = await attackFactory.deploy(); } catch (e) { try { instA = await attackFactory.deploy(inst.address); } catch (e2) { instA = null; } }
            if (instA) {
              const ar = await instA.deployTransaction.wait();
              attack = ar.gasUsed.toNumber();
              const afuncs = Object.values(attackFactory.interface.functions).filter(f => f.type === 'function');
              for (const f of afuncs) {
                try { const tx = await instA[f.name](...f.inputs.map(i=>0), { gasLimit:7000000 }); const r = await tx.wait(); attack = Math.max(attack, r.gasUsed.toNumber()); break;} catch(e){continue}
              }
            }
          }
        } catch(e) { attack = null; }

        console.log(JSON.stringify({ contract: name, normal, attack }));
      } catch (e) {
        console.log(JSON.stringify({ contract: name, normal: null, attack: null, error: e.message }));
      }
    }
  });
});
