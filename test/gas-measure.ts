import { describe } from "node:test";
import { network } from "hardhat";

describe("Gas measurement", async function () {
  const { viem } = await network.create();

  const contracts = (await viem.getPublicClient()) ?
    (await (async () => {
      const fs = await import('fs');
      return fs.readdirSync('contracts').filter(f => f.endsWith('.sol') && !f.startsWith('Attack')).map(f => f.replace('.sol',''));
    })()) : [];

  for (const name of contracts) {
    try {
      const inst = await viem.deployContract(name);
      const tx = inst.deployTransaction || inst.receipt;
      // use test client to get deployed tx gas if available
      const normal = inst.deployment?.gasUsed ? Number(inst.deployment.gasUsed) : null;

      // best-effort: attempt a function call to measure gas
      let callGas = null;
      try {
        const funcs = Object.keys(inst.write || {});
        if (funcs.length > 0) {
          const fn = funcs[0];
          const res = await inst.write[fn]();
          if (res && res.receipt && res.receipt.gasUsed) callGas = Number(res.receipt.gasUsed);
        }
      } catch (e) { }

      console.log(JSON.stringify({ contract: name, normal: normal || callGas || null, attack: null }));
    } catch (e) {
      console.log(JSON.stringify({ contract: name, normal: null, attack: null, error: e.message }));
    }
  }
});
