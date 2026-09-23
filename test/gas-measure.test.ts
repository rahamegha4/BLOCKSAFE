import assert from "node:assert/strict";
import { describe, it, before } from "node:test";

import { network } from "hardhat";
import * as fs from "fs";
import * as path from "path";

const results = {
  Counter: { normal: null, attack: null },
  AccessControl: { normal: null, attack: null },
  VulnerableBank: { normal: null, attack: null },
  CrowdFund: { normal: null, attack: null },
  OverflowToken: { normal: null, attack: null },
  PriceOracleManipulation: { normal: null, attack: null }
};

describe("Gas Measurement", async function () {
  let viem: any;
  let owner: any;
  let publicClient: any;

  before(async function () {
    const connection = await network.create();
    viem = connection.viem;
    const wallets = await viem.getWalletClients();
    [owner] = wallets;
    publicClient = await viem.getPublicClient();
  });

  it("should measure Counter gas", async function () {
    const counter = await viem.deployContract("Counter");

    const normalHash = await counter.write.inc({ account: owner.account });
    const normalReceipt = await publicClient.getTransactionReceipt({ hash: normalHash });
    const normalGas = normalReceipt.gasUsed.toString();
    results.Counter.normal = normalGas;

    const attackHash = await counter.write.inc({ account: owner.account });
    const attackReceipt = await publicClient.getTransactionReceipt({ hash: attackHash });
    const attackGas = attackReceipt.gasUsed.toString();
    results.Counter.attack = attackGas;
    
    console.log(JSON.stringify({ contract: "Counter", normal: normalGas, attack: attackGas }));
  });

  it("should measure AccessControl gas", async function () {
    const ac = await viem.deployContract("AccessControl");

    await ac.write.deposit({ value: 10n ** 18n, account: owner.account });

    const normalHash = await ac.write.deposit({ value: 10n ** 17n, account: owner.account });
    const normalReceipt = await publicClient.getTransactionReceipt({ hash: normalHash });
    const normalGas = normalReceipt.gasUsed.toString();
    results.AccessControl.normal = normalGas;

    const attackHash = await ac.write.withdraw({ account: owner.account });
    const attackReceipt = await publicClient.getTransactionReceipt({ hash: attackHash });
    const attackGas = attackReceipt.gasUsed.toString();
    results.AccessControl.attack = attackGas;
    
    console.log(JSON.stringify({ contract: "AccessControl", normal: normalGas, attack: attackGas }));
  });

  it("should measure VulnerableBank gas", async function () {
    const vb = await viem.deployContract("VulnerableBank");

    await vb.write.deposit({ value: 10n ** 18n, account: owner.account });

    const normalHash = await vb.write.deposit({ value: 10n ** 17n, account: owner.account });
    const normalReceipt = await publicClient.getTransactionReceipt({ hash: normalHash });
    const normalGas = normalReceipt.gasUsed.toString();
    results.VulnerableBank.normal = normalGas;

    const attackHash = await vb.write.withdraw({ account: owner.account });
    const attackReceipt = await publicClient.getTransactionReceipt({ hash: attackHash });
    const attackGas = attackReceipt.gasUsed.toString();
    results.VulnerableBank.attack = attackGas;
    
    console.log(JSON.stringify({ contract: "VulnerableBank", normal: normalGas, attack: attackGas }));
  });

  it("should measure CrowdFund gas", async function () {
    const cf = await viem.deployContract("CrowdFund", [10n ** 18n]);

    await cf.write.donate({ value: 5n * 10n ** 17n, account: owner.account });

    const normalHash = await cf.write.donate({ value: 10n ** 17n, account: owner.account });
    const normalReceipt = await publicClient.getTransactionReceipt({ hash: normalHash });
    const normalGas = normalReceipt.gasUsed.toString();
    results.CrowdFund.normal = normalGas;

    const attackHash = await cf.write.withdraw({ account: owner.account });
    const attackReceipt = await publicClient.getTransactionReceipt({ hash: attackHash });
    const attackGas = attackReceipt.gasUsed.toString();
    results.CrowdFund.attack = attackGas;
    
    console.log(JSON.stringify({ contract: "CrowdFund", normal: normalGas, attack: attackGas }));
  });

  it("should measure OverflowToken gas", async function () {
    const ot = await viem.deployContract("OverflowToken");

    const normalHash = await ot.write.increase({ account: owner.account });
    const normalReceipt = await publicClient.getTransactionReceipt({ hash: normalHash });
    const normalGas = normalReceipt.gasUsed.toString();
    results.OverflowToken.normal = normalGas;

    const attackHash = await ot.write.increase({ account: owner.account });
    const attackReceipt = await publicClient.getTransactionReceipt({ hash: attackHash });
    const attackGas = attackReceipt.gasUsed.toString();
    results.OverflowToken.attack = attackGas;
    
    console.log(JSON.stringify({ contract: "OverflowToken", normal: normalGas, attack: attackGas }));
  });

});

// Output results after all tests
console.log("\n=== GAS MEASUREMENTS ===");
for (const [contract, gas] of Object.entries(results)) {
  console.log(JSON.stringify({ contract, ...gas }));
}
