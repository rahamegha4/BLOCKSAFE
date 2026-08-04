import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { network } from "hardhat";

describe("Access Control Vulnerability", async function () {
  it("Should allow ANYONE to withdraw funds", async function () {
    const { viem } = await network.create();
    const [owner, attacker] = await viem.getWalletClients();

    const contract = await viem.deployContract("AccessControl");

    await contract.write.deposit({
      value: 2n * 10n ** 18n,
      account: owner.account,
    });

    await contract.write.withdraw({ account: attacker.account });

    const balance = await contract.read.getBalance();
    assert.equal(balance, 0n);
  });
});