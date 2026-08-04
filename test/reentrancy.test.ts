import assert from "node:assert/strict";
import { describe, it, beforeEach } from "node:test";

import { network } from "hardhat";

describe("Reentrancy Attack", async function () {
  let viem: any;
  let owner: any;
  let attacker: any;
  let publicClient: any;

  beforeEach(async function () {
    const connection = await network.create();
    viem = connection.viem;
    const wallets = await viem.getWalletClients();
    [owner, attacker] = wallets;
    publicClient = await viem.getPublicClient();
  });

  it("Should drain funds using attack contract", async function () {
    // Deploy Vulnerable Bank
    const bank = await viem.deployContract("VulnerableBank");

    // Deposit 5 ETH into bank
    await bank.write.deposit({ value: 5n * 10n ** 18n, account: owner.account });

    // Deploy Attack Contract
    const attack = await viem.deployContract("Attack");

    // Set the bank address on the attack contract
    await attack.write.setBank([bank.address]);

    // Attack starts with 1 ETH
    await attack.write.attack({ value: 1n * 10n ** 18n, account: attacker.account });

    // Check attack contract balance
    const attackBalance = await publicClient.getBalance({ address: attack.address });

    console.log("Attack contract balance:", (attackBalance / (10n ** 18n)).toString(), "ETH");

    // Expect bank to be drained
    const bankBalance = await bank.read.getBalance();
    assert.equal(bankBalance, 0n);

    // Expect attacker to profit
    assert(attackBalance > 1n * 10n ** 18n, "Attack should have more than 1 ETH");
  });
});