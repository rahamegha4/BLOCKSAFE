import assert from "node:assert/strict";
import { describe, it, beforeEach } from "node:test";

import { network } from "hardhat";

describe("Overflow Vulnerability", async function () {
  let viem: any;
  let contract: any;

  beforeEach(async function () {
    const connection = await network.create();
    viem = connection.viem;
    contract = await viem.deployContract("OverflowToken");
  });

  it("Should overflow uint8 value", async function () {
    // Initial = 255
    const balance = await contract.read.getBalance();
    assert.equal(balance, 255);

    // Trigger overflow
    await contract.write.increase();

    const newBalance = await contract.read.getBalance();

    console.log("New balance:", newBalance);

    // After overflow → should become 0
    assert.equal(newBalance, 0);
  });
});