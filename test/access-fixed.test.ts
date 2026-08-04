import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";

describe("AccessControl_fixed security validation", async function () {
  it("should block non-owner withdraw and allow owner withdraw", async function () {
    const connection = await network.create();
    const viem = connection.viem;
    const publicClient = await viem.getPublicClient();
    const [owner, attacker] = await viem.getWalletClients();

    const contract = await viem.deployContract("AccessControl_fixed");

    await contract.write.deposit({
      value: 2n * 10n ** 18n,
      account: owner.account,
    });

    const balanceBefore = await contract.read.getBalance();
    assert.equal(balanceBefore, 2n * 10n ** 18n);

    let attackFailed = false;
    try {
      await contract.write.withdraw({ account: attacker.account });
    } catch (error) {
      attackFailed = true;
    }

    assert.ok(attackFailed, "Attacker withdraw should fail");

    const balanceAfterAttack = await contract.read.getBalance();
    assert.equal(balanceAfterAttack, 2n * 10n ** 18n);

    const ownerHash = await contract.write.withdraw({ account: owner.account });
    const ownerReceipt = await publicClient.getTransactionReceipt({ hash: ownerHash });
    assert.equal(ownerReceipt.status, "success");

    const balanceFinal = await contract.read.getBalance();
    assert.equal(balanceFinal, 0n);
  });
});
