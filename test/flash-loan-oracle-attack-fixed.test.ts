import assert from 'node:assert/strict';
import { describe, it, beforeEach } from 'node:test';
import { network } from 'hardhat';

describe('Flash-loan oracle protection', async function () {
  let viem: any;
  let owner: any;
  let oracle: any;
  let victim: any;

  beforeEach(async function () {
    const connection = await network.create();
    viem = connection.viem;
    const wallets = await viem.getWalletClients();
    [owner] = wallets;

    oracle = await viem.deployContract('MockPriceOracle', [100n * 10n ** 18n]);
    victim = await viem.deployContract('FlashLoanOracleProtected', [oracle.address]);
    await victim.write.deposit({ value: 10n ** 18n, account: owner.account });
  });

  it('allows borrowing with healthy oracle data and rejects an invalid price', async function () {
    const price = await victim.read.getPrice();
    assert.equal(price, 100n * 10n ** 18n);

    await victim.write.borrow([100n], { account: owner.account });

    let reverted = false;
    try {
      await oracle.write.updatePrice([0n]);
      await victim.write.borrow([100n], { account: owner.account });
    } catch {
      reverted = true;
    }

    assert.equal(reverted, true, 'borrow should revert when the oracle price becomes invalid');
  });
});
