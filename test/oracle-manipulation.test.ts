import assert from 'node:assert/strict';
import { describe, it, beforeEach } from 'node:test';
import { network } from 'hardhat';

describe('Price Oracle Manipulation Vulnerability', async function () {
  let viem: any;
  let owner: any;
  let victim: any;

  beforeEach(async function () {
    const connection = await network.create();
    viem = connection.viem;
    const wallets = await viem.getWalletClients();
    [owner] = wallets;

    victim = await viem.deployContract('PriceOracleManipulation', [owner.account]);
    await victim.write.deposit({ value: 10n ** 18n, account: owner.account });
  });

  it('should allow borrowing at honest price', async function () {
    const price = await victim.read.getPrice();
    assert.equal(price, 100n * 10n ** 18n);

    await victim.write.borrow([1n * 10n ** 18n, { account: owner.account }]);
    const remaining = await victim.read.deposited(owner.account);
    assert.ok(remaining <= 10n ** 18n);
  });
});
