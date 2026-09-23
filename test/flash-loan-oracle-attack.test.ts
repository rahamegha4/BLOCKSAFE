import assert from 'node:assert/strict';
import { describe, it, beforeEach } from 'node:test';
import { network } from 'hardhat';

describe('Flash-loan facilitated oracle attack', async function () {
  let viem: any;
  let publicClient: any;
  let owner: any;
  let attacker: any;
  let oracle: any;
  let victim: any;
  let pool: any;

  beforeEach(async function () {
    const connection = await network.create();
    viem = connection.viem;
    publicClient = await viem.getPublicClient();
    const wallets = await viem.getWalletClients();
    [owner] = wallets;

    oracle = await viem.deployContract('MockPriceOracle', [100n * 10n ** 18n]);
    victim = await viem.deployContract('FlashLoanOracleVulnerable', [oracle.address]);
    pool = await viem.deployContract('FlashLoanPool');

    await pool.write.deposit({ value: 10n ** 18n, account: owner.account });
    attacker = await viem.deployContract('FlashLoanOracleAttacker', [pool.address, victim.address, oracle.address]);
  });

  it('uses a flash loan to amplify a price-oracle manipulation exploit', async function () {
    const startingBalance = await publicClient.getBalance({ address: attacker.address });

    await attacker.write.launchAttack([1n * 10n ** 18n, 2n * 10n ** 18n, 2n * 10n ** 18n], {
      account: owner.account,
      value: 2n * 10n ** 18n,
    });

    const endingBalance = await publicClient.getBalance({ address: attacker.address });
    const poolBalance = await publicClient.getBalance({ address: pool.address });

    assert.ok(endingBalance > startingBalance, 'attacker should end with more ETH after the exploit');
    assert.ok(poolBalance >= 10n ** 18n, 'flash loan pool should be repaid');
  });
});
