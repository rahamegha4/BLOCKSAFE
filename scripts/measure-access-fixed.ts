import { network } from "hardhat";

async function main() {
  const connection = await network.create();
  const viem = connection.viem;
  const publicClient = await viem.getPublicClient();
  const [owner, attacker] = await viem.getWalletClients();

  const results: any = {};

  for (const name of ["AccessControl", "AccessControl_fixed"]) {
    const contract = await viem.deployContract(name as any);
    const deployHash = contract.deployTransaction?.hash || contract.receipt?.transactionHash || contract.deployment?.transactionHash;
    const deployReceipt = deployHash ? await publicClient.waitForTransactionReceipt({ hash: deployHash }) : null;
    const deploymentGas = deployReceipt?.gasUsed?.toString() || null;

    await contract.write.deposit({ value: 10n ** 18n, account: owner.account });

    const normalHash = await contract.write.withdraw({ account: owner.account });
    const normalReceipt = await publicClient.waitForTransactionReceipt({ hash: normalHash });
    const normalGas = normalReceipt.gasUsed?.toString() || null;

    let attackGas = null;
    let attackReverted = false;
    try {
      const attackHash = await contract.write.withdraw({ account: attacker.account });
      const attackReceipt = await publicClient.waitForTransactionReceipt({ hash: attackHash });
      attackGas = attackReceipt.gasUsed?.toString() || null;
      attackReverted = attackReceipt.status !== "success" && attackReceipt.status !== 1n;
    } catch (error) {
      attackReverted = true;
    }

    results[name] = { deploymentGas, normalGas, attackGas, attackReverted };
  }

  console.log(JSON.stringify(results, null, 2));
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});