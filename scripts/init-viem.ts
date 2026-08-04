import { network } from "hardhat";

async function runTests() {
  console.log("Calling network.create()...");
  const result = await network.create();
  console.log("result type:", typeof result);
  console.log("result keys:", Object.keys(result));
  const { viem } = result;
  console.log("viem type:", typeof viem);
  console.log("viem value:", viem);
  if (viem) {
    console.log("viem keys:", Object.keys(viem));
    const wallets = await viem.getWalletClients();
    console.log("✅ Viem provider initialized successfully!");
    console.log("Available wallet clients:", wallets.length);
  }
}

runTests().catch(console.error);
