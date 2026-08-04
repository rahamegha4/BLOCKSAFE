import hre from "hardhat";

// Ensure HRE is available globally for tests
(globalThis as any).hre = hre;

// The viem provider is only available within test contexts via network.create()
// This setup just ensures hardhat is initialized before tests run
