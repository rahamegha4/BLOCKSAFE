// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract AugmentedSafeOverflow_011 {
    uint256 public counter;

    function increase(uint256 amount) public {
        counter += amount;
    }

    function unsafeAdd(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b;
    }

    function variantId() public pure returns (uint256) {
        return 11;
    }
}
