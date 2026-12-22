// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract AugmentedOverflow_013 {
    uint8 public counter;

    function increase(uint8 amount) public {
        counter += amount;
    }

    function unsafeAdd(uint8 a, uint8 b) public pure returns (uint8) {
        return a + b;
    }

    function variantId() public pure returns (uint256) {
        return 13;
    }
}
