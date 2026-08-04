// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract OverflowToken {

    uint8 public balance = 255;

    // ❌ Overflow vulnerability (wraps around with unchecked)
    function increase() public {
        unchecked {
            balance++;
        }
    }

    function getBalance() public view returns (uint8) {
        return balance;
    }
}