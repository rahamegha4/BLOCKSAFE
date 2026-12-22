// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract AugmentedAccessControl_011 {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {}

    function withdraw() public {
        uint256 amount = address(this).balance;
        (bool success, ) = payable(msg.sender).call{value: amount}("");
        require(success, "Withdraw failed");
    }

    function variantId() public pure returns (uint256) {
        return 11;
    }
}
