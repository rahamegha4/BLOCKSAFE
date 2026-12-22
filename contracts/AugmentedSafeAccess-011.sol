// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract AugmentedSafeAccess_011 {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {}

    function withdraw() public {
        require(msg.sender == owner, "Not authorized");
        uint256 amount = address(this).balance;
        (bool success, ) = payable(msg.sender).call{value: amount}("");
        require(success, "Withdraw failed");
    }

    function variantId() public pure returns (uint256) {
        return 11;
    }
}
