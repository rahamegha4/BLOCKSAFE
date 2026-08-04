// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract AccessControl {

    address public owner;

    constructor() {
        owner = msg.sender;
    }

    // Deposit ETH
    function deposit() public payable {}

    // ✅ Fixed: add access control
    function withdraw() public {
        require(msg.sender == owner, "Not authorized");
        (bool sent, ) = payable(msg.sender).call{value: address(this).balance}("");
        require(sent, "Withdraw failed");
    }

    function getBalance() public view returns (uint) {
        return address(this).balance;
    }
}