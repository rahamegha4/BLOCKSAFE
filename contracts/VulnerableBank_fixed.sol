// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract VulnerableBank {
    bool private locked;
    modifier nonReentrant() {
        require(!locked, "ReentrancyGuard: reentrant call");
        locked = true;
        _;
        locked = false;
    }


    mapping(address => uint) public balances;

    // Deposit ETH
    function deposit() public payable nonReentrant {
        balances[msg.sender] += msg.value;
    }

    // Withdraw ETH (VULNERABLE)
    function withdraw() public nonReentrant {
        uint amount = balances[msg.sender];
        require(amount > 0, "No balance");

        // ❌ Vulnerability: external call BEFORE state update
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");

        // State updated AFTER sending → allows reentrancy
        balances[msg.sender] = 0;
    }

    // Helper: check contract balance
    function getBalance() public view returns (uint) {
        return address(this).balance;
    }
}
