// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract CrowdFund {
    bool private locked;
    modifier nonReentrant() {
        require(!locked, "ReentrancyGuard: reentrant call");
        locked = true;
        _;
        locked = false;
    }


    address public owner;
    uint public goal;
    uint public totalFunds;

    mapping(address => uint) public contributions;

    constructor(uint _goal) {
        owner = msg.sender;
        goal = _goal;
    }

    // ✅ Donate funds
    function donate() public payable nonReentrant {
        totalFunds += msg.value;
        contributions[msg.sender] += msg.value;
    }

    // ❌ VULNERABLE WITHDRAW (Reentrancy)
    function withdraw() public nonReentrant {
        require(msg.sender == owner, "Not owner");

        uint amount = address(this).balance;

        totalFunds = 0;
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");

    }

    // ❌ VULNERABLE REFUND (Access Control + Reentrancy)
    function refund() public nonReentrant {
        require(totalFunds < goal, "Goal reached");

        uint amount = contributions[msg.sender];

        // VULNERABLE: clear state after external transfer
        contributions[msg.sender] = 0;
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success);


    }

    // ❌ VULNERABLE OVERFLOW (simulate bad practice)
    function unsafeAdd(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b; // overflow possible (conceptually)
    }
}
