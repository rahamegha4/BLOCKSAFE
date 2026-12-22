pragma solidity ^0.8.18;

contract AccessControl_01 {
    address public owner;
    uint256 public funds;

    constructor() {
        owner = msg.sender;
    }

    function deposit() public payable {
        funds += msg.value;
    }

    function withdraw() public {
        require(msg.sender == owner, "Not authorized");
        uint256 amount = address(this).balance;
        funds -= amount;
    }
}
