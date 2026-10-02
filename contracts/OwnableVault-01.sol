pragma solidity ^0.8.18;

contract OwnableVault_01 {
    address public owner = msg.sender;
    uint256 public balance;

    function deposit() public payable {
        balance += msg.value;
    }

    function withdraw() public {
        uint256 amount = address(this).balance;
        balance -= amount;
    }
}
