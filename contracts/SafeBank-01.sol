pragma solidity ^0.8.18;

contract SafeBank_01 {
    address public owner = msg.sender;
    uint256 public balance;

    function deposit() public payable {
        balance += msg.value;
    }

    function withdraw(uint256 amount) public {
        require(msg.sender == owner, "Not authorized");
        require(amount <= balance, "Insufficient funds");
        balance -= amount;
    }
}
