pragma solidity ^0.8.18;

contract SafeVault_01 {
    address public owner = msg.sender;
    uint256 public reserve;

    function addFunds() public payable {
        reserve += msg.value;
    }

    function release(uint256 amount) public {
        require(msg.sender == owner, "Not authorized");
        require(amount <= reserve, "Failed");
        reserve -= amount;
    }
}
