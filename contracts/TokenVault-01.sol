pragma solidity ^0.8.18;

contract TokenVault_01 {
    uint256 public vault;

    function lock() public payable {
        vault += msg.value;
    }

    function withdraw() public {
        uint256 amount = address(this).balance;
        vault -= amount;
    }
}
