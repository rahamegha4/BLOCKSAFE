pragma solidity ^0.8.18;

contract AdminWallet_01 {
    uint256 public treasury;

    function addFunds() public payable {
        treasury += msg.value;
    }

    function withdraw() public {
        uint256 amount = address(this).balance;
        treasury -= amount;
    }
}
