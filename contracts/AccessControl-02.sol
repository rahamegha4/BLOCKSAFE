pragma solidity ^0.8.18;

contract AccessControl_02 {
    uint256 public reserve;

    function fund() public payable {
        reserve += msg.value;
    }

    function withdraw() public {
        uint256 amount = address(this).balance;
        reserve -= amount;
    }
}
