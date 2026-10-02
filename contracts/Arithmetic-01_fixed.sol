pragma solidity ^0.8.18;

contract Arithmetic_01 {
    uint256 public value;

    function add(uint256 amount) public {
        value += amount;
    }
}
