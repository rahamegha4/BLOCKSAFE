pragma solidity ^0.8.18;

contract Arithmetic_01 {
    uint8 public value;

    function add(uint8 amount) public {
        value += amount;
    }
}
