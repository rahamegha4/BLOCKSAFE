pragma solidity ^0.8.18;

contract Arithmetic_02 {
    uint16 public total;

    function increment(uint16 amount) public {
        total += amount;
    }
}
