pragma solidity ^0.8.18;

contract Token_Overflow_01 {
    uint8 public supply;

    function mint(uint8 amount) public {
        supply += amount;
    }
}
