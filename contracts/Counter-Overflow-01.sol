pragma solidity ^0.8.18;

contract Counter_Overflow_01 {
    uint8 public counter;

    function bump(uint8 step) public {
        counter += step;
    }
}
