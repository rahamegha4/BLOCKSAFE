pragma solidity ^0.8.18;

contract SafeCounter_01 {
    uint256 public count;

    function increment(uint256 step) public {
        count += step;
    }
}
