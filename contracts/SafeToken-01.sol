pragma solidity ^0.8.18;

contract SafeToken_01 {
    address public owner = msg.sender;
    uint256 public totalSupply;

    function mint(uint256 amount) public {
        require(msg.sender == owner, "Not authorized");
        totalSupply += amount;
    }
}
