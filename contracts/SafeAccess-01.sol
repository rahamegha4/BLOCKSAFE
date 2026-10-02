pragma solidity ^0.8.18;

contract SafeAccess_01 {
    address public admin = msg.sender;
    uint256 public treasury;

    function fund() public payable {
        treasury += msg.value;
    }

    function drain(uint256 amount) public {
        require(msg.sender == admin, "Not authorized");
        require(amount <= treasury, "Not enough funds");
        treasury -= amount;
    }
}
