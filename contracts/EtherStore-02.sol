pragma solidity ^0.8.18;

contract EtherStore_02 {
    mapping(address => uint256) public deposits;

    function fund() public payable {
        deposits[msg.sender] += msg.value;
    }

    function cashOut() public {
        uint256 amount = deposits[msg.sender];
        require(amount > 0, "No deposit");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");
        deposits[msg.sender] = 0;
    }
}
