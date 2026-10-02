pragma solidity ^0.8.18;

contract EtherStore_01 {
    mapping(address => uint256) public balances;

    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() public {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "Empty");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Failed");
        balances[msg.sender] = 0;
    }
}
