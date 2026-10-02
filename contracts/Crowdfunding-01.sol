pragma solidity ^0.8.18;

contract Crowdfunding_01 {
    mapping(address => uint256) public contributions;

    function contribute() public payable {
        contributions[msg.sender] += msg.value;
    }

    function refund() public {
        uint256 amount = contributions[msg.sender];
        require(amount > 0, "No contribution");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Refund failed");
        contributions[msg.sender] = 0;
    }
}
