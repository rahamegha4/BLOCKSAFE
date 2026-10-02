pragma solidity ^0.8.18;

contract Crowdfunding_02 {
    mapping(address => uint256) public backers;

    function back() public payable {
        backers[msg.sender] += msg.value;
    }

    function reclaim() public {
        uint256 amount = backers[msg.sender];
        require(amount > 0, "No pledge");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Payout failed");
        backers[msg.sender] = 0;
    }
}
