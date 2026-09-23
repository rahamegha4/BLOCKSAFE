// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IPriceOracle {
    function latestAnswer() external view returns (int256);
    function updatedAt() external view returns (uint256);
}

contract PriceOracleManipulation {
    IPriceOracle public oracle;
    address public owner;
    mapping(address => uint256) public deposited;

    constructor(address _oracle) {
        oracle = IPriceOracle(_oracle);
        owner = msg.sender;
    }

    function deposit() external payable {
        deposited[msg.sender] += msg.value;
    }

    function borrow(uint256 amount) external {
        int256 price = oracle.latestAnswer();
            require(price > 0, "Oracle price invalid");
            require(block.timestamp - oracle.updatedAt() <= 1 hours, "Stale oracle data");
        uint256 collateralRequired = amount * uint256(price) / 1e18;
        require(deposited[msg.sender] >= collateralRequired, "Insufficient collateral");

        (bool success, ) = payable(msg.sender).call{value: amount}("");
        require(success, "Borrow failed");

        deposited[msg.sender] -= collateralRequired;
    }

    function getPrice() external view returns (int256) {
        return oracle.latestAnswer();
    }
}
