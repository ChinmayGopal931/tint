// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Tint spike: the smallest ERC-20 transfer path (balances and a Transfer event), for the pool's withdrawals.
contract MockToken {
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 amount);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }
}
