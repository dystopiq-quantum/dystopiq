// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ERC20Votes} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol";
import {Nonces} from "@openzeppelin/contracts/utils/Nonces.sol";

/// @title DystopiqToken ($DYSQ)
/// @notice Fixed-supply governance and fee token of the Dystopiq protocol.
///         - Governance: voting power in DystopiqGovernor, which controls the SchemeRegistry
///           (which signature schemes every account trusts) through a timelock.
///         - Fees: accounts can pay relayers in DYSQ for submitting hybrid transactions
///           (DystopiqAccount.Fee), so users never need the gas coin to stay protected.
///         - Gasless approvals with EIP-2612 permit.
/// @dev No mint function: the whole supply is created once, to `treasury`.
contract DystopiqToken is ERC20, ERC20Burnable, ERC20Permit, ERC20Votes {
    uint256 public constant MAX_SUPPLY = 1_000_000_000 ether;

    constructor(address treasury) ERC20("Dystopiq", "DYSQ") ERC20Permit("Dystopiq") {
        _mint(treasury, MAX_SUPPLY);
    }

    function _update(address from, address to, uint256 value) internal override(ERC20, ERC20Votes) {
        super._update(from, to, value);
    }

    function nonces(address owner) public view override(ERC20Permit, Nonces) returns (uint256) {
        return super.nonces(owner);
    }
}
