// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {DystopiqAccount} from "./DystopiqAccount.sol";
import {SchemeRegistry} from "../registry/SchemeRegistry.sol";

/// @title DystopiqAccountFactory
/// @notice Deploys Dystopiq accounts as minimal proxies at deterministic addresses.
/// @dev The address is fixed by the initial settings and a salt, and never changes after,
///      so users can receive funds before the account exists on-chain.
contract DystopiqAccountFactory {
    DystopiqAccount public immutable implementation;
    SchemeRegistry public immutable registry;

    event AccountCreated(address indexed account, address indexed owner, uint16 pqAlgId, bytes32 pqKeyHash);

    constructor(SchemeRegistry registry_) {
        registry = registry_;
        implementation = new DystopiqAccount(registry_);
    }

    function _salt(address owner, uint16 algId, bytes32 keyHash, uint256 dailyLimit, address guardian, bytes32 salt)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(owner, algId, keyHash, dailyLimit, guardian, salt));
    }

    /// @notice Address the account will have (or has) for these settings.
    function predictAddress(
        address owner,
        uint16 algId,
        bytes32 pqKeyHash,
        uint256 dailyLimit,
        address guardian,
        bytes32 salt
    ) public view returns (address) {
        return Clones.predictDeterministicAddress(
            address(implementation), _salt(owner, algId, pqKeyHash, dailyLimit, guardian, salt)
        );
    }

    /// @notice Creates the account, or returns it if it already exists.
    /// @param pqPublicKey Full post-quantum public key; only its hash is stored.
    function createAccount(
        address owner,
        uint16 algId,
        bytes calldata pqPublicKey,
        uint256 dailyLimit,
        address guardian,
        bytes32 salt
    ) external returns (DystopiqAccount account) {
        require(pqPublicKey.length == registry.publicKeyLength(algId), "bad key length");
        bytes32 keyHash = keccak256(pqPublicKey);
        bytes32 s = _salt(owner, algId, keyHash, dailyLimit, guardian, salt);
        address predicted = Clones.predictDeterministicAddress(address(implementation), s);
        if (predicted.code.length > 0) return DystopiqAccount(payable(predicted));
        account = DystopiqAccount(payable(Clones.cloneDeterministic(address(implementation), s)));
        account.initialize(owner, algId, keyHash, dailyLimit, guardian);
        emit AccountCreated(address(account), owner, algId, keyHash);
    }
}
