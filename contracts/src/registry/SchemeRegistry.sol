// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {IPQVerifier} from "../interfaces/IPQVerifier.sol";

/// @title SchemeRegistry
/// @notice The on-chain list of post-quantum signature schemes that Dystopiq accounts trust.
///         Accounts and apps read it instead of hard-coding cryptography, so a new standard
///         (for example the one Hyperliquid adopts) can be added without redeploying accounts.
/// @dev Adding or re-enabling a scheme waits behind a public timelock. Disabling is immediate,
///      for emergencies. ECDSA (algId 0x0001) is native to accounts and never listed here.
contract SchemeRegistry is Ownable {
    enum Status {
        None,
        Active, // usable by new and existing accounts
        Deprecated, // still verifies for existing accounts; new accounts and rotations cannot pick it
        Disabled // refused everywhere
    }

    struct Scheme {
        address verifier;
        Status status;
    }

    struct Change {
        address verifier;
        Status status;
        uint64 eta;
    }

    uint64 public immutable delay;
    mapping(uint16 => Scheme) internal _schemes;
    mapping(uint16 => Change) public pending;
    uint16[] internal _ids;

    event SchemeQueued(uint16 indexed algId, address verifier, Status status, uint64 eta);
    event SchemeCancelled(uint16 indexed algId);
    event SchemeSet(uint16 indexed algId, address verifier, Status status);

    error UnknownScheme(uint16 algId);
    error SchemeNotUsable(uint16 algId);
    error BadVerifier();
    error NotReady(uint64 eta);
    error NothingQueued();

    /// @param owner_ Governance (a timelock) that may change schemes.
    /// @param delay_ Seconds a change waits before it can be applied. 48 hours recommended.
    /// @param ids Schemes active from block one, for bootstrapping.
    /// @param verifiers Matching verifier contracts.
    constructor(address owner_, uint64 delay_, uint16[] memory ids, address[] memory verifiers) Ownable(owner_) {
        require(ids.length == verifiers.length, "length mismatch");
        delay = delay_;
        for (uint256 i = 0; i < ids.length; i++) {
            _checkVerifier(ids[i], verifiers[i]);
            _set(ids[i], verifiers[i], Status.Active);
        }
    }

    // ----------------------------------------------------------------- reads

    function schemeOf(uint16 algId) external view returns (address verifier, Status status) {
        Scheme memory s = _schemes[algId];
        return (s.verifier, s.status);
    }

    function allSchemeIds() external view returns (uint16[] memory) {
        return _ids;
    }

    /// @notice True when existing accounts may verify with this scheme.
    function isUsable(uint16 algId) public view returns (bool) {
        Status s = _schemes[algId].status;
        return s == Status.Active || s == Status.Deprecated;
    }

    /// @notice True when new accounts and key rotations may pick this scheme.
    function isActive(uint16 algId) public view returns (bool) {
        return _schemes[algId].status == Status.Active;
    }

    function publicKeyLength(uint16 algId) external view returns (uint256) {
        address v = _schemes[algId].verifier;
        if (v == address(0)) revert UnknownScheme(algId);
        return IPQVerifier(v).publicKeyLength();
    }

    /// @notice Verifies a signature with the registered verifier. Reverts if the scheme is not usable.
    function verify(uint16 algId, bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (!isUsable(algId)) revert SchemeNotUsable(algId);
        return IPQVerifier(_schemes[algId].verifier).verify(publicKey, message, signature);
    }

    // ----------------------------------------------------------------- governance

    /// @notice Queues adding, replacing, deprecating or re-enabling a scheme.
    function queue(uint16 algId, address verifier, Status status) external onlyOwner {
        require(status != Status.None, "bad status");
        if (verifier == address(0)) verifier = _schemes[algId].verifier;
        _checkVerifier(algId, verifier);
        uint64 eta = uint64(block.timestamp) + delay;
        pending[algId] = Change(verifier, status, eta);
        emit SchemeQueued(algId, verifier, status, eta);
    }

    function cancel(uint16 algId) external onlyOwner {
        if (pending[algId].eta == 0) revert NothingQueued();
        delete pending[algId];
        emit SchemeCancelled(algId);
    }

    /// @notice Applies a queued change once its timelock has passed. Anyone can call.
    function applyChange(uint16 algId) external {
        Change memory c = pending[algId];
        if (c.eta == 0) revert NothingQueued();
        if (block.timestamp < c.eta) revert NotReady(c.eta);
        delete pending[algId];
        _set(algId, c.verifier, c.status);
    }

    /// @notice Emergency switch: refuses a scheme immediately, for example after a published break.
    function disableNow(uint16 algId) external onlyOwner {
        Scheme memory s = _schemes[algId];
        if (s.verifier == address(0)) revert UnknownScheme(algId);
        delete pending[algId];
        _set(algId, s.verifier, Status.Disabled);
    }

    // ----------------------------------------------------------------- internal

    function _checkVerifier(uint16 algId, address verifier) internal view {
        if (verifier == address(0) || verifier.code.length == 0) revert BadVerifier();
        if (IPQVerifier(verifier).algId() != algId) revert BadVerifier();
    }

    function _set(uint16 algId, address verifier, Status status) internal {
        if (_schemes[algId].status == Status.None) _ids.push(algId);
        _schemes[algId] = Scheme(verifier, status);
        emit SchemeSet(algId, verifier, status);
    }
}
