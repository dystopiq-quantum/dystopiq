// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SchemeRegistry} from "../registry/SchemeRegistry.sol";

/// @title PQMultisig
/// @notice M-of-N multisig whose signers hold post-quantum keys only (ML-DSA, and any scheme
///         the registry adds, such as hash-based SLH-DSA). Built for upgrade keys, treasuries
///         and the Dystopiq security council.
/// @dev Flow: anyone proposes a call; signers approve with post-quantum signatures, which anyone
///      may relay; when the threshold is met a timelock starts; after it, anyone executes.
///      Changing signers, threshold or delay goes through the same flow (target = this) and
///      invalidates approvals collected under the old configuration.
contract PQMultisig is EIP712, ReentrancyGuard {
    struct Signer {
        uint16 algId;
        bytes32 keyHash;
    }

    struct Proposal {
        address target;
        uint64 eta;
        uint64 configNonce;
        uint8 count;
        bool executed;
        bool cancelled;
        uint256 value;
        bytes32 dataHash;
        uint256 approvals; // bitmap by signer index
    }

    bytes32 public constant APPROVE_TYPEHASH =
        keccak256("Approve(uint256 id,address target,uint256 value,bytes32 dataHash,uint256 configNonce)");
    uint256 public constant MAX_SIGNERS = 32;

    SchemeRegistry public immutable registry;
    Signer[] internal _signers;
    uint256 public threshold;
    uint64 public delay;
    uint64 public configNonce;
    uint256 public proposalCount;
    mapping(uint256 => Proposal) public proposals;

    event ConfigChanged(uint256 signers, uint256 threshold, uint64 delay, uint64 configNonce);
    event Proposed(uint256 indexed id, address indexed target, uint256 value, bytes data);
    event Approved(uint256 indexed id, uint256 indexed signer, uint8 count);
    event Queued(uint256 indexed id, uint64 eta);
    event ExecutedProposal(uint256 indexed id);
    event Cancelled(uint256 indexed id);

    error OnlySelf();
    error BadProposal();
    error AlreadyApproved();
    error BadKey();
    error BadSignature();
    error NotReady();
    error CallFailed(bytes reason);

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(SchemeRegistry registry_, Signer[] memory signers_, uint256 threshold_, uint64 delay_)
        EIP712("DystopiqPQMultisig", "1")
    {
        registry = registry_;
        _setConfig(signers_, threshold_, delay_);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ reads

    function signers() external view returns (Signer[] memory) {
        return _signers;
    }

    function approveDigest(uint256 id) public view returns (bytes32) {
        Proposal storage p = proposals[id];
        return _hashTypedDataV4(
            keccak256(abi.encode(APPROVE_TYPEHASH, id, p.target, p.value, p.dataHash, uint256(configNonce)))
        );
    }

    // ------------------------------------------------------------------ flow

    function propose(address target, uint256 value, bytes calldata data) external returns (uint256 id) {
        id = ++proposalCount;
        proposals[id] = Proposal({
            target: target,
            eta: 0,
            configNonce: configNonce,
            count: 0,
            executed: false,
            cancelled: false,
            value: value,
            dataHash: keccak256(data),
            approvals: 0
        });
        emit Proposed(id, target, value, data);
    }

    /// @notice Adds signer `index`'s approval. Anyone may submit it on the signer's behalf.
    function approve(uint256 id, uint256 index, bytes calldata publicKey, bytes calldata signature) external {
        Proposal storage p = proposals[id];
        if (p.target == address(0) || p.executed || p.cancelled || p.configNonce != configNonce) revert BadProposal();
        if (index >= _signers.length) revert BadKey();
        if (p.approvals & (1 << index) != 0) revert AlreadyApproved();
        Signer memory s = _signers[index];
        if (keccak256(publicKey) != s.keyHash) revert BadKey();
        bytes32 digest = approveDigest(id);
        if (!registry.verify(s.algId, publicKey, abi.encodePacked(digest), signature)) revert BadSignature();
        p.approvals |= 1 << index;
        p.count += 1;
        emit Approved(id, index, p.count);
        if (p.count == threshold) {
            p.eta = uint64(block.timestamp) + delay;
            emit Queued(id, p.eta);
        }
    }

    function execute(uint256 id, bytes calldata data) external payable nonReentrant returns (bytes memory ret) {
        Proposal storage p = proposals[id];
        if (p.executed || p.cancelled || p.configNonce != configNonce || p.count < threshold || p.eta == 0) {
            revert BadProposal();
        }
        if (block.timestamp < p.eta) revert NotReady();
        if (keccak256(data) != p.dataHash) revert BadProposal();
        p.executed = true;
        bool ok;
        (ok, ret) = p.target.call{value: p.value}(data);
        if (!ok) revert CallFailed(ret);
        emit ExecutedProposal(id);
    }

    // ------------------------------------------------------------------ self-governed settings

    function cancel(uint256 id) external onlySelf {
        proposals[id].cancelled = true;
        emit Cancelled(id);
    }

    function setConfig(Signer[] calldata signers_, uint256 threshold_, uint64 delay_) external onlySelf {
        _setConfig(signers_, threshold_, delay_);
    }

    function _setConfig(Signer[] memory signers_, uint256 threshold_, uint64 delay_) internal {
        require(signers_.length > 0 && signers_.length <= MAX_SIGNERS, "signers");
        require(threshold_ > 0 && threshold_ <= signers_.length, "threshold");
        delete _signers;
        for (uint256 i = 0; i < signers_.length; i++) {
            require(signers_[i].keyHash != bytes32(0), "empty key");
            require(registry.isActive(signers_[i].algId), "scheme not active");
            for (uint256 j = 0; j < i; j++) require(signers_[j].keyHash != signers_[i].keyHash, "duplicate");
            _signers.push(signers_[i]);
        }
        threshold = threshold_;
        delay = delay_;
        configNonce += 1;
        emit ConfigChanged(signers_.length, threshold_, delay_, configNonce);
    }
}
