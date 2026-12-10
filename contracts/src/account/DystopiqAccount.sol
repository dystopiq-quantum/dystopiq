// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {SchemeRegistry} from "../registry/SchemeRegistry.sol";

/// @title DystopiqAccount
/// @notice A smart account for Elysium that stays safe after elliptic curves fall.
///
///         Three ways to act, from strongest to most convenient:
///         1. Hybrid (executeHybrid): ECDSA + a post-quantum signature (ML-DSA-44 by default).
///            Required for anything that is not a plain small transfer, including all settings.
///         2. Classic (executeClassic): ECDSA alone, only for native transfers within a daily
///            limit chosen by the owner. Set the limit to 0 to switch this path off.
///         3. Session (executeSession): a short-lived ECDSA key, scoped to one target, one
///            function selector, a value cap and an expiry. Built for trading at full speed.
///
///         The address never changes: keys rotate in place, and a guardian can recover the
///         account after a delay that the owner can interrupt.
/// @dev Deployed as EIP-1167 clones by DystopiqAccountFactory. The post-quantum public key is
///      not stored, only its keccak256; callers pass the key with each hybrid call.
contract DystopiqAccount is EIP712, IERC1271, ReentrancyGuard {
    using SafeERC20 for IERC20;

    // ------------------------------------------------------------------ types

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    /// @notice Optional payment to whoever submits the transaction, for gas abstraction.
    /// @dev token == address(0) pays in the native coin. relayer == address(0) pays msg.sender.
    struct Fee {
        address token;
        uint256 amount;
        address relayer;
    }

    struct Session {
        address target;
        bytes4 selector; // 0x00000000 allows any calldata on target
        uint64 expiry;
        uint64 nonce;
        uint128 maxValuePerCall;
        uint128 valueBudget;
        bool active;
    }

    struct Recovery {
        address newOwner;
        uint16 newAlgId;
        bytes32 newKeyHash;
        uint64 eta;
    }

    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address target,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline,uint16 pqAlgId,address feeToken,uint256 feeAmount,address relayer)"
    );
    bytes32 public constant CLASSIC_TYPEHASH =
        keccak256("Classic(address to,uint256 value,uint256 nonce,uint256 deadline)");
    bytes32 public constant SESSION_TYPEHASH = keccak256(
        "SessionCall(address key,address target,uint256 value,bytes32 dataHash,uint64 nonce,uint256 deadline)"
    );
    bytes32 public constant ROTATE_TYPEHASH = keccak256("RotateKey(uint16 algId,bytes32 keyHash,uint256 nonce)");
    bytes32 public constant MESSAGE_TYPEHASH = keccak256("Message(bytes32 hash)");

    uint64 public constant RECOVERY_DELAY = 3 days;

    SchemeRegistry public immutable registry;

    // ------------------------------------------------------------------ storage

    bool public initialized;
    address public owner; // ECDSA key
    uint16 public pqAlgId;
    bytes32 public pqKeyHash;
    uint256 public nonce;

    uint256 public dailyLimit;
    uint256 public spentToday;
    uint64 public dayStart;

    address public guardian;
    Recovery public pendingRecovery;

    uint256 public sessionEpoch;
    mapping(uint256 => mapping(address => Session)) internal _sessions;

    // ------------------------------------------------------------------ events and errors

    event Initialized(address indexed owner, uint16 pqAlgId, bytes32 pqKeyHash, uint256 dailyLimit, address guardian);
    event Executed(uint8 indexed path, address indexed target, uint256 value, bytes4 selector, uint256 nonce);
    event FeePaid(address indexed token, address indexed relayer, uint256 amount);
    event OwnerChanged(address indexed newOwner);
    event PQKeyRotated(uint16 algId, bytes32 keyHash);
    event DailyLimitChanged(uint256 limit);
    event GuardianChanged(address indexed guardian);
    event SessionAuthorized(address indexed key, address target, bytes4 selector, uint64 expiry, uint128 maxValuePerCall, uint128 valueBudget);
    event SessionRevoked(address indexed key);
    event SessionsCleared(uint256 epoch);
    event RecoveryStarted(address newOwner, uint16 newAlgId, bytes32 newKeyHash, uint64 eta);
    event RecoveryCancelled();
    event RecoveryCompleted(address newOwner, uint16 newAlgId, bytes32 newKeyHash);

    error AlreadyInitialized();
    error OnlySelf();
    error OnlyGuardian();
    error Expired();
    error BadECDSA();
    error BadPQKey();
    error BadPQSignature();
    error SchemeNotActive(uint16 algId);
    error OverDailyLimit(uint256 available);
    error ClassicNotAllowed();
    error SessionDenied(string reason);
    error NoRecovery();
    error RecoveryNotReady(uint64 eta);
    error CallFailed(bytes reason);

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(SchemeRegistry registry_) EIP712("DystopiqAccount", "1") {
        registry = registry_;
        initialized = true; // the implementation itself can never be used
    }

    /// @notice Called once by the factory in the same transaction as deployment.
    function initialize(address owner_, uint16 algId, bytes32 keyHash, uint256 dailyLimit_, address guardian_)
        external
    {
        if (initialized) revert AlreadyInitialized();
        if (!registry.isActive(algId)) revert SchemeNotActive(algId);
        require(owner_ != address(0) && keyHash != bytes32(0), "bad init");
        initialized = true;
        owner = owner_;
        pqAlgId = algId;
        pqKeyHash = keyHash;
        dailyLimit = dailyLimit_;
        guardian = guardian_;
        dayStart = uint64(block.timestamp);
        emit Initialized(owner_, algId, keyHash, dailyLimit_, guardian_);
    }

    receive() external payable {}

    // ------------------------------------------------------------------ 1. hybrid

    function executeDigest(Call calldata call, uint256 deadline, Fee calldata fee, uint256 nonce_)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    EXECUTE_TYPEHASH,
                    call.target,
                    call.value,
                    keccak256(call.data),
                    nonce_,
                    deadline,
                    pqAlgId,
                    fee.token,
                    fee.amount,
                    fee.relayer
                )
            )
        );
    }

    /// @notice Executes any call after checking both the ECDSA and the post-quantum signature.
    /// @param pqPublicKey The full post-quantum public key; must hash to pqKeyHash.
    function executeHybrid(
        Call calldata call,
        uint256 deadline,
        Fee calldata fee,
        bytes calldata ecdsaSig,
        bytes calldata pqPublicKey,
        bytes calldata pqSig
    ) external payable nonReentrant returns (bytes memory result) {
        if (block.timestamp > deadline) revert Expired();
        uint256 n = nonce;
        bytes32 digest = executeDigest(call, deadline, fee, n);
        _checkHybrid(digest, ecdsaSig, pqPublicKey, pqSig);
        nonce = n + 1;
        _payFee(fee);
        result = _call(call.target, call.value, call.data);
        emit Executed(1, call.target, call.value, _selector(call.data), n);
    }

    /// @notice Runs several calls in one hybrid-signed transaction. Only reachable through executeHybrid.
    function executeBatch(Call[] calldata calls) external onlySelf returns (bytes[] memory results) {
        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            results[i] = _call(calls[i].target, calls[i].value, calls[i].data);
        }
    }

    // ------------------------------------------------------------------ 2. classic

    function classicDigest(address to, uint256 value, uint256 deadline, uint256 nonce_) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(CLASSIC_TYPEHASH, to, value, nonce_, deadline)));
    }

    /// @notice Native-coin transfer signed with ECDSA only, capped by the daily limit.
    function executeClassic(address payable to, uint256 value, uint256 deadline, bytes calldata ecdsaSig)
        external
        nonReentrant
    {
        if (block.timestamp > deadline) revert Expired();
        if (to == address(this) || to == address(0)) revert ClassicNotAllowed();
        uint256 n = nonce;
        if (ECDSA.recover(classicDigest(to, value, deadline, n), ecdsaSig) != owner) revert BadECDSA();
        _rollDay();
        uint256 available = dailyLimit > spentToday ? dailyLimit - spentToday : 0;
        if (value > available) revert OverDailyLimit(available);
        spentToday += value;
        nonce = n + 1;
        _call(to, value, "");
        emit Executed(2, to, value, bytes4(0), n);
    }

    function availableToday() external view returns (uint256) {
        if (block.timestamp >= dayStart + 1 days) return dailyLimit;
        return dailyLimit > spentToday ? dailyLimit - spentToday : 0;
    }

    // ------------------------------------------------------------------ 3. sessions

    function sessionOf(address key) external view returns (Session memory) {
        return _sessions[sessionEpoch][key];
    }

    function sessionDigest(address key, Call calldata call, uint64 sessionNonce, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(SESSION_TYPEHASH, key, call.target, call.value, keccak256(call.data), sessionNonce, deadline)
            )
        );
    }

    /// @notice A scoped, expiring key signs the call. No post-quantum signature needed per call.
    function executeSession(address key, Call calldata call, uint256 deadline, bytes calldata sig)
        external
        nonReentrant
        returns (bytes memory result)
    {
        if (block.timestamp > deadline) revert Expired();
        Session storage s = _sessions[sessionEpoch][key];
        if (!s.active) revert SessionDenied("inactive");
        if (block.timestamp >= s.expiry) revert SessionDenied("expired");
        if (call.target != s.target || call.target == address(this)) revert SessionDenied("target");
        if (s.selector != bytes4(0)) {
            if (call.data.length < 4 || bytes4(call.data[:4]) != s.selector) revert SessionDenied("selector");
        }
        if (call.value > s.maxValuePerCall) revert SessionDenied("value");
        if (call.value > s.valueBudget) revert SessionDenied("budget");
        uint64 sn = s.nonce;
        if (ECDSA.recover(sessionDigest(key, call, sn, deadline), sig) != key) revert BadECDSA();
        s.nonce = sn + 1;
        s.valueBudget -= uint128(call.value);
        result = _call(call.target, call.value, call.data);
        emit Executed(3, call.target, call.value, _selector(call.data), sn);
    }

    // ------------------------------------------------------------------ settings (hybrid only)

    function authorizeSession(
        address key,
        address target,
        bytes4 selector,
        uint64 expiry,
        uint128 maxValuePerCall,
        uint128 valueBudget
    ) external onlySelf {
        require(key != address(0) && target != address(0) && target != address(this), "bad session");
        require(expiry > block.timestamp, "expiry in past");
        _sessions[sessionEpoch][key] = Session(target, selector, expiry, 0, maxValuePerCall, valueBudget, true);
        emit SessionAuthorized(key, target, selector, expiry, maxValuePerCall, valueBudget);
    }

    /// @notice The account or the session key itself can end a session at any time.
    function revokeSession(address key) external {
        if (msg.sender != address(this) && msg.sender != key) revert OnlySelf();
        _sessions[sessionEpoch][key].active = false;
        emit SessionRevoked(key);
    }

    function clearAllSessions() external onlySelf {
        _clearSessions();
    }

    /// @notice Moves to a new post-quantum key on the same address. The new key must sign too.
    function rotatePQKey(uint16 newAlgId, bytes calldata newPublicKey, bytes calldata proofSig) external onlySelf {
        if (!registry.isActive(newAlgId)) revert SchemeNotActive(newAlgId);
        if (newPublicKey.length != registry.publicKeyLength(newAlgId)) revert BadPQKey();
        bytes32 keyHash = keccak256(newPublicKey);
        bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(ROTATE_TYPEHASH, newAlgId, keyHash, nonce)));
        if (!registry.verify(newAlgId, newPublicKey, abi.encodePacked(digest), proofSig)) revert BadPQSignature();
        pqAlgId = newAlgId;
        pqKeyHash = keyHash;
        emit PQKeyRotated(newAlgId, keyHash);
    }

    function rotateDigest(uint16 algId, bytes32 keyHash, uint256 nonce_) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(ROTATE_TYPEHASH, algId, keyHash, nonce_)));
    }

    function setOwner(address newOwner) external onlySelf {
        require(newOwner != address(0), "zero owner");
        owner = newOwner;
        _clearSessions();
        emit OwnerChanged(newOwner);
    }

    function setDailyLimit(uint256 limit) external onlySelf {
        dailyLimit = limit;
        emit DailyLimitChanged(limit);
    }

    function setGuardian(address guardian_) external onlySelf {
        guardian = guardian_;
        emit GuardianChanged(guardian_);
    }

    // ------------------------------------------------------------------ recovery

    /// @notice The guardian proposes new keys. They take effect after RECOVERY_DELAY.
    function startRecovery(address newOwner, uint16 newAlgId, bytes32 newKeyHash) external {
        if (msg.sender != guardian || guardian == address(0)) revert OnlyGuardian();
        if (!registry.isActive(newAlgId)) revert SchemeNotActive(newAlgId);
        require(newOwner != address(0) && newKeyHash != bytes32(0), "bad recovery");
        uint64 eta = uint64(block.timestamp) + RECOVERY_DELAY;
        pendingRecovery = Recovery(newOwner, newAlgId, newKeyHash, eta);
        emit RecoveryStarted(newOwner, newAlgId, newKeyHash, eta);
    }

    /// @notice The owner, still holding both keys, stops a recovery.
    function cancelRecovery() external onlySelf {
        if (pendingRecovery.eta == 0) revert NoRecovery();
        delete pendingRecovery;
        emit RecoveryCancelled();
    }

    /// @notice Anyone can finish a recovery once the delay has passed.
    function completeRecovery() external {
        Recovery memory r = pendingRecovery;
        if (r.eta == 0) revert NoRecovery();
        if (block.timestamp < r.eta) revert RecoveryNotReady(r.eta);
        delete pendingRecovery;
        owner = r.newOwner;
        pqAlgId = r.newAlgId;
        pqKeyHash = r.newKeyHash;
        _clearSessions();
        emit RecoveryCompleted(r.newOwner, r.newAlgId, r.newKeyHash);
    }

    // ------------------------------------------------------------------ ERC-1271

    /// @notice Hybrid ERC-1271: signature = abi.encode(ecdsaSig, pqPublicKey, pqSig) over
    ///         the EIP-712 digest of Message(hash) for this account.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (bytes memory ecdsaSig, bytes memory pk, bytes memory pqSig) = abi.decode(signature, (bytes, bytes, bytes));
        bytes32 digest = messageDigest(hash);
        (address rec, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, ecdsaSig);
        if (err != ECDSA.RecoverError.NoError || rec != owner) return 0xffffffff;
        if (keccak256(pk) != pqKeyHash || !registry.isUsable(pqAlgId)) return 0xffffffff;
        if (!registry.verify(pqAlgId, pk, abi.encodePacked(digest), pqSig)) return 0xffffffff;
        return IERC1271.isValidSignature.selector;
    }

    function messageDigest(bytes32 hash) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(MESSAGE_TYPEHASH, hash)));
    }

    // ------------------------------------------------------------------ token receivers

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == type(IERC1271).interfaceId || id == 0x150b7a02 || id == 0x4e2312e0;
    }

    // ------------------------------------------------------------------ internal

    function _checkHybrid(bytes32 digest, bytes calldata ecdsaSig, bytes calldata pk, bytes calldata pqSig) internal view {
        if (ECDSA.recover(digest, ecdsaSig) != owner) revert BadECDSA();
        if (keccak256(pk) != pqKeyHash) revert BadPQKey();
        if (!registry.verify(pqAlgId, pk, abi.encodePacked(digest), pqSig)) revert BadPQSignature();
    }

    function _payFee(Fee calldata fee) internal {
        if (fee.amount == 0) return;
        address to = fee.relayer == address(0) ? msg.sender : fee.relayer;
        if (fee.token == address(0)) {
            (bool ok,) = payable(to).call{value: fee.amount}("");
            require(ok, "fee transfer failed");
        } else {
            IERC20(fee.token).safeTransfer(to, fee.amount);
        }
        emit FeePaid(fee.token, to, fee.amount);
    }

    function _call(address target, uint256 value, bytes memory data) internal returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(ret);
        return ret;
    }

    function _rollDay() internal {
        if (block.timestamp >= dayStart + 1 days) {
            dayStart = uint64(block.timestamp);
            spentToday = 0;
        }
    }

    function _clearSessions() internal {
        sessionEpoch += 1;
        emit SessionsCleared(sessionEpoch);
    }

    function _selector(bytes calldata data) internal pure returns (bytes4) {
        return data.length >= 4 ? bytes4(data[:4]) : bytes4(0);
    }
}
