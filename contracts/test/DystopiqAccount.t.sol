// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base, Target} from "./utils/Base.sol";
import {PQ} from "./utils/PQ.sol";
import {DystopiqAccount} from "../src/account/DystopiqAccount.sol";
import {SchemeRegistry} from "../src/registry/SchemeRegistry.sol";
import {DystopiqToken} from "../src/token/DystopiqToken.sol";

contract DystopiqAccountTest is Base {
    uint256 ownerKey = 0xA11CE;
    address owner;
    bytes32 seed = keccak256("vault key");
    bytes pk;
    DystopiqAccount acct;
    Target target;
    DystopiqToken dysq;
    address relayer = makeAddr("relayer");
    address guardian = makeAddr("guardian");
    address bob = makeAddr("bob");

    function setUp() public {
        _deployCore();
        owner = vm.addr(ownerKey);
        pk = PQ.publicKey(seed);
        _expand(pk);
        address predicted = factory.predictAddress(owner, MLDSA44, keccak256(pk), 1 ether, guardian, bytes32(0));
        acct = factory.createAccount(owner, MLDSA44, pk, 1 ether, guardian, bytes32(0));
        assertEq(address(acct), predicted, "deterministic address");
        vm.deal(address(acct), 100 ether);
        target = new Target();
        dysq = new DystopiqToken(address(acct));
    }

    // ---------------------------------------------------------------- helpers

    function _noFee() internal pure returns (DystopiqAccount.Fee memory f) {}

    function _hybrid(DystopiqAccount.Call memory c, DystopiqAccount.Fee memory f, uint256 ecKey, bytes32 pqSeed, bytes memory pqKey)
        internal
        returns (bytes memory)
    {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 d = acct.executeDigest(c, deadline, f, acct.nonce());
        return acct.executeHybrid(c, deadline, f, _ecSign(ecKey, d), pqKey, _pqSign(pqSeed, d));
    }

    function _self(bytes memory data) internal returns (bytes memory) {
        return _hybrid(DystopiqAccount.Call(address(acct), 0, data), _noFee(), ownerKey, seed, pk);
    }

    // ---------------------------------------------------------------- setup

    function test_initial_state() public view {
        assertEq(acct.owner(), owner);
        assertEq(acct.pqAlgId(), MLDSA44);
        assertEq(acct.pqKeyHash(), keccak256(pk));
        assertEq(acct.dailyLimit(), 1 ether);
        assertEq(acct.guardian(), guardian);
        assertEq(acct.nonce(), 0);
    }

    function test_cannot_reinitialize() public {
        vm.expectRevert(DystopiqAccount.AlreadyInitialized.selector);
        acct.initialize(bob, MLDSA44, bytes32(uint256(1)), 0, address(0));
    }

    function test_factory_is_idempotent() public {
        DystopiqAccount again = factory.createAccount(owner, MLDSA44, pk, 1 ether, guardian, bytes32(0));
        assertEq(address(again), address(acct));
    }

    // ---------------------------------------------------------------- hybrid

    function test_hybrid_call_with_dysq_fee() public {
        DystopiqAccount.Fee memory f = DystopiqAccount.Fee(address(dysq), 5 ether, relayer);
        uint256 g = gasleft();
        _hybrid(DystopiqAccount.Call(address(target), 2 ether, abi.encodeCall(Target.hit, (42))), f, ownerKey, seed, pk);
        emit log_named_uint("executeHybrid gas (expanded key, incl. call + fee)", g - gasleft());
        assertEq(target.last(), 42);
        assertEq(address(target).balance, 2 ether);
        assertEq(dysq.balanceOf(relayer), 5 ether);
        assertEq(acct.nonce(), 1);
    }

    function test_hybrid_rejects_wrong_ecdsa() public {
        DystopiqAccount.Call memory c = DystopiqAccount.Call(bob, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 1;
        bytes32 d = acct.executeDigest(c, deadline, _noFee(), 0);
        bytes memory ec = _ecSign(0xBAD, d);
        bytes memory pq = _pqSign(seed, d);
        vm.expectRevert(DystopiqAccount.BadECDSA.selector);
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, pq);
    }

    function test_hybrid_rejects_wrong_pq_signature() public {
        DystopiqAccount.Call memory c = DystopiqAccount.Call(bob, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 1;
        bytes32 d = acct.executeDigest(c, deadline, _noFee(), 0);
        bytes memory ec = _ecSign(ownerKey, d);
        bytes memory pq = _pqSign(seed, keccak256("something else"));
        vm.expectRevert(DystopiqAccount.BadPQSignature.selector);
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, pq);
    }

    function test_hybrid_rejects_wrong_pq_key() public {
        DystopiqAccount.Call memory c = DystopiqAccount.Call(bob, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 1;
        bytes32 d = acct.executeDigest(c, deadline, _noFee(), 0);
        bytes32 otherSeed = keccak256("attacker");
        bytes memory ec = _ecSign(ownerKey, d);
        bytes memory otherPk = PQ.publicKey(otherSeed);
        bytes memory pq = _pqSign(otherSeed, d);
        vm.expectRevert(DystopiqAccount.BadPQKey.selector);
        acct.executeHybrid(c, deadline, _noFee(), ec, otherPk, pq);
    }

    function test_hybrid_rejects_replay_and_expiry() public {
        DystopiqAccount.Call memory c = DystopiqAccount.Call(bob, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 10;
        bytes32 d = acct.executeDigest(c, deadline, _noFee(), 0);
        bytes memory ec = _ecSign(ownerKey, d);
        bytes memory pq = _pqSign(seed, d);
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, pq);
        assertEq(bob.balance, 1 ether);
        vm.expectRevert(DystopiqAccount.BadECDSA.selector); // nonce moved, digest differs
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, pq);
        vm.warp(vm.getBlockTimestamp() + 11);
        vm.expectRevert(DystopiqAccount.Expired.selector);
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, pq);
    }

    function test_settings_need_hybrid() public {
        vm.expectRevert(DystopiqAccount.OnlySelf.selector);
        acct.setDailyLimit(100 ether);
        _self(abi.encodeCall(DystopiqAccount.setDailyLimit, (3 ether)));
        assertEq(acct.dailyLimit(), 3 ether);
    }

    function test_batch() public {
        DystopiqAccount.Call[] memory calls = new DystopiqAccount.Call[](2);
        calls[0] = DystopiqAccount.Call(bob, 1 ether, "");
        calls[1] = DystopiqAccount.Call(address(target), 0, abi.encodeCall(Target.hit, (7)));
        _self(abi.encodeCall(DystopiqAccount.executeBatch, (calls)));
        assertEq(bob.balance, 1 ether);
        assertEq(target.last(), 7);
    }

    // ---------------------------------------------------------------- classic

    function _classic(address to, uint256 value) internal {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 d = acct.classicDigest(to, value, deadline, acct.nonce());
        acct.executeClassic(payable(to), value, deadline, _ecSign(ownerKey, d));
    }

    function test_classic_within_daily_limit() public {
        uint256 g = gasleft();
        _classic(bob, 0.6 ether);
        emit log_named_uint("executeClassic gas", g - gasleft());
        _classic(bob, 0.4 ether);
        assertEq(bob.balance, 1 ether);
        assertEq(acct.availableToday(), 0);
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 d = acct.classicDigest(bob, 1, deadline, acct.nonce());
        bytes memory sig = _ecSign(ownerKey, d);
        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.OverDailyLimit.selector, 0));
        acct.executeClassic(payable(bob), 1, deadline, sig);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        _classic(bob, 1 ether);
        assertEq(bob.balance, 2 ether);
    }

    function test_classic_off_when_limit_zero() public {
        _self(abi.encodeCall(DystopiqAccount.setDailyLimit, (0)));
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 d = acct.classicDigest(bob, 1, deadline, acct.nonce());
        bytes memory sig = _ecSign(ownerKey, d);
        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.OverDailyLimit.selector, 0));
        acct.executeClassic(payable(bob), 1, deadline, sig);
    }

    function test_classic_cannot_target_self() public {
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 d = acct.classicDigest(address(acct), 0, deadline, 0);
        bytes memory sig = _ecSign(ownerKey, d);
        vm.expectRevert(DystopiqAccount.ClassicNotAllowed.selector);
        acct.executeClassic(payable(address(acct)), 0, deadline, sig);
    }

    // ---------------------------------------------------------------- sessions

    uint256 sessionKey = 0x5E55;

    function _authorize(uint64 ttl) internal returns (address key) {
        key = vm.addr(sessionKey);
        _self(
            abi.encodeCall(
                DystopiqAccount.authorizeSession,
                (key, address(target), Target.hit.selector, uint64(vm.getBlockTimestamp()) + ttl, 1 ether, 3 ether)
            )
        );
    }

    function _sessionCall(address key, uint256 value, bytes memory data) internal returns (bytes memory) {
        DystopiqAccount.Call memory c = DystopiqAccount.Call(address(target), value, data);
        uint256 deadline = vm.getBlockTimestamp() + 60;
        bytes32 d = acct.sessionDigest(key, c, acct.sessionOf(key).nonce, deadline);
        return acct.executeSession(key, c, deadline, _ecSign(sessionKey, d));
    }

    function test_session_happy_path_and_limits() public {
        address key = _authorize(15 minutes);
        uint256 g = gasleft();
        _sessionCall(key, 1 ether, abi.encodeCall(Target.hit, (1)));
        emit log_named_uint("executeSession gas", g - gasleft());
        _sessionCall(key, 1 ether, abi.encodeCall(Target.hit, (2)));
        assertEq(target.last(), 2);

        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.SessionDenied.selector, "value"));
        this.callSession(key, 2 ether, abi.encodeCall(Target.hit, (3)));
        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.SessionDenied.selector, "selector"));
        this.callSession(key, 0, abi.encodeCall(Target.other, (3)));

        _sessionCall(key, 1 ether, abi.encodeCall(Target.hit, (3)));
        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.SessionDenied.selector, "budget"));
        this.callSession(key, 1, abi.encodeCall(Target.hit, (4)));
    }

    function callSession(address key, uint256 value, bytes memory data) external returns (bytes memory) {
        return _sessionCall(key, value, data);
    }

    function test_session_expires_and_revokes() public {
        address key = _authorize(15 minutes);
        vm.warp(vm.getBlockTimestamp() + 15 minutes);
        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.SessionDenied.selector, "expired"));
        this.callSession(key, 0, abi.encodeCall(Target.hit, (1)));

        key = _authorize(1 hours);
        vm.prank(key);
        acct.revokeSession(key);
        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.SessionDenied.selector, "inactive"));
        this.callSession(key, 0, abi.encodeCall(Target.hit, (1)));
    }

    function test_owner_change_clears_sessions() public {
        address key = _authorize(1 hours);
        _self(abi.encodeCall(DystopiqAccount.setOwner, (bob)));
        vm.expectRevert(abi.encodeWithSelector(DystopiqAccount.SessionDenied.selector, "inactive"));
        this.callSession(key, 0, abi.encodeCall(Target.hit, (1)));
    }

    // ---------------------------------------------------------------- rotation

    function test_rotate_pq_key_keeps_address() public {
        bytes32 newSeed = keccak256("rotated key");
        bytes memory newPk = PQ.publicKey(newSeed);
        _expand(newPk);
        // the rotation runs inside executeHybrid, after the nonce moved on
        bytes32 rd = acct.rotateDigest(MLDSA44, keccak256(newPk), acct.nonce() + 1);
        bytes memory proof = _pqSign(newSeed, rd);
        address before = address(acct);
        _self(abi.encodeCall(DystopiqAccount.rotatePQKey, (MLDSA44, newPk, proof)));
        assertEq(acct.pqKeyHash(), keccak256(newPk));
        assertEq(address(acct), before);

        // old key no longer works, new key does
        DystopiqAccount.Call memory c = DystopiqAccount.Call(bob, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 1;
        bytes32 d = acct.executeDigest(c, deadline, _noFee(), acct.nonce());
        bytes memory ec = _ecSign(ownerKey, d);
        bytes memory oldSig = _pqSign(seed, d);
        vm.expectRevert(DystopiqAccount.BadPQKey.selector);
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, oldSig);
        acct.executeHybrid(c, deadline, _noFee(), ec, newPk, _pqSign(newSeed, d));
        assertEq(bob.balance, 1 ether);
    }

    function test_rotate_requires_proof_from_new_key() public {
        bytes memory newPk = PQ.publicKey(keccak256("rotated key"));
        bytes memory wrongProof = _pqSign(seed, bytes32(uint256(1)));
        DystopiqAccount.Call memory c =
            DystopiqAccount.Call(address(acct), 0, abi.encodeCall(DystopiqAccount.rotatePQKey, (MLDSA44, newPk, wrongProof)));
        uint256 deadline = vm.getBlockTimestamp() + 1;
        bytes32 d = acct.executeDigest(c, deadline, _noFee(), 0);
        bytes memory ec = _ecSign(ownerKey, d);
        bytes memory pq = _pqSign(seed, d);
        vm.expectRevert(); // CallFailed(BadPQSignature)
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, pq);
    }

    // ---------------------------------------------------------------- recovery

    function test_guardian_recovery_after_delay() public {
        uint256 newKey = 0xB0B;
        bytes32 newSeed = keccak256("recovered");
        bytes memory newPk = PQ.publicKey(newSeed);
        _expand(newPk);
        vm.prank(guardian);
        acct.startRecovery(vm.addr(newKey), MLDSA44, keccak256(newPk));
        vm.expectRevert();
        acct.completeRecovery();
        vm.warp(vm.getBlockTimestamp() + 3 days);
        acct.completeRecovery();
        assertEq(acct.owner(), vm.addr(newKey));
        _hybrid(DystopiqAccount.Call(bob, 1 ether, ""), _noFee(), newKey, newSeed, newPk);
        assertEq(bob.balance, 1 ether);
    }

    function test_owner_cancels_recovery() public {
        vm.prank(guardian);
        acct.startRecovery(bob, MLDSA44, keccak256("x"));
        _self(abi.encodeCall(DystopiqAccount.cancelRecovery, ()));
        vm.warp(vm.getBlockTimestamp() + 4 days);
        vm.expectRevert(DystopiqAccount.NoRecovery.selector);
        acct.completeRecovery();
    }

    function test_only_guardian_starts_recovery() public {
        vm.expectRevert(DystopiqAccount.OnlyGuardian.selector);
        acct.startRecovery(bob, MLDSA44, keccak256("x"));
    }

    // ---------------------------------------------------------------- ERC-1271 and registry

    function test_erc1271_hybrid() public {
        bytes32 h = keccak256("order #1");
        bytes32 d = acct.messageDigest(h);
        bytes memory sig = abi.encode(_ecSign(ownerKey, d), pk, _pqSign(seed, d));
        assertEq(acct.isValidSignature(h, sig), bytes4(0x1626ba7e));
        bytes memory bad = abi.encode(_ecSign(0xBAD, d), pk, _pqSign(seed, d));
        assertEq(acct.isValidSignature(h, bad), bytes4(0xffffffff));
    }

    function test_disabled_scheme_blocks_hybrid() public {
        vm.prank(gov);
        registry.disableNow(MLDSA44);
        DystopiqAccount.Call memory c = DystopiqAccount.Call(bob, 1 ether, "");
        uint256 deadline = vm.getBlockTimestamp() + 1;
        bytes32 d = acct.executeDigest(c, deadline, _noFee(), 0);
        bytes memory ec = _ecSign(ownerKey, d);
        bytes memory pq = _pqSign(seed, d);
        vm.expectRevert(abi.encodeWithSelector(SchemeRegistry.SchemeNotUsable.selector, MLDSA44));
        acct.executeHybrid(c, deadline, _noFee(), ec, pk, pq);
    }
}
