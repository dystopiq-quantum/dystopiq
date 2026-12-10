// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base, Target} from "./utils/Base.sol";
import {PQ} from "./utils/PQ.sol";
import {PQMultisig} from "../src/governance/PQMultisig.sol";

contract PQMultisigTest is Base {
    PQMultisig ms;
    bytes32[3] seeds;
    bytes[3] pks;
    Target target;

    function setUp() public {
        _deployCore();
        PQMultisig.Signer[] memory s = new PQMultisig.Signer[](3);
        for (uint256 i = 0; i < 3; i++) {
            seeds[i] = keccak256(abi.encode("council", i));
            pks[i] = PQ.publicKey(seeds[i]);
            _expand(pks[i]);
            s[i] = PQMultisig.Signer(MLDSA44, keccak256(pks[i]));
        }
        ms = new PQMultisig(registry, s, 2, 1 days);
        vm.deal(address(ms), 10 ether);
        target = new Target();
    }

    function _approve(uint256 id, uint256 i) internal {
        bytes memory sig = PQ.sign(seeds[i], abi.encodePacked(ms.approveDigest(id)));
        ms.approve(id, i, pks[i], sig);
    }

    function test_two_of_three_with_timelock() public {
        bytes memory data = abi.encodeCall(Target.hit, (99));
        uint256 id = ms.propose(address(target), 1 ether, data);
        _approve(id, 0);
        vm.expectRevert(PQMultisig.BadProposal.selector);
        ms.execute(id, data);
        uint256 g = gasleft();
        _approve(id, 2);
        emit log_named_uint("approve gas", g - gasleft());
        vm.expectRevert(PQMultisig.NotReady.selector);
        ms.execute(id, data);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        ms.execute(id, data);
        assertEq(target.last(), 99);
        assertEq(address(target).balance, 1 ether);
    }

    function test_rejects_double_and_foreign_approvals() public {
        uint256 id = ms.propose(address(target), 0, "");
        _approve(id, 1);
        bytes memory sig = PQ.sign(seeds[1], abi.encodePacked(ms.approveDigest(id)));
        vm.expectRevert(PQMultisig.AlreadyApproved.selector);
        ms.approve(id, 1, pks[1], sig);
        // signer 0's slot with signer 1's key
        vm.expectRevert(PQMultisig.BadKey.selector);
        ms.approve(id, 0, pks[1], sig);
        // signer 0's key with a signature over something else
        bytes memory wrong = PQ.sign(seeds[0], abi.encodePacked(keccak256("x")));
        vm.expectRevert(PQMultisig.BadSignature.selector);
        ms.approve(id, 0, pks[0], wrong);
    }

    function test_config_change_runs_through_itself_and_resets_approvals() public {
        uint256 pendingId = ms.propose(address(target), 0, abi.encodeCall(Target.hit, (1)));
        _approve(pendingId, 0);

        PQMultisig.Signer[] memory s = new PQMultisig.Signer[](2);
        s[0] = PQMultisig.Signer(MLDSA44, keccak256(pks[0]));
        s[1] = PQMultisig.Signer(MLDSA44, keccak256(pks[1]));
        bytes memory data = abi.encodeCall(PQMultisig.setConfig, (s, 2, 2 days));
        uint256 id = ms.propose(address(ms), 0, data);
        _approve(id, 0);
        _approve(id, 1);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        ms.execute(id, data);
        assertEq(ms.threshold(), 2);
        assertEq(ms.delay(), 2 days);
        assertEq(ms.signers().length, 2);

        bytes memory sig = PQ.sign(seeds[1], abi.encodePacked(ms.approveDigest(pendingId)));
        vm.expectRevert(PQMultisig.BadProposal.selector);
        ms.approve(pendingId, 1, pks[1], sig);
    }

    function test_settings_are_self_only() public {
        PQMultisig.Signer[] memory s = new PQMultisig.Signer[](1);
        s[0] = PQMultisig.Signer(MLDSA44, keccak256("x"));
        vm.expectRevert(PQMultisig.OnlySelf.selector);
        ms.setConfig(s, 1, 0);
    }
}
