// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {IGovernor} from "@openzeppelin/contracts/governance/IGovernor.sol";
import {DystopiqToken} from "../src/token/DystopiqToken.sol";
import {DystopiqGovernor} from "../src/governance/DystopiqGovernor.sol";
import {SchemeRegistry} from "../src/registry/SchemeRegistry.sol";
import {MLDSA44Verifier} from "../src/pq/MLDSA44Verifier.sol";

contract GovernanceTest is Test {
    DystopiqToken dysq;
    TimelockController timelock;
    DystopiqGovernor governor;
    SchemeRegistry registry;
    address holder = makeAddr("holder");
    address council = makeAddr("council");

    function setUp() public {
        dysq = new DystopiqToken(holder);
        address[] memory none = new address[](0);
        address[] memory anyone = new address[](1); // address(0) = open executor
        timelock = new TimelockController(2 days, none, anyone, address(this));
        governor = new DystopiqGovernor(dysq, timelock, 1, 50, 1_000_000 ether);
        timelock.grantRole(timelock.PROPOSER_ROLE(), address(governor));
        timelock.grantRole(timelock.CANCELLER_ROLE(), address(governor));
        timelock.grantRole(timelock.CANCELLER_ROLE(), council); // post-quantum council veto
        timelock.renounceRole(timelock.DEFAULT_ADMIN_ROLE(), address(this));
        registry = new SchemeRegistry(address(timelock), 2 days, new uint16[](0), new address[](0));
        vm.prank(holder);
        dysq.delegate(holder);
        vm.roll(block.number + 1);
    }

    function test_supply_and_metadata() public view {
        assertEq(dysq.totalSupply(), 1_000_000_000 ether);
        assertEq(dysq.symbol(), "DYSQ");
        assertEq(dysq.balanceOf(holder), dysq.MAX_SUPPLY());
    }

    function _proposal() internal returns (address[] memory t, uint256[] memory v, bytes[] memory c, string memory d) {
        MLDSA44Verifier ver = new MLDSA44Verifier();
        t = new address[](1);
        v = new uint256[](1);
        c = new bytes[](1);
        t[0] = address(registry);
        c[0] = abi.encodeCall(SchemeRegistry.queue, (0x0101, address(ver), SchemeRegistry.Status.Active));
        d = "Add ML-DSA-44 to the scheme registry";
    }

    function test_dysq_holders_govern_the_registry() public {
        (address[] memory t, uint256[] memory v, bytes[] memory c, string memory d) = _proposal();
        vm.prank(holder);
        uint256 id = governor.propose(t, v, c, d);
        vm.roll(vm.getBlockNumber() + 2);
        vm.prank(holder);
        governor.castVote(id, 1);
        vm.roll(vm.getBlockNumber() + 51);
        governor.queue(t, v, c, keccak256(bytes(d)));
        vm.warp(vm.getBlockTimestamp() + 2 days + 1);
        governor.execute(t, v, c, keccak256(bytes(d)));
        (, , uint64 eta) = registry.pending(0x0101);
        assertGt(eta, 0, "change queued in registry");
    }

    function test_council_can_veto_in_timelock() public {
        (address[] memory t, uint256[] memory v, bytes[] memory c, string memory d) = _proposal();
        vm.prank(holder);
        uint256 id = governor.propose(t, v, c, d);
        vm.roll(vm.getBlockNumber() + 2);
        vm.prank(holder);
        governor.castVote(id, 1);
        vm.roll(vm.getBlockNumber() + 51);
        governor.queue(t, v, c, keccak256(bytes(d)));
        bytes32 opId = timelock.hashOperationBatch(t, v, c, bytes32(0), bytes20(address(governor)) ^ keccak256(bytes(d)));
        vm.prank(council);
        timelock.cancel(opId);
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert();
        governor.execute(t, v, c, keccak256(bytes(d)));
    }
}
