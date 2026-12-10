// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Base} from "./utils/Base.sol";
import {SchemeRegistry} from "../src/registry/SchemeRegistry.sol";
import {MLDSA44Verifier} from "../src/pq/MLDSA44Verifier.sol";

contract SchemeRegistryTest is Base {
    function setUp() public {
        _deployCore();
    }

    function test_bootstrap() public view {
        (address v, SchemeRegistry.Status s) = registry.schemeOf(MLDSA44);
        assertEq(v, address(verifier));
        assertEq(uint8(s), uint8(SchemeRegistry.Status.Active));
        assertEq(registry.publicKeyLength(MLDSA44), 1312);
        assertEq(registry.allSchemeIds().length, 1);
    }

    function test_changes_wait_for_timelock() public {
        MLDSA44Verifier v2 = new MLDSA44Verifier();
        vm.prank(gov);
        registry.queue(MLDSA44, address(v2), SchemeRegistry.Status.Deprecated);
        vm.expectRevert();
        registry.applyChange(MLDSA44);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        registry.applyChange(MLDSA44);
        (address v, SchemeRegistry.Status s) = registry.schemeOf(MLDSA44);
        assertEq(v, address(v2));
        assertEq(uint8(s), uint8(SchemeRegistry.Status.Deprecated));
        assertTrue(registry.isUsable(MLDSA44));
        assertFalse(registry.isActive(MLDSA44));
    }

    function test_rejects_mismatched_verifier() public {
        vm.prank(gov);
        vm.expectRevert(SchemeRegistry.BadVerifier.selector);
        registry.queue(0x0102, address(verifier), SchemeRegistry.Status.Active); // verifier is 0x0101
    }

    function test_only_owner() public {
        vm.expectRevert();
        registry.disableNow(MLDSA44);
        vm.prank(gov);
        registry.disableNow(MLDSA44);
        assertFalse(registry.isUsable(MLDSA44));
        vm.expectRevert(abi.encodeWithSelector(SchemeRegistry.SchemeNotUsable.selector, MLDSA44));
        registry.verify(MLDSA44, "", "", "");
    }
}
