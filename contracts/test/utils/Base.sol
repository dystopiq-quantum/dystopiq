// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "../../src/pq/MLDSA44Verifier.sol";
import {SchemeRegistry} from "../../src/registry/SchemeRegistry.sol";
import {DystopiqAccount} from "../../src/account/DystopiqAccount.sol";
import {DystopiqAccountFactory} from "../../src/account/DystopiqAccountFactory.sol";
import {PQ} from "./PQ.sol";

contract Target {
    uint256 public last;
    event Hit(address from, uint256 value, uint256 x);

    function hit(uint256 x) external payable {
        last = x;
        emit Hit(msg.sender, msg.value, x);
    }

    function other(uint256 x) external {
        last = x + 1000;
    }
}

abstract contract Base is Test {
    uint16 constant MLDSA44 = 0x0101;
    MLDSA44Verifier verifier;
    SchemeRegistry registry;
    DystopiqAccountFactory factory;

    address gov = makeAddr("governance");

    function _deployCore() internal {
        verifier = new MLDSA44Verifier();
        uint16[] memory ids = new uint16[](1);
        ids[0] = MLDSA44;
        address[] memory vs = new address[](1);
        vs[0] = address(verifier);
        registry = new SchemeRegistry(gov, 2 days, ids, vs);
        factory = new DystopiqAccountFactory(registry);
    }

    function _expand(bytes memory pk) internal {
        for (uint256 r = 0; r < 4; r++) verifier.expandKey(pk, r);
    }

    function _pqSign(bytes32 seed, bytes32 digest) internal returns (bytes memory) {
        return PQ.sign(seed, abi.encodePacked(digest));
    }

    function _ecSign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }
}
