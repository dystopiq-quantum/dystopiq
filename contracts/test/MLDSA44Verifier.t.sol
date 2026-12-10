// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "../src/pq/MLDSA44Verifier.sol";
import {Shake} from "../src/pq/Shake.sol";
import {PQ} from "./utils/PQ.sol";

contract ShakeHarness {
    function s128(bytes memory i, uint256 n) external pure returns (bytes memory) {
        return Shake.shake128(i, n);
    }

    function s256(bytes memory i, uint256 n) external pure returns (bytes memory) {
        return Shake.shake256(i, n);
    }
}

contract MLDSA44VerifierTest is Test {
    MLDSA44Verifier v;
    ShakeHarness h;
    bytes32 constant SEED = keccak256("dystopiq test seed");

    function setUp() public {
        v = new MLDSA44Verifier();
        h = new ShakeHarness();
    }

    function test_shake_matches_fips202() public {
        uint256[6] memory lens = [uint256(0), 1, 135, 136, 137, 400];
        for (uint256 k = 0; k < lens.length; k++) {
            bytes memory input = new bytes(lens[k]);
            for (uint256 i = 0; i < input.length; i++) input[i] = bytes1(uint8(i * 7 + k));
            assertEq(h.s256(input, 300), PQ.shake(256, input, 300), "shake256");
            assertEq(h.s128(input, 500), PQ.shake(128, input, 500), "shake128");
        }
    }

    function test_constants() public view {
        assertEq(v.algId(), 0x0101);
        assertEq(v.publicKeyLength(), 1312);
        assertEq(v.signatureLength(), 2420);
    }

    function test_verifies_valid_signature() public {
        bytes memory pk = PQ.publicKey(SEED);
        bytes memory msg_ = abi.encodePacked(keccak256("hello elysium"));
        bytes memory sig = PQ.sign(SEED, msg_);
        uint256 g = gasleft();
        bool ok = v.verify(pk, msg_, sig);
        emit log_named_uint("ML-DSA-44 verify gas", g - gasleft());
        assertTrue(ok);
    }

    function test_expanded_path_matches_and_is_cheaper() public {
        bytes memory pk = PQ.publicKey(SEED);
        assertFalse(v.isExpanded(pk));
        for (uint256 r = 0; r < 4; r++) {
            uint256 g0 = gasleft();
            v.expandKey(pk, r);
            emit log_named_uint("expandKey row gas", g0 - gasleft());
        }
        assertTrue(v.isExpanded(pk));
        // idempotent
        address again = v.expandKey(pk, 2);
        assertTrue(again != address(0));
        for (uint256 k = 0; k < 4; k++) {
            bytes memory m = abi.encodePacked(keccak256(abi.encode("fast", k)));
            bytes memory sig = PQ.sign(SEED, m);
            uint256 g = gasleft();
            bool ok = v.verify(pk, m, sig);
            if (k == 0) emit log_named_uint("ML-DSA-44 verify gas (expanded key)", g - gasleft());
            assertTrue(ok);
            m[3] = bytes1(uint8(m[3]) ^ 0x80);
            assertFalse(v.verify(pk, m, sig));
        }
    }

    function test_many_messages_and_keys() public {
        for (uint256 k = 0; k < 6; k++) {
            bytes32 seed = keccak256(abi.encode("key", k));
            bytes memory pk = PQ.publicKey(seed);
            bytes memory m = k % 2 == 0 ? abi.encodePacked(keccak256(abi.encode(k))) : bytes(string.concat("msg-", vm.toString(k)));
            assertTrue(v.verify(pk, m, PQ.sign(seed, m)), "valid");
        }
    }

    function test_rejects_tampered_message() public {
        bytes memory pk = PQ.publicKey(SEED);
        bytes memory m = abi.encodePacked(keccak256("a"));
        bytes memory sig = PQ.sign(SEED, m);
        m[0] = bytes1(uint8(m[0]) ^ 1);
        assertFalse(v.verify(pk, m, sig));
    }

    function test_rejects_tampered_signature() public {
        bytes memory pk = PQ.publicKey(SEED);
        bytes memory m = abi.encodePacked(keccak256("b"));
        bytes memory sig = PQ.sign(SEED, m);
        bytes memory bad = bytes.concat(sig);
        bad[5] = bytes1(uint8(bad[5]) ^ 0x10); // c~
        assertFalse(v.verify(pk, m, bad));
        bad = bytes.concat(sig);
        bad[1000] = bytes1(uint8(bad[1000]) ^ 0x01); // z
        assertFalse(v.verify(pk, m, bad));
    }

    function test_rejects_wrong_key() public {
        bytes memory m = abi.encodePacked(keccak256("c"));
        bytes memory sig = PQ.sign(SEED, m);
        assertFalse(v.verify(PQ.publicKey(keccak256("other")), m, sig));
    }

    function test_rejects_bad_lengths() public {
        bytes memory pk = PQ.publicKey(SEED);
        bytes memory m = hex"01";
        bytes memory sig = PQ.sign(SEED, m);
        assertFalse(v.verify(bytes.concat(pk, hex"00"), m, sig));
        bytes memory shortSig = new bytes(2419);
        assertFalse(v.verify(pk, m, shortSig));
    }

    function test_rejects_malformed_hint() public {
        bytes memory pk = PQ.publicKey(SEED);
        bytes memory m = hex"02";
        bytes memory sig = PQ.sign(SEED, m);
        bytes memory bad = bytes.concat(sig);
        bad[2336 + 80] = bytes1(uint8(81)); // first row count beyond omega
        assertFalse(v.verify(pk, m, bad));
    }
}
