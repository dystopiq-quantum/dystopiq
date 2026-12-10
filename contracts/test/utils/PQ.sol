// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vm} from "forge-std/Vm.sol";

/// @notice Calls tools/pq.mjs (noble post-quantum) through ffi to make real ML-DSA-44 keys and signatures.
library PQ {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function publicKey(bytes32 seed) internal returns (bytes memory) {
        string[] memory cmd = new string[](4);
        cmd[0] = "node";
        cmd[1] = "tools/pq.mjs";
        cmd[2] = "pk";
        cmd[3] = vm.toString(seed);
        return vm.ffi(cmd);
    }

    function sign(bytes32 seed, bytes memory message) internal returns (bytes memory) {
        string[] memory cmd = new string[](5);
        cmd[0] = "node";
        cmd[1] = "tools/pq.mjs";
        cmd[2] = "sign";
        cmd[3] = vm.toString(seed);
        cmd[4] = vm.toString(message);
        return vm.ffi(cmd);
    }

    function shake(uint256 bits, bytes memory input, uint256 len) internal returns (bytes memory) {
        string[] memory cmd = new string[](6);
        cmd[0] = "node";
        cmd[1] = "tools/pq.mjs";
        cmd[2] = "shake";
        cmd[3] = vm.toString(bits);
        cmd[4] = vm.toString(input);
        cmd[5] = vm.toString(len);
        return vm.ffi(cmd);
    }
}
