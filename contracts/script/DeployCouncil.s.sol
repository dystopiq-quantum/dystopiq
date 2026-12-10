// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {PQMultisig} from "../src/governance/PQMultisig.sol";
import {SchemeRegistry} from "../src/registry/SchemeRegistry.sol";

/// @notice Deploys a post-quantum multisig (security council or team treasury).
///
///   PRIVATE_KEY        deployer key
///   REGISTRY           SchemeRegistry address
///   SIGNER_KEY_HASHES  comma-separated keccak256 hashes of each signer's ML-DSA-44 public key
///                      (the SDK prints them: `npx dystopiq keyhash`)
///   THRESHOLD          approvals needed
///   DELAY              seconds between reaching the threshold and execution [172800]
contract DeployCouncil is Script {
    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        SchemeRegistry registry = SchemeRegistry(vm.envAddress("REGISTRY"));
        bytes32[] memory hashes = vm.envBytes32("SIGNER_KEY_HASHES", ",");
        uint256 threshold = vm.envUint("THRESHOLD");
        uint64 delay = uint64(vm.envOr("DELAY", uint256(2 days)));

        PQMultisig.Signer[] memory signers = new PQMultisig.Signer[](hashes.length);
        for (uint256 i = 0; i < hashes.length; i++) signers[i] = PQMultisig.Signer(0x0101, hashes[i]);

        vm.startBroadcast(pk);
        PQMultisig ms = new PQMultisig(registry, signers, threshold, delay);
        vm.stopBroadcast();
        console2.log("PQMultisig", address(ms));
    }
}
