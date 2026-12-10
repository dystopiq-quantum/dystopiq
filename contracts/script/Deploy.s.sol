// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {MLDSA44Verifier} from "../src/pq/MLDSA44Verifier.sol";
import {SchemeRegistry} from "../src/registry/SchemeRegistry.sol";
import {DystopiqAccountFactory} from "../src/account/DystopiqAccountFactory.sol";
import {DystopiqToken} from "../src/token/DystopiqToken.sol";
import {DystopiqGovernor} from "../src/governance/DystopiqGovernor.sol";

/// @notice Deploys the full Dystopiq protocol.
///
/// Required env:
///   PRIVATE_KEY            deployer key
///   DYSQ_TREASURY          receives the whole $DYSQ supply
/// Optional env (defaults in brackets):
///   REGISTRY_DELAY         seconds before a registry change applies          [172800]
///   TIMELOCK_DELAY         seconds a passed proposal waits in the timelock    [172800]
///   VOTING_DELAY           blocks between proposal and vote                   [7200]
///   VOTING_PERIOD          blocks a vote stays open                           [50400]
///   PROPOSAL_THRESHOLD     DYSQ (wei) needed to propose                       [1e24 = 1,000,000 DYSQ]
///   COUNCIL                address given the timelock canceller role (veto)  [none]
///   RENOUNCE_ADMIN         drop the deployer's timelock admin role at the end [true]
contract Deploy is Script {
    uint16 internal constant MLDSA44 = 0x0101;

    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(pk);
        address treasury = vm.envAddress("DYSQ_TREASURY");
        uint64 registryDelay = uint64(vm.envOr("REGISTRY_DELAY", uint256(2 days)));
        uint256 timelockDelay = vm.envOr("TIMELOCK_DELAY", uint256(2 days));
        uint48 votingDelay = uint48(vm.envOr("VOTING_DELAY", uint256(7200)));
        uint32 votingPeriod = uint32(vm.envOr("VOTING_PERIOD", uint256(50400)));
        uint256 threshold = vm.envOr("PROPOSAL_THRESHOLD", uint256(1_000_000 ether));
        address council = vm.envOr("COUNCIL", address(0));
        bool renounce = vm.envOr("RENOUNCE_ADMIN", true);

        vm.startBroadcast(pk);

        MLDSA44Verifier verifier = new MLDSA44Verifier();

        address[] memory none = new address[](0);
        address[] memory openExecutor = new address[](1); // address(0): anyone may execute after the delay
        TimelockController timelock = new TimelockController(timelockDelay, none, openExecutor, deployer);

        DystopiqToken dysq = new DystopiqToken(treasury);
        DystopiqGovernor governor = new DystopiqGovernor(dysq, timelock, votingDelay, votingPeriod, threshold);

        uint16[] memory ids = new uint16[](1);
        ids[0] = MLDSA44;
        address[] memory verifiers = new address[](1);
        verifiers[0] = address(verifier);
        SchemeRegistry registry = new SchemeRegistry(address(timelock), registryDelay, ids, verifiers);

        DystopiqAccountFactory factory = new DystopiqAccountFactory(registry);

        timelock.grantRole(timelock.PROPOSER_ROLE(), address(governor));
        timelock.grantRole(timelock.CANCELLER_ROLE(), address(governor));
        if (council != address(0)) timelock.grantRole(timelock.CANCELLER_ROLE(), council);
        if (renounce) timelock.renounceRole(timelock.DEFAULT_ADMIN_ROLE(), deployer);

        vm.stopBroadcast();

        console2.log("MLDSA44Verifier      ", address(verifier));
        console2.log("SchemeRegistry       ", address(registry));
        console2.log("DystopiqAccountFactory", address(factory));
        console2.log("DystopiqAccount impl ", address(factory.implementation()));
        console2.log("DystopiqToken (DYSQ) ", address(dysq));
        console2.log("TimelockController   ", address(timelock));
        console2.log("DystopiqGovernor     ", address(governor));

        string memory o = "deployment";
        vm.serializeUint(o, "chainId", block.chainid);
        vm.serializeAddress(o, "MLDSA44Verifier", address(verifier));
        vm.serializeAddress(o, "SchemeRegistry", address(registry));
        vm.serializeAddress(o, "DystopiqAccountFactory", address(factory));
        vm.serializeAddress(o, "DystopiqAccountImplementation", address(factory.implementation()));
        vm.serializeAddress(o, "DystopiqToken", address(dysq));
        vm.serializeAddress(o, "TimelockController", address(timelock));
        string memory json = vm.serializeAddress(o, "DystopiqGovernor", address(governor));
        vm.writeJson(json, string.concat("./deployments/", vm.toString(block.chainid), ".json"));
    }
}
