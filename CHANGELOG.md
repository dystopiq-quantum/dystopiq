# Changelog

All notable changes to the Dystopiq protocol are documented in this file.

## [0.3.0] - 2026-12-11

### Deployed — Elysium Mainnet (Chain ID 99901)

Deployed the full Dystopiq protocol to Elysium Mainnet (`https://rpc.elysium.kinetiq.xyz`, Chain ID `99901`):

- `MLDSA44Verifier`: `0x56816685faC5dDe60d9b9420b3D56431fF44A881`
- `SchemeRegistry`: `0x39F567fe8ffF3296a568516404f01DF9bcb2A024`
- `DystopiqAccountFactory`: `0x0F16F4E7e666eD27d8f13aD61568faa3F4f1Bc5b`
- `DystopiqAccount` (implementation): `0xFFc6bAAc3b15086a8dBFF9BceF59ebeEd2F256e7`
- `DystopiqToken` (`$DYSQ`): `0x6050DFE5ff5e10c9874c45FB7b1cce027104E1Bb`
- `TimelockController`: `0xD7be7a2B2b8bB616bbbB6c8B254833Cd73c9599F`
- `DystopiqGovernor`: `0x610D26333B91F59Df5cAbE8648F222A85ab80032`

### Added

- Committed `contracts/deployments/99901.json` with verified on-chain contract addresses for Elysium Mainnet.
- Updated `README.md` with Elysium Mainnet deployment table and explorer links.

## [0.2.0] - 2026-12-10

### Added

- Complete Foundry contract suite (`MLDSA44Verifier`, `DystopiqAccount`, `DystopiqAccountFactory`, `SchemeRegistry`, `PQMultisig`, `DystopiqToken`, `DystopiqGovernor`) with 44 passing tests.
- `@dystopiq/sdk` TypeScript SDK and CLI with end-to-end Anvil deployment and transaction tests in CI.
- CI-measured gas table and cross-repository links.
