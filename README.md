# Dystopiq

[![CI](https://github.com/dystopiq-quantum/dystopiq/actions/workflows/test.yml/badge.svg)](https://github.com/dystopiq-quantum/dystopiq/actions/workflows/test.yml)

Quantum-safe smart accounts for Elysium (the Hyperliquid L2 by Kinetiq).

GitHub: https://github.com/dystopiq-quantum · X: https://x.com/Dystopiq_

A Dystopiq account keeps a single address across key rotations and protects execution with two signatures: an ECDSA owner key plus ML-DSA-44 (NIST FIPS 204), verified on-chain.

```text
contracts/   Solidity (Foundry): verifier, registry, account, factory, multisig, DYSQ token, governor
sdk/         @dystopiq/sdk: TypeScript client built on viem and @noble/post-quantum
```

## Contracts

| Contract | Role |
| --- | --- |
| `MLDSA44Verifier` | On-chain FIPS 204 ML-DSA-44 verification and SHAKE128/256. Optional 4-row key expansion caches matrix rows as bytecode (`CREATE2` / `EXTCODECOPY`). |
| `SchemeRegistry` | Timelocked registry of trusted post-quantum verifier contracts so new schemes can be added without redeploying accounts. |
| `DystopiqAccount` | Smart account with hybrid execution (`executeHybrid`), daily-limited ECDSA transfers (`executeClassic`), scoped expiring session keys (`executeSession`), same-address PQ key rotation, guardian recovery, and ERC-1271. |
| `DystopiqAccountFactory` | Deterministic minimal-proxy deployment of `DystopiqAccount` instances. |
| `PQMultisig` | M-of-N post-quantum multisig with timelock for teams, treasuries, and the security council. |
| `DystopiqToken` (`DYSQ`) | Fixed supply of 1,000,000,000 tokens with ERC20Votes and EIP-2612 permit for governance and relayer fees. |
| `DystopiqGovernor` | `DYSQ` governance over `SchemeRegistry` via `TimelockController`, with optional post-quantum council veto (`CANCELLER_ROLE`). |

## Measured Gas

Copied directly from `forge test -vv` in CI (Solidity 0.8.28, `via_ir = true`, `optimizer_runs = 200`, EVM `paris`):

| Operation | Gas |
| --- | ---: |
| `MLDSA44Verifier.verify` (expanded key) | 4,821,895 |
| `MLDSA44Verifier.verify` (raw key, no expansion) | 19,549,931 |
| `MLDSA44Verifier.expandKey` row 0 (once per key) | 5,969,463 |
| `MLDSA44Verifier.expandKey` rows 1 to 3 (once per key) | 4,468,550 / 4,468,549 / 4,468,391 |
| `DystopiqAccount.executeHybrid` (expanded key, transfer + DYSQ fee) | 5,194,239 |
| `DystopiqAccount.executeClassic` | 173,275 |
| `DystopiqAccount.executeSession` | 128,521 |
| `PQMultisig.approve` | 5,070,988 |

Local Anvil end-to-end `executeHybrid` transaction receipt gas used (`sdk/test/e2e.test.mjs`): 5,028,706.

## Reproducing Locally

Prerequisites: [Foundry](https://book.getfoundry.sh/) (`forge`, `anvil`) and Node.js >= 18.

```bash
npm ci
cd contracts
forge install foundry-rs/forge-std@v1.17.0 OpenZeppelin/openzeppelin-contracts@v5.1.0 --no-git
forge test -vv
```

End-to-end against a local Anvil node:

```bash
anvil --silent --gas-limit 300000000 &
cd contracts
PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
DYSQ_TREASURY=0x70997970C51812dc3A010C7d01b50e0d17dc79C8 \
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
cd ../sdk && npm test
```

## Deploying and Verifying on Elysium

See [contracts/README.md](contracts/README.md) for required environment variables (`contracts/.env.example`), `Deploy.s.sol`, `DeployCouncil.s.sol`, and contract verification commands.

See [sdk/README.md](sdk/README.md) for `@dystopiq/sdk` usage.

## Related Repositories

- [dystopiq-quantum/mldsa-evm](https://github.com/dystopiq-quantum/mldsa-evm) — standalone ML-DSA-44 EVM verifier, NIST ACVP conformance vectors, FIPS 202 SHAKE tests, differential fuzzing, and gas benchmarks.
- [dystopiq-quantum/dystopiq-security](https://github.com/dystopiq-quantum/dystopiq-security) — threat model, account invariants, Foundry invariant tests, and Slither static analysis triage.
- [dystopiq-quantum/quantum-exposure](https://github.com/dystopiq-quantum/quantum-exposure) — reproducible EVM RPC scanner for measuring exposed secp256k1 public keys and balances.
- [dystopiq-quantum/dystopiq-web](https://github.com/dystopiq-quantum/dystopiq-web) — Dystopiq website, app interface, docs, and proof page.

## Status

Not audited yet. Read [SECURITY.md](SECURITY.md) before holding value.

## License

MIT
