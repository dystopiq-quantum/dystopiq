# Dystopiq

Quantum-safe accounts for **Elysium**, the Hyperliquid L2 by Kinetiq.

GitHub: https://github.com/dystopiq-quantum · X: https://x.com/Dystopiq_

A Dystopiq account keeps one address forever and protects it with two signatures: the ECDSA key
users already have, plus **ML-DSA-44** (NIST FIPS 204), verified on-chain. If elliptic curves
fall to a quantum computer, the lattice signature still stands between an attacker and the funds.

```
contracts/   Solidity (Foundry): verifier, registry, account, factory, multisig, $DYSQ, governor
sdk/         @dystopiq/sdk: TypeScript client built on viem and noble post-quantum
```

## What is in the box

| Contract | What it does |
| --- | --- |
| `MLDSA44Verifier` | FIPS 204 ML-DSA-44 verification in the EVM, including SHAKE128/256. Optional on-chain key expansion makes each check about 4x cheaper. |
| `SchemeRegistry` | The list of signature schemes accounts trust, behind a timelock. Adds new standards without redeploying accounts. |
| `DystopiqAccount` | Smart account: hybrid execution, ECDSA-only small transfers, scoped session keys, key rotation on the same address, guardian recovery, ERC-1271. |
| `DystopiqAccountFactory` | Deterministic deployment of accounts as minimal proxies. |
| `PQMultisig` | M-of-N multisig with post-quantum signers and a timelock, for teams, treasuries and the security council. |
| `DystopiqToken` ($DYSQ) | Fixed supply of 1,000,000,000. Governance votes, relayer fees, EIP-2612 permit. |
| `DystopiqGovernor` | $DYSQ governance over the registry through a timelock, with the post-quantum council as veto. |

## Measured gas

From `forge test -vv` on these contracts (Solidity 0.8.28, via-IR, 200 runs):

| Operation | Gas |
| --- | --- |
| ML-DSA-44 verify, expanded key | 4,781,594 |
| ML-DSA-44 verify, raw key (no expansion) | 19,523,332 |
| `expandKey` row 0 / rows 1 to 3 (once per key) | 5,906,421 / 4,412,621 |
| `executeHybrid` (transfer + DYSQ relayer fee) | 5,093,280 |
| `executeClassic` | 135,136 |
| `executeSession` | 56,376 |

## Quick start

```bash
npm install                      # noble libraries for tests + SDK dependencies
cd contracts && forge test -vv   # 44 tests, real ML-DSA signatures via ffi
```

End to end on a local chain:

```bash
anvil --gas-limit 300000000 &
cd contracts
PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
DYSQ_TREASURY=0x70997970C51812dc3A010C7d01b50e0d17dc79C8 \
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
cd ../sdk && npm test
```

Deploying and verifying on Elysium: see [contracts/README.md](contracts/README.md).
Using the SDK: see [sdk/README.md](sdk/README.md).

## Status

Building alongside Elysium. Not audited yet; read [SECURITY.md](SECURITY.md) before holding value.

MIT licensed.
