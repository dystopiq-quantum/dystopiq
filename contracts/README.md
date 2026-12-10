# Dystopiq contracts

Foundry project. Solidity 0.8.28, `via_ir`, EVM target `paris` (no PUSH0, no transient storage),
OpenZeppelin Contracts 5.1.

## Setup

```bash
# libraries (not committed)
forge install foundry-rs/forge-std@v1.17.0 OpenZeppelin/openzeppelin-contracts@v5.1.0 --no-git
```

## Test

```bash
npm install          # at the repo root: tests call tools/pq.mjs (noble post-quantum) through ffi
forge test -vv
```

The verifier is checked against noble post-quantum 0.4.1, which follows the NIST FIPS 204
vectors: SHAKE outputs, valid signatures across several keys and messages, tampered messages,
tampered signatures, wrong keys, wrong lengths and malformed hints.

## Deploy to Elysium

1. Copy `.env.example` to `.env` and fill it in. Take the RPC URL, chain id and explorer
   from Kinetiq's official Elysium documentation.
2. Dry run, then broadcast:

```bash
source .env
forge script script/Deploy.s.sol --rpc-url $ELYSIUM_RPC_URL
forge script script/Deploy.s.sol --rpc-url $ELYSIUM_RPC_URL --broadcast --slow
```

Addresses are printed and written to `deployments/<chainId>.json`.

What the script does, in order:

1. `MLDSA44Verifier`
2. `TimelockController` (open executor, deployer as temporary admin)
3. `DystopiqToken`, full supply to `DYSQ_TREASURY`
4. `DystopiqGovernor` (4% quorum)
5. `SchemeRegistry`, owned by the timelock, with ML-DSA-44 (algId `0x0101`) active from day one
6. `DystopiqAccountFactory`, which deploys the `DystopiqAccount` implementation
7. Grants the governor proposer and canceller roles, grants `COUNCIL` the canceller role if set,
   then renounces the deployer's admin role (`RENOUNCE_ADMIN=true`)

To give the post-quantum council its veto, deploy it first and pass its address as `COUNCIL`:

```bash
REGISTRY=<any registry with 0x0101 active> SIGNER_KEY_HASHES=0xabc...,0xdef...,0x123... THRESHOLD=2 \
forge script script/DeployCouncil.s.sol --rpc-url $ELYSIUM_RPC_URL --broadcast
```

Signer key hashes come from `npx dystopiq keygen` or `npx dystopiq keyhash <publicKey>`.

## Verify on the explorer

Add `--verify` to the broadcast, with the verifier the Elysium explorer supports:

```bash
# Blockscout
forge script script/Deploy.s.sol --rpc-url $ELYSIUM_RPC_URL --broadcast --verify \
  --verifier blockscout --verifier-url $VERIFIER_URL

# Etherscan-compatible
forge script script/Deploy.s.sol --rpc-url $ELYSIUM_RPC_URL --broadcast --verify \
  --verifier etherscan --verifier-url $VERIFIER_URL --etherscan-api-key $ETHERSCAN_API_KEY
```

Or one contract at a time after deployment:

```bash
forge verify-contract <address> src/pq/MLDSA44Verifier.sol:MLDSA44Verifier \
  --chain-id $ELYSIUM_CHAIN_ID --verifier blockscout --verifier-url $VERIFIER_URL --watch

forge verify-contract <address> src/registry/SchemeRegistry.sol:SchemeRegistry \
  --chain-id $ELYSIUM_CHAIN_ID --verifier blockscout --verifier-url $VERIFIER_URL --watch \
  --constructor-args $(cast abi-encode "constructor(address,uint64,uint16[],address[])" \
    <timelock> 172800 "[257]" "[<verifier>]")
```

The account implementation is created by the factory's constructor; verify it with
`src/account/DystopiqAccount.sol:DystopiqAccount` and constructor argument `<registry>`.
The data contracts written by `expandKey` hold raw bytes, not code, and need no verification.

## Contracts

### MLDSA44Verifier (`algId 0x0101`)

```solidity
function verify(bytes publicKey, bytes message, bytes signature) external view returns (bool);
function expandKey(bytes publicKey, uint256 row) external returns (address data); // row 0..3, once per key
function isExpanded(bytes publicKey) external view returns (bool);
```

Pure ML-DSA with an empty context: `mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || 0x00 || message, 64)`.
Accounts sign the 32-byte EIP-712 digest as the message.

### SchemeRegistry

`queue(algId, verifier, status)` → wait `delay` → `applyChange(algId)`; `disableNow(algId)` for
emergencies; `verify(algId, ...)` used by accounts. Statuses: Active, Deprecated (existing accounts
only), Disabled.

### DystopiqAccount

| Function | Signatures | Notes |
| --- | --- | --- |
| `executeHybrid(call, deadline, fee, ecdsaSig, pqPublicKey, pqSig)` | ECDSA + ML-DSA | Any call. Settings are self-calls through this path. Optional relayer fee in any ERC-20 or native coin. |
| `executeBatch(calls)` | via hybrid | Several calls in one transaction. |
| `executeClassic(to, value, deadline, ecdsaSig)` | ECDSA | Native transfers only, up to `dailyLimit` per day. |
| `authorizeSession(key, target, selector, expiry, maxValuePerCall, valueBudget)` | via hybrid | Scoped key for trading. |
| `executeSession(key, call, deadline, sig)` | session ECDSA | Checked against scope, cap, budget, expiry. |
| `revokeSession(key)` | via hybrid, or the session key itself | |
| `rotatePQKey(algId, newPublicKey, proofSig)` | via hybrid + proof from new key | Same address. |
| `setOwner`, `setDailyLimit`, `setGuardian`, `cancelRecovery`, `clearAllSessions` | via hybrid | `setOwner` clears all sessions. |
| `startRecovery(newOwner, algId, keyHash)` | guardian | Completes after 3 days with `completeRecovery()`. |
| `isValidSignature(hash, abi.encode(ecdsaSig, pk, pqSig))` | ECDSA + ML-DSA | ERC-1271. |

EIP-712 domain: name `DystopiqAccount`, version `1`.

### PQMultisig

`propose(target, value, data)` → `approve(id, signerIndex, publicKey, signature)` until the
threshold → wait `delay` → `execute(id, data)`. Configuration changes go through the same flow and
invalidate pending approvals.

### $DYSQ utility

- **Governance:** vote on registry changes and protocol parameters (`DystopiqGovernor`).
- **Relayer fees:** `Fee{token: DYSQ, amount, relayer}` in any hybrid call pays whoever submits it,
  so a user can stay protected without holding the gas coin.
- **Permit:** EIP-2612 gasless approvals.
