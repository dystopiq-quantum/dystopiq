# @dystopiq/sdk

TypeScript SDK for Dystopiq quantum-safe accounts on Elysium. Built on
[viem](https://viem.sh) and [noble post-quantum](https://github.com/paulmillr/noble-post-quantum).

```bash
npm install @dystopiq/sdk viem
```

## Keys

```ts
import { generateHybridKeys, hybridKeysFrom } from '@dystopiq/sdk';

const keys = generateHybridKeys();
// keys.ecdsaPrivateKey, keys.owner, keys.pq.publicKey (1,312 bytes), keys.pq.keyHash, keys.pqSeed
// Store ecdsaPrivateKey and pqSeed offline. Recreate later with:
const same = hybridKeysFrom(keys.ecdsaPrivateKey, keys.pqSeed);
```

## Create an account

```ts
import { createPublicClient, createWalletClient, http, parseEther } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { Dystopiq } from '@dystopiq/sdk';
import deployment from './deployments/<chainId>.json';

const publicClient = createPublicClient({ chain: elysium, transport: http() });
const walletClient = createWalletClient({ chain: elysium, transport: http(), account: privateKeyToAccount(RELAYER_KEY) });

const dq = new Dystopiq({
  publicClient,
  walletClient, // pays gas; can be the user or a relayer
  addresses: {
    verifier: deployment.MLDSA44Verifier,
    registry: deployment.SchemeRegistry,
    factory: deployment.DystopiqAccountFactory,
    token: deployment.DystopiqToken,
  },
});

// expands the ML-DSA key on-chain once (4 transactions), then deploys the account
const account = await dq.createAccount({
  owner: keys.owner,
  pqPublicKey: keys.pq.publicKey,
  dailyLimit: parseEther('1'), // ECDSA-only transfers up to 1 coin a day; 0 turns this off
  guardian: GUARDIAN_ADDRESS,
});
```

## Send

```ts
// hybrid: ECDSA + ML-DSA, any call, optional relayer fee in DYSQ
await account.sendHybrid(keys, { target: to, value: parseEther('5'), data: '0x' }, {
  fee: { token: deployment.DystopiqToken, amount: parseEther('10'), relayer: '0x0000000000000000000000000000000000000000' },
});

// several calls at once
await account.sendBatch(keys, [callA, callB]);

// classic: ECDSA only, native coin, within the daily limit
await account.sendClassic(keys.ecdsaPrivateKey, to, parseEther('0.2'));
```

## Session keys for trading

```ts
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

const sessionKey = generatePrivateKey();
await account.authorizeSession(keys, {
  key: privateKeyToAccount(sessionKey).address,
  target: EXCHANGE,           // the only contract it may call
  selector: '0x12345678',     // the only function it may call
  expiry: BigInt(Math.floor(Date.now() / 1000) + 15 * 60),
  maxValuePerCall: 0n,
  valueBudget: 0n,
});
await account.sendSession(sessionKey, { target: EXCHANGE, value: 0n, data: orderCalldata });
await account.revokeSession(keys, privateKeyToAccount(sessionKey).address);
```

## Keys over time

```ts
import { generatePQKeys } from '@dystopiq/sdk';

await account.rotatePQKey(keys, generatePQKeys());   // same address, new ML-DSA key
await account.setGuardian(keys, newGuardian);
await account.setDailyLimit(keys, 0n);

// guardian side
await dq.account(addr).startRecovery(newOwner, { algId: 0x0101, keyHash: newKeyHash });
await dq.account(addr).completeRecovery();            // after 3 days
await account.cancelRecovery(keys);                   // owner can stop it before then
```

## ERC-1271

```ts
const signature = await account.sign1271(keys, orderHash);
// apps call account.isValidSignature(orderHash, signature) => 0x1626ba7e
```

## Multisig approvals

```ts
await dq.approveMultisig(MULTISIG, proposalId, signerIndex, signerPqKeys);
```

## Low-level

`executeDigest`, `classicDigest`, `sessionDigest`, `rotateDigest`, `messageDigest`,
`multisigApproveDigest` build the EIP-712 digests locally; `signPQ`, `verifyPQ`, `signECDSA` sign
them. ABIs are exported as `accountAbi`, `factoryAbi`, `registryAbi`, `verifierAbi`,
`multisigAbi`, `tokenAbi`.

## CLI

```bash
npx dystopiq keygen          # new owner key + ML-DSA-44 seed (JSON)
npx dystopiq pubkey <seed>   # public key and key hash
npx dystopiq keyhash <pk>    # keccak256 of a public key, for PQMultisig signers
```

## Test

```bash
npm test   # unit tests, plus a full lifecycle against a local chain if one is running
```
