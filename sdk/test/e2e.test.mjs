// End-to-end: runs the SDK against a local chain with the contracts deployed.
//   anvil --gas-limit 300000000
//   cd contracts && forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
//   cd sdk && npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { createPublicClient, createWalletClient, http, parseEther, encodeFunctionData, keccak256, toHex, defineChain } from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import {
  Dystopiq, generateHybridKeys, generatePQKeys, executeDigest, verifyPQ, signPQ, accountAbi, tokenAbi, NO_FEE,
} from '../dist/index.js';

const RPC = process.env.RPC_URL ?? 'http://127.0.0.1:8545';
const DEPLOY = new URL('../../contracts/deployments/31337.json', import.meta.url);
// anvil default account #1, also DYSQ_TREASURY in the local deploy
const RELAYER_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';

test('pq keys sign and verify locally', () => {
  const k = generatePQKeys();
  const d = keccak256(toHex('hello'));
  const sig = signPQ(k, d);
  assert.equal((sig.length - 2) / 2, 2420);
  assert.ok(verifyPQ(k.publicKey, d, sig));
  assert.ok(!verifyPQ(k.publicKey, keccak256(toHex('other')), sig));
});

const live = existsSync(DEPLOY) && (await fetch(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}' }).then(() => true, () => false));

test('full account lifecycle on a local chain', { skip: !live && 'no local chain with a deployment' }, async () => {
  const addresses = JSON.parse(readFileSync(DEPLOY, 'utf8'));
  const chain = defineChain({ id: 31337, name: 'local', nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [RPC] } } });
  const publicClient = createPublicClient({ chain, transport: http(RPC) });
  const relayer = privateKeyToAccount(RELAYER_KEY);
  const walletClient = createWalletClient({ chain, transport: http(RPC), account: relayer });
  const dq = new Dystopiq({
    publicClient, walletClient,
    addresses: { verifier: addresses.MLDSA44Verifier, registry: addresses.SchemeRegistry, factory: addresses.DystopiqAccountFactory, token: addresses.DystopiqToken },
  });

  assert.equal((await dq.scheme(0x0101)).status, 'Active');

  // create
  const keys = generateHybridKeys();
  const params = { owner: keys.owner, pqPublicKey: keys.pq.publicKey, dailyLimit: parseEther('1') };
  const predicted = await dq.predictAccount(params);
  const acct = await dq.createAccount(params);
  assert.equal(acct.address, predicted);
  assert.ok(await dq.isExpanded(keys.pq.publicKey));

  // fund with ETH and DYSQ
  await walletClient.sendTransaction({ to: acct.address, value: parseEther('5') });
  await dq.write(addresses.DystopiqToken, tokenAbi, 'transfer', [acct.address, parseEther('1000')]);

  // local digest equals the contract's
  const call = { target: privateKeyToAccount(generatePrivateKey()).address, value: parseEther('1'), data: '0x' };
  const fee = { token: addresses.DystopiqToken, amount: parseEther('10'), relayer: relayer.address };
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 600);
  const onchain = await publicClient.readContract({ address: acct.address, abi: accountAbi, functionName: 'executeDigest', args: [call, deadline, fee, 0n] });
  const local = executeDigest({ chainId: 31337, account: acct.address, call, nonce: 0n, deadline, pqAlgId: 0x0101, fee });
  assert.equal(local, onchain);

  // hybrid transfer, relayer paid in DYSQ
  const relayerDysq = await publicClient.readContract({ address: addresses.DystopiqToken, abi: tokenAbi, functionName: 'balanceOf', args: [relayer.address] });
  const tx = await acct.sendHybrid(keys, call, { fee });
  const receipt = await publicClient.getTransactionReceipt({ hash: tx });
  console.log('    executeHybrid gas used:', receipt.gasUsed.toString());
  assert.equal(await publicClient.getBalance({ address: call.target }), parseEther('1'));
  const relayerDysq2 = await publicClient.readContract({ address: addresses.DystopiqToken, abi: tokenAbi, functionName: 'balanceOf', args: [relayer.address] });
  assert.equal(relayerDysq2 - relayerDysq, parseEther('10'));

  // classic transfer within the daily limit
  const bob = privateKeyToAccount(generatePrivateKey()).address;
  await acct.sendClassic(keys.ecdsaPrivateKey, bob, parseEther('0.4'));
  assert.equal(await publicClient.getBalance({ address: bob }), parseEther('0.4'));
  await assert.rejects(acct.sendClassic(keys.ecdsaPrivateKey, bob, parseEther('0.7')));

  // session key limited to DYSQ.transfer
  const sessionKey = generatePrivateKey();
  const sessionAddr = privateKeyToAccount(sessionKey).address;
  await acct.authorizeSession(keys, {
    key: sessionAddr, target: addresses.DystopiqToken, selector: '0xa9059cbb',
    expiry: BigInt(Math.floor(Date.now() / 1000) + 900), maxValuePerCall: 0n, valueBudget: 0n,
  });
  const transfer = encodeFunctionData({ abi: tokenAbi, functionName: 'transfer', args: [bob, parseEther('7')] });
  await acct.sendSession(sessionKey, { target: addresses.DystopiqToken, value: 0n, data: transfer });
  assert.equal(await publicClient.readContract({ address: addresses.DystopiqToken, abi: tokenAbi, functionName: 'balanceOf', args: [bob] }), parseEther('7'));
  const approve = encodeFunctionData({ abi: tokenAbi, functionName: 'approve', args: [bob, parseEther('1')] });
  await assert.rejects(acct.sendSession(sessionKey, { target: addresses.DystopiqToken, value: 0n, data: approve }));

  // ERC-1271
  const h = keccak256(toHex('order'));
  const sig = await acct.sign1271(keys, h);
  assert.equal(await publicClient.readContract({ address: acct.address, abi: accountAbi, functionName: 'isValidSignature', args: [h, sig] }), '0x1626ba7e');

  // rotate to a new ML-DSA key, same address
  const next = generatePQKeys();
  await acct.rotatePQKey(keys, next);
  const s = await acct.state();
  assert.equal(s.pqKeyHash, next.keyHash);
  const rotated = { ...keys, pq: next };
  await acct.sendHybrid(rotated, { target: bob, value: parseEther('0.1'), data: '0x' });
  await assert.rejects(acct.sendHybrid(keys, { target: bob, value: 1n, data: '0x' }));
});
