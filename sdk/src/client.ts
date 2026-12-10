import {
  encodeAbiParameters,
  encodeFunctionData,
  keccak256,
  type Address,
  type Chain,
  type Hash,
  type Hex,
  type PublicClient,
  type WalletClient,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { accountAbi, factoryAbi, multisigAbi, registryAbi, verifierAbi } from './abi/index.js';
import { ALG } from './constants.js';
import {
  NO_FEE,
  ZERO,
  classicDigest,
  executeDigest,
  messageDigest,
  rotateDigest,
  sessionDigest,
  type Call,
  type Fee,
} from './digests.js';
import { signECDSA, signPQ, type HybridKeys, type PQKeys } from './keys.js';

export interface Addresses {
  verifier: Address;
  registry: Address;
  factory: Address;
  token?: Address;
  governor?: Address;
  timelock?: Address;
}

export interface CreateAccountParams {
  owner: Address;
  pqPublicKey: Hex;
  algId?: number;
  /** Max native coin per day for ECDSA-only transfers. 0 turns that path off. */
  dailyLimit?: bigint;
  guardian?: Address;
  salt?: Hex;
}

export interface SessionParams {
  key: Address;
  target: Address;
  /** 4-byte selector the session may call, or 0x00000000 for any. */
  selector: Hex;
  expiry: bigint;
  maxValuePerCall: bigint;
  valueBudget: bigint;
}

const ZERO32: Hex = '0x0000000000000000000000000000000000000000000000000000000000000000';
const now = () => BigInt(Math.floor(Date.now() / 1000));

/** Entry point: one per chain deployment. */
export class Dystopiq {
  readonly publicClient: PublicClient;
  readonly walletClient?: WalletClient;
  readonly addresses: Addresses;

  constructor(opts: { publicClient: PublicClient; walletClient?: WalletClient; addresses: Addresses }) {
    this.publicClient = opts.publicClient;
    this.walletClient = opts.walletClient;
    this.addresses = opts.addresses;
  }

  /** @internal sends a transaction from the configured wallet (the relayer or the user). */
  async write(address: Address, abi: readonly unknown[], functionName: string, args: readonly unknown[], value = 0n): Promise<Hash> {
    const w = this.walletClient;
    if (!w || !w.account) throw new Error('A walletClient with an account is needed to send transactions');
    const hash = await w.writeContract({
      address,
      abi: abi as never,
      functionName: functionName as never,
      args: args as never,
      value: value as never,
      chain: (w.chain ?? null) as Chain | null,
      account: w.account,
    } as never);
    const receipt = await this.publicClient.waitForTransactionReceipt({ hash });
    if (receipt.status !== 'success') throw new Error(`Transaction reverted: ${hash}`);
    return hash;
  }

  async chainId(): Promise<number> {
    return this.publicClient.getChainId();
  }

  // ---------------------------------------------------------------- keys

  async isExpanded(pqPublicKey: Hex): Promise<boolean> {
    return this.publicClient.readContract({
      address: this.addresses.verifier,
      abi: verifierAbi,
      functionName: 'isExpanded',
      args: [pqPublicKey],
    });
  }

  /**
   * Stores the expanded ML-DSA-44 key on-chain (4 transactions, about 19M gas in total, once per key).
   * Afterwards each verification costs about 4.8M gas instead of 19.5M. Safe to call repeatedly.
   */
  async expandKey(pqPublicKey: Hex): Promise<Hash[]> {
    const hashes: Hash[] = [];
    if (await this.isExpanded(pqPublicKey)) return hashes;
    for (let row = 0n; row < 4n; row++) {
      hashes.push(await this.write(this.addresses.verifier, verifierAbi, 'expandKey', [pqPublicKey, row]));
    }
    return hashes;
  }

  // ---------------------------------------------------------------- accounts

  async predictAccount(p: CreateAccountParams): Promise<Address> {
    return this.publicClient.readContract({
      address: this.addresses.factory,
      abi: factoryAbi,
      functionName: 'predictAddress',
      args: [p.owner, p.algId ?? ALG.ML_DSA_44, keccak256(p.pqPublicKey), p.dailyLimit ?? 0n, p.guardian ?? ZERO, p.salt ?? ZERO32],
    });
  }

  /** Expands the key if needed, then deploys the account. Returns its address. */
  async createAccount(p: CreateAccountParams, opts: { expand?: boolean } = {}): Promise<DystopiqAccount> {
    if (opts.expand !== false) await this.expandKey(p.pqPublicKey);
    await this.write(this.addresses.factory, factoryAbi, 'createAccount', [
      p.owner,
      p.algId ?? ALG.ML_DSA_44,
      p.pqPublicKey,
      p.dailyLimit ?? 0n,
      p.guardian ?? ZERO,
      p.salt ?? ZERO32,
    ]);
    return this.account(await this.predictAccount(p));
  }

  account(address: Address): DystopiqAccount {
    return new DystopiqAccount(this, address);
  }

  // ---------------------------------------------------------------- registry

  async scheme(algId: number): Promise<{ verifier: Address; status: 'None' | 'Active' | 'Deprecated' | 'Disabled' }> {
    const [verifier, status] = await this.publicClient.readContract({
      address: this.addresses.registry,
      abi: registryAbi,
      functionName: 'schemeOf',
      args: [algId],
    });
    return { verifier, status: (['None', 'Active', 'Deprecated', 'Disabled'] as const)[Number(status)] };
  }

  // ---------------------------------------------------------------- multisig

  /** Signs and submits signer `index`'s approval of multisig proposal `id`. */
  async approveMultisig(multisig: Address, id: bigint, index: bigint, pq: PQKeys): Promise<Hash> {
    const digest = await this.publicClient.readContract({ address: multisig, abi: multisigAbi, functionName: 'approveDigest', args: [id] });
    return this.write(multisig, multisigAbi, 'approve', [id, index, pq.publicKey, signPQ(pq, digest)]);
  }
}

/** One Dystopiq account. Any wallet can relay its transactions; the signatures authorise them. */
export class DystopiqAccount {
  constructor(readonly dq: Dystopiq, readonly address: Address) {}

  private read<T>(functionName: string, args: readonly unknown[] = []): Promise<T> {
    return this.dq.publicClient.readContract({
      address: this.address,
      abi: accountAbi,
      functionName: functionName as never,
      args: args as never,
    }) as Promise<T>;
  }

  async state() {
    const [owner, pqAlgId, pqKeyHash, nonce, dailyLimit, availableToday, guardian, balance] = await Promise.all([
      this.read<Address>('owner'),
      this.read<number>('pqAlgId'),
      this.read<Hex>('pqKeyHash'),
      this.read<bigint>('nonce'),
      this.read<bigint>('dailyLimit'),
      this.read<bigint>('availableToday'),
      this.read<Address>('guardian'),
      this.dq.publicClient.getBalance({ address: this.address }),
    ]);
    return { address: this.address, owner, pqAlgId, pqKeyHash, nonce, dailyLimit, availableToday, guardian, balance };
  }

  /** Builds both signatures for a hybrid call without sending it (for relayers or hardware flows). */
  async signHybrid(keys: HybridKeys, call: Call, opts: { fee?: Fee; deadline?: bigint; nonce?: bigint } = {}) {
    const [chainId, nonce, pqAlgId] = await Promise.all([
      this.dq.chainId(),
      opts.nonce ?? this.read<bigint>('nonce'),
      this.read<number>('pqAlgId'),
    ]);
    const deadline = opts.deadline ?? now() + 600n;
    const fee = opts.fee ?? NO_FEE;
    const digest = executeDigest({ chainId, account: this.address, call, nonce, deadline, pqAlgId, fee });
    return {
      call,
      deadline,
      fee,
      digest,
      ecdsaSig: await signECDSA(keys.ecdsaPrivateKey, digest),
      pqPublicKey: keys.pq.publicKey,
      pqSig: signPQ(keys.pq, digest),
    };
  }

  /** ECDSA + ML-DSA. Works for any call, including every settings change. */
  async sendHybrid(keys: HybridKeys, call: Call, opts: { fee?: Fee; deadline?: bigint } = {}): Promise<Hash> {
    const s = await this.signHybrid(keys, call, opts);
    return this.dq.write(this.address, accountAbi, 'executeHybrid', [s.call, s.deadline, s.fee, s.ecdsaSig, s.pqPublicKey, s.pqSig]);
  }

  async sendBatch(keys: HybridKeys, calls: Call[], opts: { fee?: Fee } = {}): Promise<Hash> {
    return this.self(keys, encodeFunctionData({ abi: accountAbi, functionName: 'executeBatch', args: [calls] }), opts);
  }

  /** ECDSA only, native coin only, within the daily limit. */
  async sendClassic(ecdsaPrivateKey: Hex, to: Address, value: bigint, opts: { deadline?: bigint } = {}): Promise<Hash> {
    const [chainId, nonce] = await Promise.all([this.dq.chainId(), this.read<bigint>('nonce')]);
    const deadline = opts.deadline ?? now() + 600n;
    const digest = classicDigest({ chainId, account: this.address, to, value, nonce, deadline });
    return this.dq.write(this.address, accountAbi, 'executeClassic', [to, value, deadline, await signECDSA(ecdsaPrivateKey, digest)]);
  }

  // ---------------------------------------------------------------- sessions

  async authorizeSession(keys: HybridKeys, s: SessionParams): Promise<Hash> {
    return this.self(
      keys,
      encodeFunctionData({
        abi: accountAbi,
        functionName: 'authorizeSession',
        args: [s.key, s.target, s.selector, s.expiry, s.maxValuePerCall, s.valueBudget],
      }),
    );
  }

  async session(key: Address) {
    return this.read<{ target: Address; selector: Hex; expiry: bigint; nonce: bigint; maxValuePerCall: bigint; valueBudget: bigint; active: boolean }>(
      'sessionOf',
      [key],
    );
  }

  /** Called with the session key only. No post-quantum signature per call. */
  async sendSession(sessionPrivateKey: Hex, call: Call, opts: { deadline?: bigint } = {}): Promise<Hash> {
    const key = privateKeyToAccount(sessionPrivateKey).address;
    const [chainId, s] = await Promise.all([this.dq.chainId(), this.session(key)]);
    const deadline = opts.deadline ?? now() + 120n;
    const digest = sessionDigest({ chainId, account: this.address, key, call, sessionNonce: BigInt(s.nonce), deadline });
    return this.dq.write(this.address, accountAbi, 'executeSession', [key, call, deadline, await signECDSA(sessionPrivateKey, digest)]);
  }

  async revokeSession(keys: HybridKeys, key: Address): Promise<Hash> {
    return this.self(keys, encodeFunctionData({ abi: accountAbi, functionName: 'revokeSession', args: [key] }));
  }

  // ---------------------------------------------------------------- settings

  /** Moves to a new post-quantum key on the same address. The new key signs a proof of possession. */
  async rotatePQKey(keys: HybridKeys, next: PQKeys): Promise<Hash> {
    if (!(await this.dq.isExpanded(next.publicKey))) await this.dq.expandKey(next.publicKey);
    const [chainId, nonce] = await Promise.all([this.dq.chainId(), this.read<bigint>('nonce')]);
    // rotatePQKey runs inside executeHybrid, after the nonce has moved on by one
    const proof = signPQ(next, rotateDigest({ chainId, account: this.address, algId: next.algId, keyHash: next.keyHash, nonce: nonce + 1n }));
    return this.self(keys, encodeFunctionData({ abi: accountAbi, functionName: 'rotatePQKey', args: [next.algId, next.publicKey, proof] }), {
      nonce,
    });
  }

  setDailyLimit(keys: HybridKeys, limit: bigint) {
    return this.self(keys, encodeFunctionData({ abi: accountAbi, functionName: 'setDailyLimit', args: [limit] }));
  }

  setGuardian(keys: HybridKeys, guardian: Address) {
    return this.self(keys, encodeFunctionData({ abi: accountAbi, functionName: 'setGuardian', args: [guardian] }));
  }

  setOwner(keys: HybridKeys, newOwner: Address) {
    return this.self(keys, encodeFunctionData({ abi: accountAbi, functionName: 'setOwner', args: [newOwner] }));
  }

  cancelRecovery(keys: HybridKeys) {
    return this.self(keys, encodeFunctionData({ abi: accountAbi, functionName: 'cancelRecovery', args: [] }));
  }

  /** For the guardian's wallet: propose new keys, effective after 3 days unless the owner cancels. */
  startRecovery(newOwner: Address, next: { algId: number; keyHash: Hex }) {
    return this.dq.write(this.address, accountAbi, 'startRecovery', [newOwner, next.algId, next.keyHash]);
  }

  completeRecovery() {
    return this.dq.write(this.address, accountAbi, 'completeRecovery', []);
  }

  // ---------------------------------------------------------------- ERC-1271

  /** Signature bytes for isValidSignature(hash, signature), e.g. for off-chain orders. */
  async sign1271(keys: HybridKeys, hash: Hex): Promise<Hex> {
    const chainId = await this.dq.chainId();
    const digest = messageDigest({ chainId, account: this.address, hash });
    return encodeAbiParameters(
      [{ type: 'bytes' }, { type: 'bytes' }, { type: 'bytes' }],
      [await signECDSA(keys.ecdsaPrivateKey, digest), keys.pq.publicKey, signPQ(keys.pq, digest)],
    );
  }

  private self(keys: HybridKeys, data: Hex, opts: { fee?: Fee; nonce?: bigint } = {}): Promise<Hash> {
    return this.signHybrid(keys, { target: this.address, value: 0n, data }, opts).then((s) =>
      this.dq.write(this.address, accountAbi, 'executeHybrid', [s.call, s.deadline, s.fee, s.ecdsaSig, s.pqPublicKey, s.pqSig]),
    );
  }
}
