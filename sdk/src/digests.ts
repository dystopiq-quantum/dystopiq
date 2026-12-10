import { hashTypedData, keccak256, type Address, type Hex } from 'viem';

export interface Call {
  target: Address;
  value: bigint;
  data: Hex;
}

export interface Fee {
  /** ERC-20 used to pay the relayer, or the zero address for the native coin. */
  token: Address;
  amount: bigint;
  /** Who gets paid; the zero address pays whoever submits the transaction. */
  relayer: Address;
}

export const ZERO: Address = '0x0000000000000000000000000000000000000000';
export const NO_FEE: Fee = { token: ZERO, amount: 0n, relayer: ZERO };

const domain = (chainId: number, account: Address) =>
  ({ name: 'DystopiqAccount', version: '1', chainId, verifyingContract: account }) as const;

export function executeDigest(p: {
  chainId: number;
  account: Address;
  call: Call;
  nonce: bigint;
  deadline: bigint;
  pqAlgId: number;
  fee?: Fee;
}): Hex {
  const fee = p.fee ?? NO_FEE;
  return hashTypedData({
    domain: domain(p.chainId, p.account),
    primaryType: 'Execute',
    types: {
      Execute: [
        { name: 'target', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'dataHash', type: 'bytes32' },
        { name: 'nonce', type: 'uint256' },
        { name: 'deadline', type: 'uint256' },
        { name: 'pqAlgId', type: 'uint16' },
        { name: 'feeToken', type: 'address' },
        { name: 'feeAmount', type: 'uint256' },
        { name: 'relayer', type: 'address' },
      ],
    },
    message: {
      target: p.call.target,
      value: p.call.value,
      dataHash: keccak256(p.call.data),
      nonce: p.nonce,
      deadline: p.deadline,
      pqAlgId: p.pqAlgId,
      feeToken: fee.token,
      feeAmount: fee.amount,
      relayer: fee.relayer,
    },
  });
}

export function classicDigest(p: { chainId: number; account: Address; to: Address; value: bigint; nonce: bigint; deadline: bigint }): Hex {
  return hashTypedData({
    domain: domain(p.chainId, p.account),
    primaryType: 'Classic',
    types: {
      Classic: [
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'nonce', type: 'uint256' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    message: { to: p.to, value: p.value, nonce: p.nonce, deadline: p.deadline },
  });
}

export function sessionDigest(p: { chainId: number; account: Address; key: Address; call: Call; sessionNonce: bigint; deadline: bigint }): Hex {
  return hashTypedData({
    domain: domain(p.chainId, p.account),
    primaryType: 'SessionCall',
    types: {
      SessionCall: [
        { name: 'key', type: 'address' },
        { name: 'target', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'dataHash', type: 'bytes32' },
        { name: 'nonce', type: 'uint64' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    message: {
      key: p.key,
      target: p.call.target,
      value: p.call.value,
      dataHash: keccak256(p.call.data),
      nonce: p.sessionNonce,
      deadline: p.deadline,
    },
  });
}

export function rotateDigest(p: { chainId: number; account: Address; algId: number; keyHash: Hex; nonce: bigint }): Hex {
  return hashTypedData({
    domain: domain(p.chainId, p.account),
    primaryType: 'RotateKey',
    types: {
      RotateKey: [
        { name: 'algId', type: 'uint16' },
        { name: 'keyHash', type: 'bytes32' },
        { name: 'nonce', type: 'uint256' },
      ],
    },
    message: { algId: p.algId, keyHash: p.keyHash, nonce: p.nonce },
  });
}

export function messageDigest(p: { chainId: number; account: Address; hash: Hex }): Hex {
  return hashTypedData({
    domain: domain(p.chainId, p.account),
    primaryType: 'Message',
    types: { Message: [{ name: 'hash', type: 'bytes32' }] },
    message: { hash: p.hash },
  });
}

export function multisigApproveDigest(p: {
  chainId: number;
  multisig: Address;
  id: bigint;
  target: Address;
  value: bigint;
  dataHash: Hex;
  configNonce: bigint;
}): Hex {
  return hashTypedData({
    domain: { name: 'DystopiqPQMultisig', version: '1', chainId: p.chainId, verifyingContract: p.multisig },
    primaryType: 'Approve',
    types: {
      Approve: [
        { name: 'id', type: 'uint256' },
        { name: 'target', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'dataHash', type: 'bytes32' },
        { name: 'configNonce', type: 'uint256' },
      ],
    },
    message: { id: p.id, target: p.target, value: p.value, dataHash: p.dataHash, configNonce: p.configNonce },
  });
}
