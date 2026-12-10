// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPQVerifier} from "../interfaces/IPQVerifier.sol";
import {Shake} from "./Shake.sol";

/// @title MLDSA44Verifier
/// @notice On-chain verification of ML-DSA-44 signatures, NIST FIPS 204 (August 2024),
///         pure mode with an empty context string.
/// @dev Two paths, same result:
///      - Expanded keys (fast). Anyone can call expandKey(pk, row) for rows 0..3 once per key.
///        Each call stores the public matrix row A_i (NTT domain), NTT(t1_i * 2^d) and, for row 0,
///        tr = H(pk) as contract code (SSTORE2 style). Verification then skips ExpandA, which is
///        about 80 Keccak permutations, and reads the key data with EXTCODECOPY.
///      - Raw keys (slow, fully stateless). Used automatically when a key was never expanded.
/// @dev Matches ML-DSA.Verify exactly: tr = H(pk), mu = H(tr || 0x00 || 0x00 || M),
///      c = SampleInBall(c~), w'1 = UseHint(h, A z - c t1 2^d), check c~ == H(mu || w1Encode(w'1)).
///      SHAKE128/256 run in Shake.sol; the NTT works on uint256 words in memory.
///      Tested against the noble post-quantum library (v0.4.1), which passes the NIST vectors.
contract MLDSA44Verifier is IPQVerifier {
    struct Expanded {
        address[4] rows;
        bytes32 tr0;
        bytes32 tr1;
    }

    /// @notice keccak256(publicKey) => stored expansion
    mapping(bytes32 => Expanded) internal _expanded;

    event KeyRowExpanded(bytes32 indexed keyHash, uint256 row, address data);

    uint256 internal constant ROW_BYTES = 3840; // 5 polys x 256 x 3 bytes: A_i0..A_i3, T_i

    uint16 public constant ALG_ID = 0x0101;
    uint256 internal constant PK_LEN = 1312;
    uint256 internal constant SIG_LEN = 2420;

    uint256 internal constant Q = 8380417;
    uint256 internal constant F = 8347681; // 256^-1 mod q
    uint256 internal constant GAMMA1 = 1 << 17;
    uint256 internal constant TWO_GAMMA2 = 190464; // 2 * (q - 1) / 88
    uint256 internal constant GAMMA2 = 95232;
    uint256 internal constant BETA = 78; // tau * eta = 39 * 2
    uint256 internal constant OMEGA = 80;
    uint256 internal constant TAU = 39;

    // zetas[i] = 1753^brv8(i) mod q, 4 bytes each, big-endian
    bytes internal constant ZETAS = hex"0000000100495e020039756700396569004f062b0053df73004fe033004f066b0076b1ae00360dd50028edb000207fe4003972830070894a00088192006d3dc8004c72940041e0b40028a3d20066528a004a18a700794034000a52ee006b7d81004e9f1d001a2877002571df001649ee007611bd00492bb7002af6970022d8d50036f72a0030911e0029d13f004926730050685f002010a2003887f70011b2c3000603a4000e2bed0010b72c004a5f35001f9d1500428cd4003177f40020e61200341c1d001ad873007366810049553f003952f60062564a0065ad0500439a1c0053aa5f0030b62200087f38003b0e6d002c83da001c496e00330e2b001c5b70002ee3f100137eb90057a930003ac6ef003fd54c004eb2ea00503ee1007bb175002648b4001ef256001d90a20045a6d4002ae59b0052589c006ef1f5003f72880017510200075d59001187ba0052aca900773e9e000296d8002592ec004cff1200404ce8004aa582001e54e6004f16c1001a7e790003978f004e48170031b859005884cc001b4827005b63d0005d787a0035225e00400c7e006c09d1005bd532006bc4d300258ecb002e534c00097a6c003b8820006d285c002ca4f800337caa0014b2a0005585360028f1860055795d004af67000234a860075e8260078de660005528c007adf59000f6e17005bf3da00459b7e00628b34005dbecb001a9e7b000006d9006257c500574b3c0069a8ef002898380064b5fe007ef8f5002a4e7800120a23000154a80009b7ff00435e8700437ff8005cd5b4004dc04e004728af007f735d000c8d0d000f66d5005a6d800061ab9800185d9600437f310046829800662960004bd5790028de0600465d8d0049b0e30009b434007c0db3005a68b000409ba90064d3d50021762a0065859100246e390048c39b007bc759004f585900392db2002309230012eb6700454df20030c31c002854240013232e007faf80002dbfcb00022a0b007e832c0026587a006b337500095b76006be1cc005e061e0078e00d00628c37003da604004ae53c001f1d68006330bb007361b8005ea06c00671ac700201fc6005ba4ff0060d7720008f201006de02400080e6d0056038e00695688001e6d3e002603bd006a9dfa0007c017006dbfd40074d0bd0063e1e300519573007ab60d002867ba002decd40058018c003f4cf5000b700900427e23003cbd370027333300673957001a4b5d00196926001ef2060011c14e004c76c8003cf42f007fb19a006af66c002e1669003352d6000347600008526000741e78002f6316006f0a110007c0f100776d0b000d1ff000345824000223d40068c559005e8885002faa320023fc65005e69420051e0ed0065adb3002ca5e60079e1fe007b40640035e1dd00433aac00464ade001cfe140073f1ce0010170e0074b6d7";

    // word offsets inside the scratch buffer (each poly is 256 words)
    uint256 internal constant OFF_Z = 0; // 4 polys: NTT(z_j)
    uint256 internal constant OFF_C = 1024; // NTT(c)
    uint256 internal constant OFF_T = 1280; // NTT(t1_i * 2^d) * NTT(c)
    uint256 internal constant OFF_W = 1536; // sum_j A_ij * NTT(z_j)
    uint256 internal constant OFF_A = 1792; // A_ij
    uint256 internal constant WORDS = 2048;

    function algId() external pure returns (uint16) {
        return ALG_ID;
    }

    function publicKeyLength() external pure returns (uint256) {
        return PK_LEN;
    }

    function signatureLength() external pure returns (uint256) {
        return SIG_LEN;
    }

    /// @notice True once all four rows of `publicKey` are expanded.
    function isExpanded(bytes calldata publicKey) public view returns (bool) {
        Expanded storage e = _expanded[keccak256(publicKey)];
        return e.rows[0] != address(0) && e.rows[1] != address(0) && e.rows[2] != address(0)
            && e.rows[3] != address(0);
    }

    /// @notice Stores row `row` (0..3) of the expanded public key. Permissionless and idempotent.
    /// @dev Costs roughly 4M gas per row; split in four so each call fits any block gas limit.
    function expandKey(bytes calldata publicKey, uint256 row) external returns (address data) {
        require(publicKey.length == PK_LEN, "MLDSA44: bad key length");
        require(row < 4, "MLDSA44: bad row");
        bytes32 keyHash = keccak256(publicKey);
        Expanded storage e = _expanded[keyHash];
        if (e.rows[row] != address(0)) return e.rows[row];

        uint256 pkOff;
        assembly {
            pkOff := publicKey.offset
        }
        uint256[] memory poly = new uint256[](256);
        uint256 pp;
        assembly ("memory-safe") {
            pp := add(poly, 32)
        }
        bytes memory blob = new bytes(1 + ROW_BYTES); // leading STOP byte keeps the data uncallable
        bytes32 rho = bytes32(publicKey[0:32]);
        for (uint256 j = 0; j < 4; ++j) {
            _rejNTTPoly(rho, j, row, pp);
            _pack(pp, blob, 1 + 768 * j);
        }
        _decodeT1(pkOff + 32 + 320 * row, pp);
        _ntt(pp, ZETAS);
        _pack(pp, blob, 1 + 768 * 4);

        bytes memory init = abi.encodePacked(hex"61", uint16(blob.length), hex"80600a3d393df3", blob);
        bytes32 salt = keccak256(abi.encode(keyHash, row));
        assembly ("memory-safe") {
            data := create2(0, add(init, 32), mload(init), salt)
        }
        require(data != address(0), "MLDSA44: store failed");
        e.rows[row] = data;
        if (row == 0) {
            bytes memory tr = Shake.shake256(publicKey, 64);
            e.tr0 = bytes32(_slice32(tr, 0));
            e.tr1 = bytes32(_slice32(tr, 32));
        }
        emit KeyRowExpanded(keyHash, row, data);
    }

    /// @inheritdoc IPQVerifier
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        if (publicKey.length != PK_LEN || signature.length != SIG_LEN) return false;

        (bool okHint, uint256[4] memory hint) = _decodeHint(signature[2336:2420]);
        if (!okHint) return false;

        uint256 sigOff;
        uint256 pkOff;
        assembly {
            sigOff := signature.offset
            pkOff := publicKey.offset
        }
        uint256[] memory buf = new uint256[](WORDS);
        uint256 base;
        assembly ("memory-safe") {
            base := add(buf, 32)
        }
        bytes memory zetas = ZETAS;

        if (!_decodeZ(sigOff + 32, base + OFF_Z * 32)) return false;
        for (uint256 j = 0; j < 4; ++j) {
            _ntt(base + (OFF_Z + 256 * j) * 32, zetas);
        }

        Expanded storage e = _expanded[keccak256(publicKey)];
        bool fast = e.rows[0] != address(0) && e.rows[1] != address(0) && e.rows[2] != address(0)
            && e.rows[3] != address(0);

        bytes memory mu;
        {
            bytes memory tr = fast ? abi.encodePacked(e.tr0, e.tr1) : Shake.shake256(publicKey, 64);
            mu = Shake.shake256(abi.encodePacked(tr, uint16(0), message), 64);
        }

        bytes32 cTilde = bytes32(signature[0:32]);
        _sampleInBall(cTilde, base + OFF_C * 32);
        _ntt(base + OFF_C * 32, zetas);

        bytes32 rho = bytes32(publicKey[0:32]);
        bytes memory w1 = new bytes(768 + 32);
        bytes memory rowData = fast ? new bytes(ROW_BYTES + 32) : new bytes(0);
        for (uint256 i = 0; i < 4; ++i) {
            _zero(base + OFF_W * 32);
            if (fast) {
                address ptr = e.rows[i];
                assembly ("memory-safe") {
                    extcodecopy(ptr, add(rowData, 32), 1, 3840)
                }
                for (uint256 j = 0; j < 4; ++j) {
                    _mulAccPacked(base + OFF_W * 32, rowData, 768 * j, base + (OFF_Z + 256 * j) * 32);
                }
                _unpack(rowData, 768 * 4, base + OFF_T * 32);
            } else {
                for (uint256 j = 0; j < 4; ++j) {
                    _rejNTTPoly(rho, j, i, base + OFF_A * 32);
                    _mulAcc(base + OFF_W * 32, base + OFF_A * 32, base + (OFF_Z + 256 * j) * 32);
                }
                _decodeT1(pkOff + 32 + 320 * i, base + OFF_T * 32);
                _ntt(base + OFF_T * 32, zetas);
            }
            _pointwise(base + OFF_T * 32, base + OFF_C * 32);
            _sub(base + OFF_W * 32, base + OFF_T * 32);
            _invNtt(base + OFF_W * 32, zetas);
            _useHintPack(base + OFF_W * 32, hint[i], w1, 192 * i);
        }
        assembly ("memory-safe") {
            mstore(w1, 768)
        }
        bytes memory c2 = Shake.shake256(abi.encodePacked(mu, w1), 32);
        return bytes32(c2) == cTilde;
    }

    // ------------------------------------------------------------------ packed key data

    function _slice32(bytes memory b, uint256 off) internal pure returns (bytes32 r) {
        assembly ("memory-safe") {
            r := mload(add(add(b, 32), off))
        }
    }

    /// @dev 256 coefficients (< 2^23) -> 768 bytes, 3 bytes big-endian each.
    function _pack(uint256 p, bytes memory out, uint256 off) internal pure {
        assembly ("memory-safe") {
            let o := add(add(out, 32), off)
            for { let i := 0 } lt(i, 256) { i := add(i, 1) } {
                let v := mload(add(p, mul(i, 32)))
                let q := add(o, mul(i, 3))
                mstore8(q, shr(16, v))
                mstore8(add(q, 1), and(shr(8, v), 0xff))
                mstore8(add(q, 2), and(v, 0xff))
            }
        }
    }

    function _unpack(bytes memory src, uint256 off, uint256 dst) internal pure {
        assembly ("memory-safe") {
            let s := add(add(src, 32), off)
            for { let i := 0 } lt(i, 256) { i := add(i, 1) } {
                mstore(add(dst, mul(i, 32)), shr(232, mload(add(s, mul(i, 3)))))
            }
        }
    }

    /// @dev acc += unpack(src[off..]) o b
    function _mulAccPacked(uint256 acc, bytes memory src, uint256 off, uint256 b) internal pure {
        assembly ("memory-safe") {
            let s := add(add(src, 32), off)
            for { let i := 0 } lt(i, 256) { i := add(i, 1) } {
                let x := add(acc, mul(i, 32))
                let a := shr(232, mload(add(s, mul(i, 3))))
                mstore(x, addmod(mload(x), mulmod(a, mload(add(b, mul(i, 32))), 8380417), 8380417))
            }
        }
    }

    // ------------------------------------------------------------------ decoding

    function _decodeHint(bytes calldata h) internal pure returns (bool ok, uint256[4] memory rows) {
        uint256 k = 0;
        for (uint256 i = 0; i < 4; ++i) {
            uint256 end = uint8(h[OMEGA + i]);
            if (end < k || end > OMEGA) return (false, rows);
            uint256 mask = 0;
            for (uint256 j = k; j < end; ++j) {
                uint256 idx = uint8(h[j]);
                if (j > k && idx <= uint8(h[j - 1])) return (false, rows);
                mask |= 1 << idx;
            }
            rows[i] = mask;
            k = end;
        }
        for (uint256 j = k; j < OMEGA; ++j) {
            if (h[j] != 0) return (false, rows);
        }
        return (true, rows);
    }

    /// @dev z is 4 polys x 256 coefficients x 18 bits, little-endian, value = gamma1 - raw.
    function _decodeZ(uint256 cd, uint256 dst) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            ok := 1
            for { let g := 0 } lt(g, 256) { g := add(g, 1) } {
                // 9 bytes -> 4 coefficients
                let w := calldataload(add(cd, mul(g, 9)))
                let v := 0
                for { let t := 0 } lt(t, 9) { t := add(t, 1) } { v := or(v, shl(mul(t, 8), byte(t, w))) }
                for { let c := 0 } lt(c, 4) { c := add(c, 1) } {
                    let r := and(shr(mul(c, 18), v), 0x3ffff)
                    // |gamma1 - r| < gamma1 - beta  <=>  beta < r < 2*gamma1 - beta
                    if or(iszero(gt(r, 78)), iszero(lt(r, 262066))) { ok := 0 }
                    let val := 0
                    switch gt(r, 131072)
                    case 0 { val := sub(131072, r) }
                    default { val := sub(8380417, sub(r, 131072)) }
                    mstore(add(dst, mul(add(mul(g, 4), c), 32)), val)
                }
            }
        }
    }

    /// @dev t1 is 256 coefficients x 10 bits; stores t1 * 2^13 (always below q).
    function _decodeT1(uint256 cd, uint256 dst) internal pure {
        assembly ("memory-safe") {
            for { let g := 0 } lt(g, 64) { g := add(g, 1) } {
                let w := calldataload(add(cd, mul(g, 5)))
                let v := or(or(or(byte(0, w), shl(8, byte(1, w))), or(shl(16, byte(2, w)), shl(24, byte(3, w)))), shl(32, byte(4, w)))
                for { let c := 0 } lt(c, 4) { c := add(c, 1) } {
                    mstore(add(dst, mul(add(mul(g, 4), c), 32)), shl(13, and(shr(mul(c, 10), v), 0x3ff)))
                }
            }
        }
    }

    // ------------------------------------------------------------------ sampling

    /// @dev FIPS 204 Algorithm 29. Writes c with coefficients in {0, 1, q-1}.
    function _sampleInBall(bytes32 cTilde, uint256 dst) internal pure {
        for (uint256 blocks = 1; ; ++blocks) {
            bytes memory s = Shake.shake256(abi.encodePacked(cTilde), 136 * blocks);
            bool done;
            assembly ("memory-safe") {
                for { let i := 0 } lt(i, 256) { i := add(i, 1) } { mstore(add(dst, mul(i, 32)), 0) }
                let p := add(s, 32)
                let len := mload(s)
                // 64 sign bits, little-endian
                let signs := 0
                for { let t := 0 } lt(t, 8) { t := add(t, 1) } { signs := or(signs, shl(mul(t, 8), byte(0, mload(add(p, t))))) }
                let pos := 8
                done := 1
                for { let i := 217 } lt(i, 256) { i := add(i, 1) } {
                    let b := 256
                    for { } gt(b, i) { } {
                        if iszero(lt(pos, len)) { done := 0 break }
                        b := byte(0, mload(add(p, pos)))
                        pos := add(pos, 1)
                    }
                    if iszero(done) { break }
                    mstore(add(dst, mul(i, 32)), mload(add(dst, mul(b, 32))))
                    let val := 1
                    if and(shr(sub(i, 217), signs), 1) { val := 8380416 }
                    mstore(add(dst, mul(b, 32)), val)
                }
            }
            if (done) return;
        }
    }

    /// @dev FIPS 204 Algorithm 30 on SHAKE128(rho || j || i): A_ij straight in the NTT domain.
    function _rejNTTPoly(bytes32 rho, uint256 j, uint256 i, uint256 dst) internal pure {
        bytes memory seed = abi.encodePacked(rho, uint8(j), uint8(i));
        for (uint256 blocks = 5; ; ++blocks) {
            bytes memory s = Shake.shake128(seed, 168 * blocks);
            uint256 n;
            assembly ("memory-safe") {
                let p := add(s, 32)
                let len := mload(s)
                for { let o := 0 } and(lt(n, 256), iszero(gt(add(o, 3), len))) { o := add(o, 3) } {
                    let w := mload(add(p, o))
                    let t := and(or(or(byte(0, w), shl(8, byte(1, w))), shl(16, byte(2, w))), 0x7fffff)
                    if lt(t, 8380417) {
                        mstore(add(dst, mul(n, 32)), t)
                        n := add(n, 1)
                    }
                }
            }
            if (n == 256) return;
        }
    }

    // ------------------------------------------------------------------ arithmetic

    function _ntt(uint256 p, bytes memory zetas) internal pure {
        assembly ("memory-safe") {
            let zp := add(zetas, 32)
            let k := 1
            for { let len := 128 } gt(len, 0) { len := shr(1, len) } {
                let step := mul(len, 32)
                for { let start := 0 } lt(start, 256) { start := add(start, mul(len, 2)) } {
                    let zeta := shr(224, mload(add(zp, mul(k, 4))))
                    k := add(k, 1)
                    let a := add(p, mul(start, 32))
                    let end := add(a, step)
                    for { } lt(a, end) { a := add(a, 32) } {
                        let bb := add(a, step)
                        let t := mulmod(zeta, mload(bb), 8380417)
                        let x := mload(a)
                        mstore(bb, addmod(x, sub(8380417, t), 8380417))
                        mstore(a, addmod(x, t, 8380417))
                    }
                }
            }
        }
    }

    function _invNtt(uint256 p, bytes memory zetas) internal pure {
        assembly ("memory-safe") {
            let zp := add(zetas, 32)
            let k := 255
            for { let len := 1 } lt(len, 256) { len := shl(1, len) } {
                let step := mul(len, 32)
                for { let start := 0 } lt(start, 256) { start := add(start, mul(len, 2)) } {
                    let zeta := shr(224, mload(add(zp, mul(k, 4))))
                    k := sub(k, 1)
                    let a := add(p, mul(start, 32))
                    let end := add(a, step)
                    for { } lt(a, end) { a := add(a, 32) } {
                        let bb := add(a, step)
                        let t := mload(a)
                        let u := mload(bb)
                        mstore(a, addmod(t, u, 8380417))
                        mstore(bb, mulmod(zeta, addmod(u, sub(8380417, t), 8380417), 8380417))
                    }
                }
            }
            for { let i := 0 } lt(i, 256) { i := add(i, 1) } {
                let a := add(p, mul(i, 32))
                mstore(a, mulmod(8347681, mload(a), 8380417))
            }
        }
    }

    function _pointwise(uint256 a, uint256 b) internal pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 8192) { i := add(i, 32) } {
                mstore(add(a, i), mulmod(mload(add(a, i)), mload(add(b, i)), 8380417))
            }
        }
    }

    function _mulAcc(uint256 acc, uint256 a, uint256 b) internal pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 8192) { i := add(i, 32) } {
                let x := add(acc, i)
                mstore(x, addmod(mload(x), mulmod(mload(add(a, i)), mload(add(b, i)), 8380417), 8380417))
            }
        }
    }

    function _sub(uint256 a, uint256 b) internal pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 8192) { i := add(i, 32) } {
                let x := add(a, i)
                mstore(x, addmod(mload(x), sub(8380417, mload(add(b, i))), 8380417))
            }
        }
    }

    function _zero(uint256 a) internal pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 8192) { i := add(i, 32) } { mstore(add(a, i), 0) }
        }
    }

    /// @dev UseHint (FIPS 204 Algorithm 40) for gamma2 = (q-1)/88, then w1Encode (6 bits each).
    function _useHintPack(uint256 p, uint256 hmask, bytes memory out, uint256 outOff) internal pure {
        assembly ("memory-safe") {
            let o := add(add(out, 32), outOff)
            for { let g := 0 } lt(g, 64) { g := add(g, 1) } {
                let packed := 0
                for { let c := 0 } lt(c, 4) { c := add(c, 1) } {
                    let idx := add(mul(g, 4), c)
                    let r := mload(add(p, mul(idx, 32)))
                    // Decompose
                    let r0 := mod(r, 190464)
                    let neg := gt(r0, 95232)
                    let diff := sub(r, r0)
                    if neg { diff := add(r, sub(190464, r0)) }
                    let r1 := 0
                    let pos := 0
                    switch eq(diff, 8380416)
                    case 0 {
                        r1 := div(diff, 190464)
                        pos := and(iszero(neg), gt(r0, 0))
                    }
                    if and(shr(idx, hmask), 1) {
                        switch pos
                        case 1 { r1 := mod(add(r1, 1), 44) }
                        default { r1 := mod(add(r1, 43), 44) }
                    }
                    packed := or(packed, shl(mul(c, 6), r1))
                }
                let q := add(o, mul(g, 3))
                mstore8(q, and(packed, 0xff))
                mstore8(add(q, 1), and(shr(8, packed), 0xff))
                mstore8(add(q, 2), shr(16, packed))
            }
        }
    }
}
