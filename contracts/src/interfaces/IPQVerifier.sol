// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IPQVerifier
/// @notice A stateless verifier for one post-quantum signature scheme.
/// @dev Verifiers are registered in the SchemeRegistry under a 16-bit algId,
///      so accounts never hard-code a scheme and can follow a new standard.
interface IPQVerifier {
    /// @return The registry id of the scheme, for example 0x0101 for ML-DSA-44.
    function algId() external pure returns (uint16);

    /// @return Exact public key length in bytes.
    function publicKeyLength() external pure returns (uint256);

    /// @return Exact signature length in bytes.
    function signatureLength() external pure returns (uint256);

    /// @notice Verifies `signature` over `message` under `publicKey`.
    /// @dev Must return false, never revert, on malformed input.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool);
}
