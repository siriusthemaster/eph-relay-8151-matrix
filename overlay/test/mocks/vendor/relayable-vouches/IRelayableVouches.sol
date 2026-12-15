// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.0;

/// @title Relayable vouches for restricted ecRecover
/// @notice Lets any caller set EIP-8151 vouches on an account, on the account's own authorization.
interface IRelayableVouches {
    /// @notice One exact ecRecover input.
    struct Vouch {
        bytes32 hash;
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    /// @notice Sets an EIP-8151 vouch for each input in `vouches`. The vouches are meant to last
    /// until the end of the current transaction, or of the current frame in an EIP-8141 frame
    /// transaction. `vouch` does not clear them.
    /// @param vouches The ecRecover inputs to vouch for. Each `v` must be 27 or 28.
    /// @param deadline The last timestamp at which `authorization` is valid.
    /// @param authorization The account's authorization over `vouchAuthorizationHash(vouches, deadline)`,
    /// in a scheme the account defines. Ignored when the caller is the account itself.
    function vouch(Vouch[] calldata vouches, uint256 deadline, bytes calldata authorization) external;

    /// @notice Returns whether the account currently vouches for this exact input.
    function isVouched(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view returns (bool);

    /// @notice Returns the EIP-712 digest the account authorizes for `vouches` and `deadline`.
    function vouchAuthorizationHash(Vouch[] calldata vouches, uint256 deadline) external view returns (bytes32);
}
