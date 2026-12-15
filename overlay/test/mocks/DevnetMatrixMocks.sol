// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {RelayableVouches} from "./vendor/relayable-vouches/RelayableVouches.sol";

// TEST ONLY mocks for the hegota-devnet-0 EIP-8151 matrix (devnet/RESULTS.md). Never deployed: the matrix
//         injects their runtime code with eth_call state overrides.

bytes4 constant ERC1271_MAGIC = 0x1626ba7e;

/// @dev Plain ecrecover over a 65 byte r,s,v signature. Returns address(0) on any failure, including the empty
///      output EIP-8151 gives for a restricted recovered account.
function _recover(bytes32 digest, bytes calldata sig) view returns (address) {
    if (sig.length != 65) return address(0);
    bytes32 r = bytes32(sig[0:32]);
    bytes32 s = bytes32(sig[32:64]);
    uint8 v = uint8(sig[64]);
    return ecrecover(digest, v, r, s);
}

/// @notice Migrated account delegate. ERC-1271 and vouch authorization are accepted from a separate key that stands
///         in for a post-quantum verifier. It implements the relayable vouch() entrypoint.
contract MatrixPQAccount is RelayableVouches {
    address public immutable authorizer;

    constructor(address authorizer_) {
        authorizer = authorizer_;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        return _recover(hash, sig) == authorizer ? ERC1271_MAGIC : bytes4(0xffffffff);
    }

    function _isValidVouchAuthorization(bytes32 digest, bytes calldata authorization) internal view override returns (bool) {
        address a = _recover(digest, authorization);
        return a != address(0) && a == authorizer;
    }
}

/// @notice The common shape of current 7702 delegates and smart accounts: ERC-1271 accepts the account's own ECDSA key.
///         Once the account is 0xef0101 this check can no longer pass, because ecrecover returns nothing for it.
contract MatrixECDSA1271 {
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        address a = _recover(hash, sig);
        return a != address(0) && a == address(this) ? ERC1271_MAGIC : bytes4(0xffffffff);
    }
}

/// @notice Runs two calls in one transaction as the relayer, so a vouch() and the withdrawal share transient storage.
contract MatrixDriver {
    function run(address t1, bytes calldata d1, address t2, bytes calldata d2) external {
        _call(t1, d1);
        _call(t2, d2);
    }

    function _call(address t, bytes calldata d) private {
        (bool ok, bytes memory ret) = t.call(d);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}

/// @notice Calls ecrecover and returns the result, so the matrix can read the client's own EIP-8151 behaviour for a payer.
contract MatrixProbe {
    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view returns (address) {
        return ecrecover(h, v, r, s);
    }
}
