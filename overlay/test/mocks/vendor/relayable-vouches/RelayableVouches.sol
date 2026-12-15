// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {IRelayableVouches} from "./IRelayableVouches.sol";

/// @title RelayableVouches
/// @notice Reference implementation. An account's delegate code inherits this contract and
/// implements `_isValidVouchAuthorization` with its post-quantum authorization scheme.
abstract contract RelayableVouches is IRelayableVouches {
    /// @dev keccak256("EIP-8151 vouch"), the slot prefix defined by EIP-8151.
    bytes32 internal constant VOUCH_PREFIX = 0x0a49df071b52ad385cf3b868cfb9a22dcb15cf05316eb181a1c94a3b7ef68e19;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("RelayableVouches");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    bytes32 internal constant VOUCH_TYPEHASH = keccak256("Vouch(bytes32 hash,uint8 v,bytes32 r,bytes32 s)");
    bytes32 internal constant VOUCH_AUTHORIZATION_TYPEHASH = keccak256(
        "VouchAuthorization(Vouch[] vouches,uint256 deadline)Vouch(bytes32 hash,uint8 v,bytes32 r,bytes32 s)"
    );

    error VouchAuthorizationExpired(uint256 deadline);
    error InvalidVouchAuthorization();
    error InvalidVouchV(uint8 v);

    /// @inheritdoc IRelayableVouches
    function vouch(Vouch[] calldata vouches, uint256 deadline, bytes calldata authorization) external {
        if (msg.sender != address(this)) {
            if (block.timestamp > deadline) revert VouchAuthorizationExpired(deadline);
            if (!_isValidVouchAuthorization(vouchAuthorizationHash(vouches, deadline), authorization)) {
                revert InvalidVouchAuthorization();
            }
        }
        for (uint256 i; i < vouches.length; ++i) {
            Vouch calldata x = vouches[i];
            if (x.v != 27 && x.v != 28) revert InvalidVouchV(x.v);
            bytes32 slot = _vouchSlot(x.hash, x.v, x.r, x.s);
            assembly ("memory-safe") {
                tstore(slot, 1)
            }
        }
    }

    /// @inheritdoc IRelayableVouches
    function isVouched(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external view returns (bool vouched) {
        bytes32 slot = _vouchSlot(hash, v, r, s);
        assembly ("memory-safe") {
            vouched := iszero(iszero(tload(slot)))
        }
    }

    /// @inheritdoc IRelayableVouches
    function vouchAuthorizationHash(Vouch[] calldata vouches, uint256 deadline) public view returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](vouches.length);
        for (uint256 i; i < vouches.length; ++i) {
            Vouch calldata x = vouches[i];
            hashes[i] = keccak256(abi.encode(VOUCH_TYPEHASH, x.hash, x.v, x.r, x.s));
        }
        bytes32 structHash =
            keccak256(abi.encode(VOUCH_AUTHORIZATION_TYPEHASH, keccak256(abi.encodePacked(hashes)), deadline));
        bytes32 domainSeparator =
            keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, structHash));
    }

    /// @notice ERC-165.
    function supportsInterface(bytes4 interfaceId) public view virtual returns (bool) {
        return interfaceId == type(IRelayableVouches).interfaceId || interfaceId == 0x01ffc9a7;
    }

    /// @dev The EIP-8151 vouch slot for one exact ecRecover input.
    function _vouchSlot(bytes32 hash, uint8 v, bytes32 r, bytes32 s) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(VOUCH_PREFIX, hash, uint256(v), r, s));
    }

    /// @dev Returns whether `authorization` is the account's valid authorization of `digest`.
    /// Implementations MUST use a scheme that does not rely on the account's secp256k1 key.
    function _isValidVouchAuthorization(bytes32 digest, bytes calldata authorization)
        internal
        view
        virtual
        returns (bool);
}
