# eph-relay-8151-matrix

How a relayer that verifies a signed withdrawal behaves when the payer's account has migrated to post-quantum signing, measured on a real client of hegota-devnet-0 (Erigon, block 6646).

The relayer under test is `StealthForwarder` from the public [eph-relay](https://github.com/siriusthemaster/eph-relay) repo, at commit `8090a18` on `mainnet-kit`. It verifies the withdrawal signature with `ecrecover`, then pulls the token with EIP-2612 permit, Permit2, or a 7702 delegate. EIP-8151 restricts `ecrecover` for accounts that hold contract code or the `0xef0101` marker, so the question is what each pull mode does for each kind of payer.

## Result in one table

| Pull mode | EOA | 7702 `0xef0100` | 7851 `0xef0101` | smart account |
| --- | --- | --- | --- | --- |
| PERMIT (EIP-2612) | settles | settles | reverts: SignerCodeRestricted | reverts: SignerCodeRestricted |
| PERMIT2 | settles | reverts: empty data | reverts: SignerCodeRestricted | reverts: SignerCodeRestricted |
| DELEGATE (7702) | reverts: empty data | settles | reverts: SignerCodeRestricted | reverts: SignerCodeRestricted |

The relayer's own signature check fails first for migrated and contract payers, before any token logic runs. So a relayer that authenticates the payer with an ECDSA signature breaks for them even when the token itself would accept ERC-1271.

A second table covers a `vouch()` on the payer, relayed in the same transaction (EIP-712 authorization with a deadline, TSTORE vouch per EIP-8151). Vouching both the withdrawal signature and the permit signature settles. Vouching only one of them does not. A wrong authorizer key or an expired deadline reverts. A vouch has to cover every `ecrecover` input in the call path, including the relayer's own check.

Full tables, pins and the agreement check against a local revm reference are in [results/RESULTS.md](results/RESULTS.md). Raw data is in [results/RESULTS.json](results/RESULTS.json).

## Method

- Read only. Every cell is one `eth_call` with state overrides against the devnet client. No transaction, no deploy, no faucet.
- Runtime code is injected per call and obtained with `eth_call` without `to`, so immutables are right for this chain. The technique comes from [mortezashojaei/pqai-signature-paths](https://github.com/mortezashojaei/pqai-signature-paths).
- The block is pinned, so the result does not move.
- All 12 matrix cells also match a local revm run of the same cases.
- Keys are public Foundry dev keys. Nothing here touches real funds.

## Reproduce

Needs git, Foundry (`forge`), Node 20 or newer and network access to the devnet RPC.

```
./reproduce.sh --block 6646
```

The script clones eph-relay at the pinned commit into `work/`, overlays the files from `overlay/`, builds, runs `client/devnet/matrix.mjs` and writes `results/RESULTS.md` and `results/RESULTS.json`. Two runs with the same block give identical files. If the devnet has pruned old state, pick a recent block with `--block N`, and the numbers should still hold as long as the client rules stay the same.

## What is in this repo

| Path | What |
| --- | --- |
| `overlay/client/devnet/matrix.mjs` | the matrix runner |
| `overlay/test/DevnetMatrixRef.t.sol` | local revm reference for the same 12 cells |
| `overlay/test/mocks/DevnetMatrixMocks.sol` | mock accounts and drivers used by both |
| `overlay/test/mocks/vendor/relayable-vouches/` | vendored from [mortezashojaei/relayable-vouches](https://github.com/mortezashojaei/relayable-vouches) at `ba7cf71`, CC0-1.0 (its own license file is included) |
| `results/` | the measured output |

## Scope

This is a measurement of one relayer design against one devnet client. It is not an audit, and the devnet rules for EIP-8151 may still change.

## License

MIT for this repo, except the vendored relayable-vouches files, which are CC0-1.0.
