# StealthForwarder x EIP-8151 on hegota-devnet-0

Read only: every cell is one `eth_call` with state overrides against the devnet client. No transaction, no deploy, no faucet. Runtime code is injected per call and obtained with `eth_call` without `to`, so immutables are right for this chain (technique: mortezashojaei/pqai-signature-paths).

|  |  |
| --- | --- |
| RPC | https://rpc.hegota-devnet-0.ethpandaops.io |
| Chain id | 705632405 |
| Client | `erigon/3.10.0-dev-d9af3c5e/linux-amd64/go1.27.5` |
| Block (pinned) | 6646 (0x2bca22a7be17fe49..., timestamp 1797327156) |
| Permit2 code | mainnet 0x000000000022D473030F116dDEE9F6B43aC78BA3, code hash 0xc67d1657868aa514 |

## Matrix: StealthForwarder.withdraw, three pull modes x four stealth account states

The stealth key signs the Withdrawal; the relayer sends it with fee 1% of the amount. Migrated payers present the wallet's own signature where the mode takes one (PERMIT2), ECDSA elsewhere.

| Pull mode | EOA | 7702 0xef0100 | 7851 0xef0101 | smart account |
| --- | --- | --- | --- | --- |
| PERMIT (EIP-2612, solmate token) | settles | settles | reverts: SignerCodeRestricted | reverts: SignerCodeRestricted |
| PERMIT2 (batch signature transfer) | settles | reverts: empty data | reverts: SignerCodeRestricted | reverts: SignerCodeRestricted |
| DELEGATE (7702 StealthDelegate) | reverts: empty data | settles | reverts: SignerCodeRestricted | reverts: SignerCodeRestricted |

Reading it: the forwarder verifies the Withdrawal with ecrecover first. EIP-8151 returns nothing for a recovered account that holds contract code or 0xef0101, so every mode ends in `SignerCodeRestricted` for those two states, before any token logic runs. DELEGATE on a plain EOA has no code to call and PERMIT2 on 0xef0100 routes to ERC-1271 on StealthDelegate, which has none; both are product limits, not client behaviour.

Supplementary, 7702 with an ECDSA-1271 delegate (the shape in thread 30787):

| Pull mode | 7702 0xef0100, ECDSA-1271 delegate |
| --- | --- |
| PERMIT (EIP-2612, solmate token) | settles |
| PERMIT2 (batch signature transfer) | settles |

## Relayable vouch() before PERMIT (0xef0101 payer, vouch per relayable-vouches, EIP-712 with deadline, TSTORE vouch per EIP-8151)

One relayer transaction through a batch contract: `vouch(...)` on the payer, then `withdraw`. Two ecrecover inputs matter: the Withdrawal signature (forwarder) and the permit signature (token).

| Calls | Result |
| --- | --- |
| vouch(withdrawal sig, permit sig), then PERMIT withdraw | settles |
| control: vouch only the permit sig, then PERMIT withdraw | reverts: SignerCodeRestricted |
| control: vouch only the withdrawal sig, then PERMIT withdraw | reverts: TransferFailed |
| control: vouch authorized by a key the account does not accept | reverts: InvalidVouchAuthorization |
| control: vouch with an expired deadline | reverts: VouchAuthorizationExpired |
| extra: vouch(withdrawal sig), then PERMIT2 with the wallet's ERC-1271 signature | settles |

A vouch is bound to the exact (hash, v, r, s). With only the Withdrawal vouched, the token permit is swallowed by the forwarder's try/catch and the pull then fails with `TransferFailed`; with only the permit vouched, the forwarder's own check fails first.

## Agreement with the local revm reference (test/DevnetMatrixRef.t.sol, harness of test/Eip8151.t.sol)

All 12 cells match the local result.

## client/src/signerClass.ts vs the client's own ecrecover

| State | signerClass | ecrecoverAllowed (predicted) | devnet ecrecover returns the stealth address | Agrees |
| --- | --- | --- | --- | --- |
| EOA | empty | true | true | yes |
| 7702 0xef0100 | delegated-ecdsa-enabled | true | true | yes |
| 7851 0xef0101 | delegated-ecdsa-disabled | false | false (0x0000000000000000000000000000000000000000) | yes |
| smart account | contract | false | false (0x0000000000000000000000000000000000000000) | yes |

## Pins

- eph-relay base: 8090a18f859d (public mainnet-kit; this repo overlays test/DevnetMatrixRef.t.sol, test/mocks/DevnetMatrixMocks.sol and client/devnet on top of it, see reproduce.sh)
- submodules: lib/forge-std f3dae6e6ee38, lib/permit2 a9f1e5cd88aa, lib/solmate 89365b880c4f
- mortezashojaei/pqai-signature-paths 7fb5b17a3104 (technique), mortezashojaei/relayable-vouches ba7cf71603d4 (src/RelayableVouches.sol vendored in test/mocks/vendor/relayable-vouches, CC0-1.0)
- solc 0.8.28, evm prague, optimizer 10000 runs, via_ir
- injected runtime code hashes: params 0x1ecb4109e58b8e79, fwd 0x66f5a53b57ba59ca, dlg 0x8eeb742cbc1806e9, eph 0x057e157a470366f3, plain 0xb233cf58f88db2ce, pq 0x0958690f61a60c37, ecdsa1271 0x19b6f7d816949ab7, driver 0xebc658be1f0d9d26, probe 0x43948a8a81bf402c, permit2 0xc67d1657868aa514

## Reproduce

```
./reproduce.sh --block 6646
```

Two runs with the same `--block` give an identical file. Keys are public Foundry dev keys; nothing here touches real funds.
