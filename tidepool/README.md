# Tide Pool

The Tide Pool applies Starfish's design to liquidity. A Tide Pool's notes are shares of a liquidity position in a public pair.
Nothing in the design is specific to a pair: `TidePool` takes four plain ERC-20 tokens at deployment, and each zap takes its pair or pool as a constructor argument.
The first Tide Pool carries TAC/ETH, SPX/ETH and PEPE/ETH. It is live on Ethereum mainnet: `TidePool` at `0x0000000042f1E6B752c846853c337fA0d767004D` since block 26,692,548 (2026-12-23).

A holder puts liquidity in through a zap or a deposit box and, once a block takes the deposit in, holds a note in the chain. Notes are spent inside the chain as in Starfish. An exit pays the liquidity token, ETH or the pair's other token.
`LpZap.sol` says what a note earns: "The pooled unit is the pair's LP share, so what a holder earns in the chain is the pair's swap fees (in the share's price) plus the chain's own share-pool yield".

## How it relates to Starfish

`TidePool` is Starfish's chain contract, `TacitBlocksV2`, changed for four ERC-20 assets. Its NatSpec says: "It runs the block program TacitBlocksV2 runs, unchanged (`contracts/starfish/block`), so the same deployed verifiers check its blocks; the block program binds each block to its chain (`CHAIN`), so a block of one chain never lands on another."
The NatSpec at the top of [`contracts/src/TidePool.sol`](contracts/src/TidePool.sol) lists every difference from `TacitBlocksV2`. Two of them: there is no ETH asset, and governance may only schedule or cancel the drop of a verifier and retire the chain once, which stops new deposits only.

The Tide Pool uses these files under `starfish/`, and this folder does not copy them:

| Shared file or folder | Used for |
|---|---|
| `starfish/contracts/starfish/block/` | The block program. The Tide Pool runs it unchanged. |
| `starfish/contracts/starfish/spend/` | The spend relation. |
| `starfish/contracts/starfish/ziren-block/`, `starfish/contracts/starfish/sp1-block/` | The two guest programs that the deployed block verifiers are pinned to. |
| `starfish/contracts/starfish/src/TacitBlocksV2.sol` | `TidePool.sol` imports `IBlockVerifier` and `ITurns` from it. `TidePool`, the seats contract and `TideBoxes` were compiled with it. |
| `starfish/contracts/starfish/src/TacitV2Hasher.sol` | `TidePool.sol` imports `ITacitV2Hasher` from it: the hashes of the exodus. The same three contracts were compiled with it. |
| `starfish/contracts/starfish/src/TacitSeatsV2.sol` | The Tide Pool's seats contract is a deployment of its own of this source. |
| `starfish/contracts/starfish/src/TacitV2Boxes.sol` | `TideBoxes` was compiled with it. |

Each of the four Solidity files has the same bytes in Sourcify's records of the Tide Pool's contracts as under `starfish/`. [`VERIFIED.md`](VERIFIED.md) gives the sha256 of each.

## What is in this folder

Every file here is a source file that Sourcify holds for a deployed Tide Pool contract, byte for byte. [`VERIFIED.md`](VERIFIED.md) lists the fifteen contracts with address, compiler, settings and match, and says where each verified file is.

| Path | What it is |
|---|---|
| [`contracts/src/TidePool.sol`](contracts/src/TidePool.sol) | The chain: blocks, deposits, exits, the forced queue and the exodus. |
| [`contracts/src/LpZap.sol`](contracts/src/LpZap.sol) | Deposits into and pays out of an asset whose token is a Uniswap V2 pair's liquidity token, from and to either side of the pair, in one transaction. Deployed for SPX/ETH and for PEPE/ETH. |
| [`contracts/src/PrecisionLpZap.sol`](contracts/src/PrecisionLpZap.sol) | The same for a Precision pool that pairs ETH with one ERC-20. Deployed for TAC/ETH. |
| [`contracts/src/LpDepositZap.sol`](contracts/src/LpDepositZap.sol) | Deposits liquidity tokens the holder already has. No swap and no price. |
| [`contracts/src/LpExitBoxes.sol`](contracts/src/LpExitBoxes.sol) | One-step exits: the payout is fixed when the spend is made, and anyone can finish it once a block has landed. |
| [`contracts/src/TideBoxes.sol`](contracts/src/TideBoxes.sol) | Deposit boxes: an address per asset and owner that a plain transfer can pay. |
| [`contracts/src/ScaledToken.sol`](contracts/src/ScaledToken.sol), [`contracts/src/CoarseToken.sol`](contracts/src/CoarseToken.sol) | Plain ERC-20 wrappers that hold a liquidity token one for one at a finer or a coarser unit, so the chain's fixed value unit fits it. tSPXLP is a `ScaledToken`, tTACLP a `CoarseToken`. |
| [`lib/solady/`](lib/solady) | The four solady files the contracts were compiled with. |
| [`variants/`](variants) | One solady file that the seats contract was verified with in other bytes than the rest. |

The first Tide Pool's four assets are the SPX/ETH liquidity token wrapped as tSPXLP, the PEPE/ETH liquidity token itself, the TAC/ETH liquidity token wrapped as tTACLP, and BOLD. Of BOLD, `TideBoxes.sol` says: "An asset with no zap (BOLD) is a plain token box."

There are no build files here. To compile a contract as it was verified, lay out the files of its table in `VERIFIED.md` at their verified paths (`src/...` and `../lib/...`) and use the compiler version and settings given there.
The wallet pages and the relay servers of the Tide Pool are in [`z0r0z/tacit`](https://github.com/z0r0z/tacit) (`dapp/spx/`, `dapp/tac/tide/`, `server/tide-move.mjs`, `server/tide-exit.mjs`), not here.

## Deployed on Ethereum mainnet

| Contract | Address |
|---|---|
| `TidePool` | `0x0000000042f1E6B752c846853c337fA0d767004D` |
| `TacitSeatsV2` (the Tide Pool's own seats) | `0x000000A97b7798ab0a1eE1146b455Ff287B6D08D` |
| `TideBoxes` | `0xb71780e9333b7777B4eBA3b0f1Ae5AF29e58057c` |
| `LpZap` (SPX/ETH) | `0x000000CedFCB50Ffff83C49061A90233F0f18128` |
| `LpZap` (PEPE/ETH) | `0x00000021Bd2c6a18C53D3EEeADEd21ceCF08CbC1` |
| `PrecisionLpZap` (TAC/ETH) | `0x00000015260CF6BCA2aF92b72EA04275A2A1502D` |

The other nine (the deposit zaps, the exit boxes and the two wrappers) are in [`VERIFIED.md`](VERIFIED.md). For all fifteen, Sourcify reports a match of the creation code and of the runtime code.

## Review

The Tide Pool runs Starfish's block and spend programs, which JadeWard reviewed for Starfish. The reports are in [`../starfish/review/jadeward/`](../starfish/review/jadeward).
