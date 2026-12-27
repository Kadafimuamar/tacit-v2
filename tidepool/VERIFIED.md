# Tide Pool: verified sources

Every contract below is deployed on Ethereum mainnet (chain id 1) and verified on [Sourcify](https://sourcify.dev).
The sources in this folder are the files Sourcify holds for each address, byte for byte, read on 2026-12-27 from
`https://sourcify.dev/server/v2/contract/1/<address>`. Nothing here was taken from a development tree.

The addresses come from the table "Tide Pool on Ethereum mainnet" of the public Starfish docs page
(`dapp/starfish/docs/index.html` in `z0r0z/tacit`) and from the page configuration `dapp/spx/tide.js` there.

"Match" is the value Sourcify reports for the creation code and for the runtime code. These contracts are compiled with
`bytecode_hash = "none"` and no CBOR metadata, so the bytecode carries no metadata hash for Sourcify to compare.

| Contract | Address | Role | Compiler | Creation match | Runtime match | Deployed in block | Verified |
|---|---|---|---|---|---|---|---|
| `TidePool` | [`0x0000000042f1E6B752c846853c337fA0d767004D`](https://repo.sourcify.dev/1/0x0000000042f1E6B752c846853c337fA0d767004D) | The chain: blocks, deposits, exits | solc 0.8.39+commit.ce47f2c8 | match | match | 26692548 | 2026-12-23 |
| `TacitSeatsV2` | [`0x000000A97b7798ab0a1eE1146b455Ff287B6D08D`](https://repo.sourcify.dev/1/0x000000A97b7798ab0a1eE1146b455Ff287B6D08D) | Seats: who may land a block, and when | solc 0.8.39+commit.ce47f2c8 | match | match | 26692545 | 2026-12-23 |
| `TideBoxes` | [`0xb71780e9333b7777B4eBA3b0f1Ae5AF29e58057c`](https://repo.sourcify.dev/1/0xb71780e9333b7777B4eBA3b0f1Ae5AF29e58057c) | Deposit boxes | solc 0.8.39+commit.ce47f2c8 | match | match | 26700617 | 2026-12-24 |
| `LpZap` | [`0x000000CedFCB50Ffff83C49061A90233F0f18128`](https://repo.sourcify.dev/1/0x000000CedFCB50Ffff83C49061A90233F0f18128) | SPX/ETH zap: in and out with ETH or SPX | solc 0.8.39+commit.ce47f2c8 | match | match | 26692549 | 2026-12-23 |
| `LpDepositZap` | [`0x3cF1ed7EfB6813bac6f95775019405d2216fffa4`](https://repo.sourcify.dev/1/0x3cF1ed7EfB6813bac6f95775019405d2216fffa4) | SPX/ETH: deposits LP already held | solc 0.8.39+commit.ce47f2c8 | match | match | 26697518 | 2026-12-24 |
| `LpExitBoxes` | [`0x00000021B7AaB53Dd3f32950aADC6079BF681A53`](https://repo.sourcify.dev/1/0x00000021B7AaB53Dd3f32950aADC6079BF681A53) | SPX/ETH exit boxes | solc 0.8.39+commit.ce47f2c8 | match | match | 26692553 | 2026-12-23 |
| `ScaledToken` | [`0x0000004E95B6BD00d318551D91a879d0c0cd06E5`](https://repo.sourcify.dev/1/0x0000004E95B6BD00d318551D91a879d0c0cd06E5) | tSPXLP: the SPX/ETH LP at the chain's unit | solc 0.8.39+commit.ce47f2c8 | match | match | 26692546 | 2026-12-23 |
| `LpZap` | [`0x00000021Bd2c6a18C53D3EEeADEd21ceCF08CbC1`](https://repo.sourcify.dev/1/0x00000021Bd2c6a18C53D3EEeADEd21ceCF08CbC1) | PEPE/ETH zap: in and out with ETH or PEPE | solc 0.8.39+commit.ce47f2c8 | match | match | 26692550 | 2026-12-23 |
| `LpDepositZap` | [`0x85d9358307227013Db13384490F60463238AAD5C`](https://repo.sourcify.dev/1/0x85d9358307227013Db13384490F60463238AAD5C) | PEPE/ETH: deposits LP already held | solc 0.8.39+commit.ce47f2c8 | match | match | 26697519 | 2026-12-24 |
| `LpExitBoxes` | [`0x00000061dF62AA831Bc4371bb4ff63fe21F72f1c`](https://repo.sourcify.dev/1/0x00000061dF62AA831Bc4371bb4ff63fe21F72f1c) | PEPE/ETH exit boxes | solc 0.8.39+commit.ce47f2c8 | match | match | 26692554 | 2026-12-23 |
| `PrecisionLpZap` | [`0x00000015260CF6BCA2aF92b72EA04275A2A1502D`](https://repo.sourcify.dev/1/0x00000015260CF6BCA2aF92b72EA04275A2A1502D) | TAC/ETH zap: in and out with ETH or TAC | solc 0.8.39+commit.ce47f2c8 | match | match | 26692551 | 2026-12-23 |
| `LpDepositZap` | [`0xb24d3fdB731Ec918abc1022AFf886AC958dA24B5`](https://repo.sourcify.dev/1/0xb24d3fdB731Ec918abc1022AFf886AC958dA24B5) | TAC/ETH: deposits LP already held | solc 0.8.39+commit.ce47f2c8 | match | match | 26697520 | 2026-12-24 |
| `LpExitBoxes` | [`0x00000087De4Cc3f44d9A8140965636BE8B040123`](https://repo.sourcify.dev/1/0x00000087De4Cc3f44d9A8140965636BE8B040123) | TAC/ETH exit boxes | solc 0.8.39+commit.ce47f2c8 | match | match | 26692555 | 2026-12-23 |
| `CoarseToken` | [`0x0000000Ca78696Ca0B994dB9DeF34da83b3a5DF0`](https://repo.sourcify.dev/1/0x0000000Ca78696Ca0B994dB9DeF34da83b3a5DF0) | tTACLP: the TAC/ETH LP at the chain's unit | solc 0.8.39+commit.ce47f2c8 | match | match | 26692547 | 2026-12-23 |
| `LpDepositZap` | [`0xF6d8865E00949Fee287D2d2C5940cbd2363ED1eb`](https://repo.sourcify.dev/1/0xF6d8865E00949Fee287D2d2C5940cbd2363ED1eb) | BOLD deposit | solc 0.8.39+commit.ce47f2c8 | match | match | 26698620 | 2026-12-24 |

## Compiler settings

The same for all fifteen contracts (from each record's `compilation.compilerSettings`):

```json
{
  "evmVersion": "prague",
  "libraries": {},
  "metadata": {
    "appendCBOR": false,
    "bytecodeHash": "none",
    "useLiteralContent": false
  },
  "optimizer": {
    "enabled": true,
    "runs": 200
  },
  "remappings": [
    "forge-std/=../lib/forge-std/src/",
    "solady/=../lib/solady/src/"
  ],
  "viaIR": true
}
```

Each contract's compilation target is its `fullyQualifiedName` below. The compiler's base path is `tidepool/contracts/`:
a verified path `src/X.sol` is `tidepool/contracts/src/X.sol`, and a verified path `../lib/...` is `tidepool/lib/...`.

## Where each verified file is

A file that Starfish also uses, with the same bytes, is not copied: the table names the file under `starfish/`.
A file that one contract was verified with in other bytes than the rest is under `tidepool/variants/`.

### `TidePool` at `0x0000000042f1E6B752c846853c337fA0d767004D`

Compilation target `src/TidePool.sol:TidePool`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/TacitBlocksV2.sol` | `5b31bf4c558990120d06c7d1ecae8038098113ce13130a8ef9b6de113980f857` | `starfish/contracts/starfish/src/TacitBlocksV2.sol` (same bytes) |
| `src/TacitV2Hasher.sol` | `444aa6a512d24e6dd47aa33091e14744060dee63189cd81ad73dc5da11473873` | `starfish/contracts/starfish/src/TacitV2Hasher.sol` (same bytes) |
| `src/TidePool.sol` | `59718841ce4154ca361d036c66b47044d6f0866fa85a1da404c564b37bf0fee8` | `tidepool/contracts/src/TidePool.sol` |

### `TacitSeatsV2` at `0x000000A97b7798ab0a1eE1146b455Ff287B6D08D`

Compilation target `src/TacitSeatsV2.sol:TacitSeatsV2`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `9d3f890f184b26b67f56097085e8a3286089a1c77e390f1a5bd4498cbeb0956e` | `tidepool/variants/TacitSeatsV2-0x000000A97b7798ab0a1eE1146b455Ff287B6D08D/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/TacitBlocksV2.sol` | `5b31bf4c558990120d06c7d1ecae8038098113ce13130a8ef9b6de113980f857` | `starfish/contracts/starfish/src/TacitBlocksV2.sol` (same bytes) |
| `src/TacitSeatsV2.sol` | `a37ea32fce31456a43792e6e370059dfb7fa5615a072621481c254eea95a49f6` | `starfish/contracts/starfish/src/TacitSeatsV2.sol` (same bytes) |
| `src/TacitV2Hasher.sol` | `444aa6a512d24e6dd47aa33091e14744060dee63189cd81ad73dc5da11473873` | `starfish/contracts/starfish/src/TacitV2Hasher.sol` (same bytes) |

### `TideBoxes` at `0xb71780e9333b7777B4eBA3b0f1Ae5AF29e58057c`

Compilation target `src/TideBoxes.sol:TideBoxes`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/EIP712.sol` | `2b48ebd5ce96632de7fb20298c4cfca00f190d87611c1952a17516c2d226a302` | `tidepool/lib/solady/src/utils/EIP712.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |
| `src/TacitBlocksV2.sol` | `5b31bf4c558990120d06c7d1ecae8038098113ce13130a8ef9b6de113980f857` | `starfish/contracts/starfish/src/TacitBlocksV2.sol` (same bytes) |
| `src/TacitV2Boxes.sol` | `84c445b5f21213464a93f9601dc6fa1ad1a8b143715b97fb86530c3ef47db6ed` | `starfish/contracts/starfish/src/TacitV2Boxes.sol` (same bytes) |
| `src/TacitV2Hasher.sol` | `444aa6a512d24e6dd47aa33091e14744060dee63189cd81ad73dc5da11473873` | `starfish/contracts/starfish/src/TacitV2Hasher.sol` (same bytes) |
| `src/TideBoxes.sol` | `5d6515904c29506e59e83515b048cadb2bcc0922e76705f939895e323dfba52c` | `tidepool/contracts/src/TideBoxes.sol` |

### `LpZap` at `0x000000CedFCB50Ffff83C49061A90233F0f18128`

Compilation target `src/LpZap.sol:LpZap`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `LpDepositZap` at `0x3cF1ed7EfB6813bac6f95775019405d2216fffa4`

Compilation target `src/LpDepositZap.sol:LpDepositZap`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpDepositZap.sol` | `1ee123085551d07845b7adf72d75aa7532e37dd97a5d94bae2763979c5713ed3` | `tidepool/contracts/src/LpDepositZap.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `LpExitBoxes` at `0x00000021B7AaB53Dd3f32950aADC6079BF681A53`

Compilation target `src/LpExitBoxes.sol:LpExitBoxes`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpExitBoxes.sol` | `ad761c7fcc8c7d8570bdc939d3ffb6655cb342bd99bbc77eb45b0d010fa5899e` | `tidepool/contracts/src/LpExitBoxes.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `ScaledToken` at `0x0000004E95B6BD00d318551D91a879d0c0cd06E5`

Compilation target `src/ScaledToken.sol:ScaledToken`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `LpZap` at `0x00000021Bd2c6a18C53D3EEeADEd21ceCF08CbC1`

Compilation target `src/LpZap.sol:LpZap`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `LpDepositZap` at `0x85d9358307227013Db13384490F60463238AAD5C`

Compilation target `src/LpDepositZap.sol:LpDepositZap`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpDepositZap.sol` | `1ee123085551d07845b7adf72d75aa7532e37dd97a5d94bae2763979c5713ed3` | `tidepool/contracts/src/LpDepositZap.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `LpExitBoxes` at `0x00000061dF62AA831Bc4371bb4ff63fe21F72f1c`

Compilation target `src/LpExitBoxes.sol:LpExitBoxes`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpExitBoxes.sol` | `ad761c7fcc8c7d8570bdc939d3ffb6655cb342bd99bbc77eb45b0d010fa5899e` | `tidepool/contracts/src/LpExitBoxes.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `PrecisionLpZap` at `0x00000015260CF6BCA2aF92b72EA04275A2A1502D`

Compilation target `src/PrecisionLpZap.sol:PrecisionLpZap`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/CoarseToken.sol` | `b2fcf1f6ed797fd5a8e1200b1908bb483fe1e5ca7b7cd35c330841a9aafb772e` | `tidepool/contracts/src/CoarseToken.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/PrecisionLpZap.sol` | `768e0c1a9b373d0aefcd04152aaaf939e5e65b65f21a5330da9babad49e0d158` | `tidepool/contracts/src/PrecisionLpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `LpDepositZap` at `0xb24d3fdB731Ec918abc1022AFf886AC958dA24B5`

Compilation target `src/LpDepositZap.sol:LpDepositZap`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpDepositZap.sol` | `1ee123085551d07845b7adf72d75aa7532e37dd97a5d94bae2763979c5713ed3` | `tidepool/contracts/src/LpDepositZap.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `LpExitBoxes` at `0x00000087De4Cc3f44d9A8140965636BE8B040123`

Compilation target `src/LpExitBoxes.sol:LpExitBoxes`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpExitBoxes.sol` | `ad761c7fcc8c7d8570bdc939d3ffb6655cb342bd99bbc77eb45b0d010fa5899e` | `tidepool/contracts/src/LpExitBoxes.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |

### `CoarseToken` at `0x0000000Ca78696Ca0B994dB9DeF34da83b3a5DF0`

Compilation target `src/CoarseToken.sol:CoarseToken`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/CoarseToken.sol` | `b2fcf1f6ed797fd5a8e1200b1908bb483fe1e5ca7b7cd35c330841a9aafb772e` | `tidepool/contracts/src/CoarseToken.sol` |

### `LpDepositZap` at `0xF6d8865E00949Fee287D2d2C5940cbd2363ED1eb`

Compilation target `src/LpDepositZap.sol:LpDepositZap`.

| Verified path | sha256 | In this repository |
|---|---|---|
| `../lib/solady/src/tokens/ERC20.sol` | `0b96ce470f2ab3facccaa56c7aa9dd244dffb967ac9331f0747b5ad1c68f203d` | `tidepool/lib/solady/src/tokens/ERC20.sol` |
| `../lib/solady/src/utils/FixedPointMathLib.sol` | `8b04fa29bffdc73e1f4ae72dfc7bd7eb7cbf97767e1b84ee4e50a1b9ca0b5ab6` | `tidepool/lib/solady/src/utils/FixedPointMathLib.sol` |
| `../lib/solady/src/utils/SafeTransferLib.sol` | `395cd7802ab0a7efaf0d7ad33c980bbe45ebf571de660938739fa2d4c6078458` | `tidepool/lib/solady/src/utils/SafeTransferLib.sol` |
| `src/LpDepositZap.sol` | `1ee123085551d07845b7adf72d75aa7532e37dd97a5d94bae2763979c5713ed3` | `tidepool/contracts/src/LpDepositZap.sol` |
| `src/LpZap.sol` | `7e5d326e503763a0a4b1b39f7d224d54488ce16410fd91288f8d75f4b1ab5730` | `tidepool/contracts/src/LpZap.sol` |
| `src/ScaledToken.sol` | `c443e4cbee68801099e627f33c758051b9bbd007688410b673037f40e5900128` | `tidepool/contracts/src/ScaledToken.sol` |
