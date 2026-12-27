// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {SeatFixture} from "./SeatFixture.sol";
import {TaxisSeatDraw, ISeats, ISeatToken, SeatTerms} from "../src/TaxisSeatDraw.sol";
import {TaxisSeatGate} from "../src/TaxisSeatGate.sol";
import {TaxisLocks} from "../src/TaxisLocks.sol";
import {TaxisArt} from "taxis-vault/TaxisArt.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";

/// the cheats this export needs beyond `SeatFixture`'s own list
interface XVm {
    function dumpState(string calldata path) external;
    function writeFile(string calldata path, string calldata data) external;
    function toString(bytes calldata) external pure returns (string memory);
    function toString(uint256) external pure returns (string memory);
    function toString(address) external pure returns (string memory);
    function toString(bytes32) external pure returns (string memory);
    function getBlockNumber() external view returns (uint256);
    function getBlockTimestamp() external view returns (uint256);
    function deal(address, uint256) external;
    function envOr(string calldata, uint256) external view returns (uint256);
}

/// EXPORT for an independent EVM client, not a check (contracts/poolv2/test/slow/ForkGasExport.t.sol's pattern, for the txBTC seat
/// gate's deployment). With FORK_GAS_EXPORT=<name> in the environment it dumps the state the seat gate is deployed into and writes the
/// four creation transactions `DeployTaxisSeatGate` sends (the draw, the locks, the gate, the art contract), each as a plain creation
/// by SENDER, for `tools/fork-gas/fork-gas.py` to run on go-ethereum's `evm t8n` under two forks:
///     fork-gas-out/<name>-seat-state-t0.json, fork-gas-out/<name>-seat-tx-<scenario>.json
/// foundry.toml opens no directory for writing here, and forge 1.5.1 does not take FOUNDRY_FS_PERMISSIONS from the environment over
/// the file's list, so the run needs one more entry in foundry.toml's `fs_permissions`:
///     { access = "read-write", path = "./fork-gas-out" }
/// and then:
///     mkdir -p fork-gas-out && FORK_GAS_EXPORT=fg forge test --match-path test/ForkGasExportSeat.t.sol -vv
/// Without the variable the test is skipped.
///
/// WHAT IS REAL: the four contracts' creation code as this build makes it, and the seats contract's deployed runtime
/// (`LiveSeats.CODE`). WHAT IS A STAND-IN: every constructor argument is `SeatFixture`'s (a stand-in relay and token, toy encoder
/// words, the fixture's terms), with two sizes (`create-seat-gate-5sizes` has five, the count the deploy script pins) and a draw
/// of five as the deploy script pins it; the mainnet values are not all pinned yet. The gate's bytecode, which is what a
/// deployment pays for by the byte, does not depend on them.
contract ForkGasExportSeatTest is SeatFixture {
    XVm constant xvm = XVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    /// anvil's first account: the runner signs with its well-known key
    address constant SENDER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;

    string base;

    function sizeList() internal pure override returns (uint64[] memory s) {
        s = new uint64[](2);
        s[0] = SIZE;
        s[1] = SIZE / 10;
    }

    function shape() internal pure override returns (uint256 most, uint256 least) {
        return (5, 1);
    }

    function _emit(string memory name, bytes memory init, string memory note) internal {
        string memory out = string.concat(
            '{"name":"', name, '","state":"t0","prior":"","chainId":"', xvm.toString(block.chainid), '","number":"', xvm.toString(xvm.getBlockNumber()),
            '","timestamp":"', xvm.toString(xvm.getBlockTimestamp()), '","to":"0x0000000000000000000000000000000000000000","create":true,"value":"0","data":"'
        );
        out = string.concat(
            out, xvm.toString(init), '","flagAt":"0x0000000000000000000000000000000000000000","flagSlot":"0","watch":"0x0000000000000000000000000000000000000000",',
            '"kind":"create","expect":"ok","note":"', note, '"}'
        );
        xvm.writeFile(string.concat(base, "-tx-", name, ".json"), out);
    }

    /// Runs `init` as a creation by SENDER in a snapshot and returns where it landed (zero if it failed).
    function _try(bytes memory init) internal returns (address made) {
        uint256 snap = vm.snapshotState();
        vm.prank(SENDER);
        assembly {
            made := create(0, add(init, 32), mload(init))
        }
        if (made.code.length == 0) made = address(0);
        vm.revertToState(snap);
    }

    function test_exportSeatGate() public {
        string memory name = vm.envOr("FORK_GAS_EXPORT", string(""));
        if (bytes(name).length == 0) vm.skip(true);
        base = string.concat("fork-gas-out/", name, "-seat");
        xvm.deal(SENDER, 1000 ether);

        // the gate at the sender's first address, and a draw and locks that name it (the fixture's own `deploy`, for that address)
        address gateAt = vm.computeCreateAddress(SENDER, 0);
        TaxisLocks l = new TaxisLocks(relay, 1, 0, gateAt);
        TaxisSeatDraw d = new TaxisSeatDraw(ISeats(SEATS_AT), gateAt, ISeatToken(address(tac)), seatTerms());
        xvm.dumpState(string.concat(base, "-state-t0.json"));

        bytes memory init = abi.encodePacked(
            type(TaxisSeatGate).creationCode,
            abi.encode(GENESIS, l, d, sizeList(), placeholders(d), GATEKEY, words(), PER_DAY, uint256(0), uint256(1), feeTerms(), kind2(), zapAt, artAt)
        );
        require(_try(init) == gateAt, "the gate did not land where its draw and locks expect it");
        _emit("create-seat-gate", init, "TaxisSeatGate's deployment (plain creation, as DeployTaxisSeatGate sends it); constructor arguments are the test fixture's");

        // the same deployment with five sizes, the count DeployTaxisSeatGate pins (SIZE and SIZE_2 to SIZE_5, each a tenth of the one
        // before): `sizes` is a uint64 array in storage, four to a slot, so five take one slot more than the two above
        uint64[] memory five = new uint64[](5);
        for (uint256 i; i < 5; ++i) five[i] = uint64(SIZE / 10 ** i);
        init = abi.encodePacked(
            type(TaxisSeatGate).creationCode,
            abi.encode(GENESIS, l, d, five, placeholders(d), GATEKEY, words(), PER_DAY, uint256(0), uint256(1), feeTerms(), kind2(), zapAt, artAt)
        );
        require(_try(init) == gateAt, "the gate of five sizes did not land where its draw and locks expect it");
        _emit("create-seat-gate-5sizes", init, "TaxisSeatGate's deployment with five sizes, the count DeployTaxisSeatGate pins (plain creation); the other constructor arguments are the test fixture's");

        init = abi.encodePacked(type(TaxisSeatDraw).creationCode, abi.encode(ISeats(SEATS_AT), gateAt, ISeatToken(address(tac)), seatTerms()));
        require(_try(init) != address(0), "the draw");
        _emit("create-seat-draw", init, "TaxisSeatDraw's deployment (plain creation); constructor arguments are the test fixture's");

        init = abi.encodePacked(type(TaxisLocks).creationCode, abi.encode(relay, uint256(1), uint256(0), gateAt));
        require(_try(init) != address(0), "the locks");
        _emit("create-seat-locks", init, "TaxisLocks' deployment (plain creation); stand-in relay, 1 confirmation, no delay");

        init = type(TaxisArt).creationCode;
        require(_try(init) != address(0), "the art");
        _emit("create-seat-art", init, "TaxisArt's deployment (plain creation, no arguments)");
    }
}

/// EXPORT of the seat gate's recurring calls, each from the state the calls before it left (one dumped state for each), for
/// `tools/fork-gas/fork-gas.py`: with FORK_GAS_EXPORT=<name> it writes
///     fork-gas-out/<name>-seatrun-state-<scenario>.json, fork-gas-out/<name>-seatrun-tx-<scenario>.json    (test_exportSeatRun)
///     fork-gas-out/<name>-seatlook-...                                                                      (test_exportSeatLooks)
///     fork-gas-out/<name>-seatmany-...                                                                      (test_exportSeatManyLooks)
/// Every measured call is sent by SENDER (anvil's first account): here it is the house's maker, the asker of both locks and the
/// owner of the lock's NFT, and the sender of the calls anyone may make. The lock has the most members a lock can have: the
/// house's maker and fifteen drawn (`MAX_MEMBERS` 16), as in TaxisSeatDrawSixteenTest.
///
/// WHAT IS REAL: the seat gate, the draw, the locks contract, the NFT, the vault and its class token as this build makes them,
/// and the seats contract's deployed runtime (`LiveSeats.CODE`). WHAT IS A STAND-IN: the header relay (`AnyBlock`, it vouches for
/// any block), the fee and stake token (`StandInTac`), the constructor arguments (`SeatFixture`'s terms, mint wait 0, one
/// confirmation), the Bitcoin payment (a transaction made here, alone in its block beside a coinbase), and each share's file and
/// proof (the contracts read neither: `shareChecked` checks the point and its proof of possession, `vouch` records a note). No
/// call here checks a SNARK: the seat contracts hold no proof verifier.
contract ForkGasExportSeatRunTest is SeatFixture {
    XVm constant xvm = XVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address constant SENDER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;

    string base;

    function shape() internal pure override returns (uint256 most, uint256 least) {
        return (15, 15);
    }

    /// Nothing is made before the test itself runs: `dumpState` writes the accounts and storage slots the test's own call has
    /// read or written, so a contract made in `setUp` would be dumped without the storage the test did not touch.
    function setUp() public override {}

    function _begin(string memory part) internal {
        string memory name = vm.envOr("FORK_GAS_EXPORT", string(""));
        if (bytes(name).length == 0) vm.skip(true);
        base = string.concat("fork-gas-out/", name, "-", part);
        xvm.deal(SENDER, 1000 ether);
        SeatFixture.setUp();
    }

    /// Dumps the state under the scenario's own name, writes the call and sends it here from SENDER for good: the next one
    /// starts from what it left. `hashes` is empty, or the block hashes the call reads (`"0x..":"0x.."`).
    function step(string memory name, address to, bytes memory data, string memory note, string memory hashes) internal returns (bytes memory ret) {
        xvm.dumpState(string.concat(base, "-state-", name, ".json"));
        string memory out = string.concat(
            '{"name":"', name, '","state":"', name, '","prior":"","chainId":"', xvm.toString(block.chainid), '","number":"', xvm.toString(xvm.getBlockNumber()),
            '","timestamp":"', xvm.toString(xvm.getBlockTimestamp()), '","to":"', xvm.toString(to), '","create":false,"value":"0","data":"'
        );
        out = string.concat(
            out, xvm.toString(data), '","flagAt":"0x0000000000000000000000000000000000000000","flagSlot":"0","watch":"0x0000000000000000000000000000000000000000",',
            '"kind":"call","expect":"ok","blockHashes":{', hashes, '},"note":"', note, '"}'
        );
        xvm.writeFile(string.concat(base, "-tx-", name, ".json"), out);
        vm.prank(SENDER);
        bool ok;
        (ok, ret) = to.call(data);
        require(ok, string.concat(name, ": the call failed here"));
    }

    function step(string memory name, address to, bytes memory data, string memory note) internal returns (bytes memory) {
        return step(name, to, data, note, "");
    }

    /// the same call measured and then undone: the state goes back to where it was
    function probe(string memory name, address to, bytes memory data, string memory note) internal {
        uint256 snap = vm.snapshotState();
        step(name, to, data, note, "");
        vm.revertToState(snap);
    }

    /// the house names SENDER its maker, and fifteen holders of one seat each name theirs; every maker registers `k` commitments
    function crewWithSender(uint256 k) internal {
        // a holder that is its own maker names itself: measured and undone (SENDER is the house's maker below)
        uint256 snap = vm.snapshotState();
        sit(SENDER, 1);
        step("seatrun-enlist", address(draw), abi.encodeCall(TaxisSeatDraw.enlist, (SENDER)), "TaxisSeatDraw.enlist: a seat holder names itself its maker");
        vm.revertToState(snap);

        step("seatrun-serve", address(draw), abi.encodeCall(TaxisSeatDraw.serve, (HOUSE)), "TaxisSeatDraw.serve: a maker says which holder it acts for");
        vm.prank(HOUSE);
        draw.enlist(SENDER);
        bytes32[] memory c = new bytes32[](k);
        for (uint256 j; j < k; ++j) {
            c[j] = commitment(SENDER, j);
        }
        armedSoFar[SENDER] = k;
        step("seatrun-arm", address(draw), abi.encodeCall(TaxisSeatDraw.arm, (c)), string.concat("TaxisSeatDraw.arm: a maker registers ", xvm.toString(k), " commitments (its first)"));
        for (uint256 i = 1; i <= 15; ++i) {
            sit(holder(i), 1);
            enlist(holder(i), makerFor(i));
            arm(makerFor(i), k);
        }
    }

    bytes32 s1;
    bytes32 s2;
    bytes32 key1;
    uint256 nftId;

    function _askKeepDraw() internal {
        tac.give(SENDER, 2 * DEPOSIT);
        vm.prank(SENDER);
        tac.approve(address(draw), type(uint256).max);
        step("seatrun-ask", address(draw), abi.encodeCall(TaxisSeatDraw.ask, (SENDER)), "TaxisSeatDraw.ask: the first asking of an epoch (deposit taken)");
        step("seatrun-ask-second", address(draw), abi.encodeCall(TaxisSeatDraw.ask, (SENDER)), "TaxisSeatDraw.ask: the second asking of an epoch");
        nextEpoch();
        // the randomness: from inside the epoch's block 64 (measured and undone), then from its header in the block after
        uint256 b = (blk / SPAN) * SPAN + 64;
        toBlock(b);
        vm.prevrandao(bytes32(0));
        probe("seatrun-keepnow", address(draw), abi.encodeCall(TaxisSeatDraw.keepNow, ()), "TaxisSeatDraw.keepNow: the epoch's randomness kept from inside its block");
        toBlock(b + 1);
        bytes memory h = header(RAND);
        vm.setBlockhash(b, keccak256(h));
        step(
            "seatrun-keep", address(draw), abi.encodeCall(TaxisSeatDraw.keep, (h)), "TaxisSeatDraw.keep: the epoch's randomness kept from the block's header (BLOCKHASH)",
            string.concat('"', xvm.toString(b), '":"', xvm.toString(keccak256(h)), '"')
        );
        bool ok;
        (s1, ok) = abi.decode(step("seatrun-draw16", address(draw), abi.encodeCall(TaxisSeatDraw.draw, ()), "TaxisSeatDraw.draw: a lock of sixteen members drawn (the house's maker and fifteen holders'), the epoch's first draw"), (bytes32, bool));
        require(ok && draw.countOf(s1) == 16, "sixteen members");
        (s2, ok) = abi.decode(step("seatrun-draw16-second", address(draw), abi.encodeCall(TaxisSeatDraw.draw, ()), "TaxisSeatDraw.draw: a second lock of sixteen in the same epoch"), (bytes32, bool));
        require(ok && draw.countOf(s2) == 16, "and sixteen again");
        require(makersOf(s1)[0] == SENDER && makersOf(s2)[0] == SENDER, "SENDER is the house's maker in both");
    }

    function _shareVouchList() internal {
        bytes memory c = checkedBy(s1, 0, scalar(s1, 0), SENDER);
        bytes32 ph = proofHashOf(s1, 0);
        step("seatrun-share", address(gate), abi.encodeCall(TaxisSeatGate.shareChecked, (s1, c, ph, "ipfs://file")), "TaxisSeatGate.shareChecked: a member's checked share (1,041 bytes), the lock's first");
        for (uint256 slot = 1; slot < 16; ++slot) {
            shareAs(s1, slot);
        }
        // the other fifteen members' vouches, then SENDER's fifteen: its first and its last (the lock's last) are measured
        for (uint256 by = 1; by < 16; ++by) {
            for (uint256 slot; slot < 16; ++slot) {
                if (slot != by) vouchAs(s1, by, slot);
            }
        }
        step("seatrun-vouch", address(draw), abi.encodeCall(TaxisSeatDraw.vouch, (s1, 1, draw.noteOf(s1, 1))), "TaxisSeatDraw.vouch: one member's vouch for one share");
        for (uint256 slot = 2; slot < 15; ++slot) {
            vouchAs(s1, 0, slot);
        }
        step("seatrun-vouch-last", address(draw), abi.encodeCall(TaxisSeatDraw.vouch, (s1, 15, draw.noteOf(s1, 15))), "TaxisSeatDraw.vouch: the last of a lock of sixteen's 240 vouches");
        key1 = outputKey(s1);
        step("seatrun-list16", address(gate), abi.encodeCall(TaxisSeatGate.list, (s1, key1)), "TaxisSeatGate.list: a complete lock of sixteen listed under its taproot key");
    }

    function _reserveShowMint() internal {
        tac.give(SENDER, gate.fee());
        vm.prank(SENDER);
        tac.approve(address(gate), type(uint256).max);
        step(
            "seatrun-reserve16", address(gate),
            abi.encodeWithSignature("reserve(bytes32,address,bytes32,address,uint256)", key1, SENDER, bytes32(0), address(tac), type(uint256).max),
            "TaxisSeatGate.reserve: the asker reserves its lock of sixteen (fee split to the draw, the rest burned)"
        );
        // a payment of the lock's size, alone in its block beside a coinbase, and the stand-in relay told the block's root
        bytes memory raw = paysOf(key1, SENDER, SIZE);
        bytes32 sibling = sha256(abi.encodePacked(sha256(COINBASE)));
        bytes32 txid = sha256(abi.encodePacked(sha256(raw)));
        relay.set(sha256(abi.encodePacked(sha256(abi.encodePacked(sibling, txid)))));
        bytes32[] memory p = new bytes32[](1);
        bytes32[] memory cb = new bytes32[](1);
        p[0] = sibling;
        cb[0] = txid;
        uint256 height = relay.tipHeight() + 1;
        bytes memory out = step(
            "seatrun-show", address(gate), abi.encodeCall(TaxisWeGate.deposit, (key1, "", HDR, height, raw, abi.encode(p, COINBASE, cb), 1, 0)),
            "TaxisSeatGate.deposit: a Bitcoin payment to the reserved lock shown (stand-in relay, one header, a block of two transactions)"
        );
        relay.setTip(height + 1);
        step("seatrun-mint", address(gate), abi.encodeCall(TaxisWeGate.finalize, (abi.decode(out, (bytes32)))), "TaxisSeatGate.finalize: the shown payment's NFT issued (no proof is checked on chain)");
        nftId = gate.nftOf(key1);
        require(nftId != 0 && gate.lock().ownerOf(nftId) == SENDER, "the NFT is SENDER's");
    }

    function _vaultAndRedeem() internal {
        TaxisLock nft = gate.lock();
        TaxisVault vault = gate.vault();
        step("seatrun-nft-approve", address(nft), abi.encodeWithSignature("approve(address,uint256)", address(vault), nftId), "TaxisLock.approve: the owner lets the vault take its NFT");
        step("seatrun-vault-deposit-first", address(vault), abi.encodeCall(TaxisVault.deposit, (nftId)), "TaxisVault.deposit: the class's first deposit (it makes the class token)");
        step("seatrun-vault-withdraw", address(vault), abi.encodeCall(TaxisVault.withdraw, (nftId)), "TaxisVault.withdraw: the NFT taken back for its units");
        vm.prank(SENDER);
        nft.approve(address(vault), nftId);
        step("seatrun-vault-deposit", address(vault), abi.encodeCall(TaxisVault.deposit, (nftId)), "TaxisVault.deposit: a deposit into a class that has its token");
        vm.prank(SENDER);
        vault.withdraw(nftId);
        step(
            "seatrun-redeem-commit", address(gate), abi.encodeCall(TaxisWeGate.redeemCommit, (nftId, type(uint64).max, keccak256("a key"))),
            "TaxisSeatGate.redeemCommit: the owner burns the NFT and names the key the lock opens for"
        );
        step("seatrun-claim", address(draw), abi.encodeCall(TaxisSeatDraw.claim, (s1, 0)), "TaxisSeatDraw.claim: one member's pay of a reserved lock sent to its seat's holder");
    }

    /// the second lock: every share, every vouch but the one slot 1 owes slot 2, and the drop after the wait
    function _drop() internal {
        shareAll(s2);
        for (uint256 by; by < 16; ++by) {
            for (uint256 slot; slot < 16; ++slot) {
                if (slot != by && !(by == 1 && slot == 2)) vouchAs(s2, by, slot);
            }
        }
        (,, uint256 at,,) = draw.lockOf(s2);
        toBlock(at + LIST_BLOCKS + 1);
        step("seatrun-drop16", address(draw), abi.encodeCall(TaxisSeatDraw.drop, (s2)), "TaxisSeatDraw.drop: a lock of sixteen dropped for one withheld vouch");
    }

    function test_exportSeatRun() public {
        _begin("seatrun");
        crewWithSender(2);
        _askKeepDraw();
        _shareVouchList();
        _reserveShowMint();
        _vaultAndRedeem();
        _drop();
    }

    /// A draw that finds nobody: 300 seats whose holders named no maker, so all `TRIES * DRAWN` (480) looks are made
    /// (TaxisSeatDrawSixteenTest's dearest draw).
    function test_exportSeatLooks() public {
        _begin("seatlook");
        enlist(HOUSE, HOUSE_MAKER);
        arm(HOUSE_MAKER, 1);
        for (uint256 i; i < 300; ++i) {
            sit(address(uint160(0x90000 + i)), 1);
        }
        askAs(ALICE, 1);
        nextEpoch();
        keepAs(RAND);
        require(seats.seats() == 300 && draw.TRIES() * draw.DRAWN() == 480, "480 looks over 300 seats");
        (, bool ok) = abi.decode(step("seatrun-draw-480looks", address(draw), abi.encodeCall(TaxisSeatDraw.draw, ()), "TaxisSeatDraw.draw: a draw of fifteen that looks at 480 seats and finds nobody"), (bytes32, bool));
        require(!ok, "nobody found");
    }

    /// A draw that makes a lock of sixteen after many looks: the fifteen holders that named makers sit among
    /// FORK_GAS_LOOK_SEATS (default 84) seats whose holders named none, so most looks pass a seat over.
    function test_exportSeatManyLooks() public {
        _begin("seatmany");
        enlist(HOUSE, HOUSE_MAKER);
        arm(HOUSE_MAKER, 1);
        uint256 idle = xvm.envOr("FORK_GAS_LOOK_SEATS", uint256(84));
        for (uint256 i = 1; i <= 15; ++i) {
            sit(holder(i), 1);
            enlist(holder(i), makerFor(i));
            arm(makerFor(i), 1);
            for (uint256 k; k < idle / 15 + (i <= idle % 15 ? 1 : 0); ++k) {
                sit(address(uint160(0x90000 + i * 1000 + k)), 1);
            }
        }
        askAs(ALICE, 1);
        nextEpoch();
        keepAs(RAND);
        (bytes32 seed, bool ok) = abi.decode(
            step("seatrun-draw16-manylooks", address(draw), abi.encodeCall(TaxisSeatDraw.draw, ()), string.concat("TaxisSeatDraw.draw: a lock of sixteen drawn from ", xvm.toString(seats.seats()), " seats, fifteen of them holders that named a maker")),
            (bytes32, bool)
        );
        require(ok && draw.countOf(seed) == 16, "the draw did not find all fifteen: try another FORK_GAS_LOOK_SEATS");
    }
}
