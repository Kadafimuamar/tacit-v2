// SPDX-License-Identifier: MIT
pragma solidity ^0.8.29;
import {TaxisGate, TaxisLock} from "taxis-vault/TaxisGate.sol";
import {BIP340} from "taxis-vault/BIP340.sol";
import {ExitTemplate} from "./src/ExitTemplate.sol";

import {BitcoinFacts} from "./src/BitcoinFacts.sol";
/// Regtest/Anvil only.
/// One pinned 256-key roster, one deposit, no reallocation of released seats.
contract BondPilot is TaxisGate, ExitTemplate {
    bytes32 public constant ROSTER =
        0x47c0a6e78a8b585945e0fbf7c8af21a1fd80e9dd129007d8a2cd55150fdb3390;
    bytes32 public constant OUTPUT =
        0x1ecf84afc0639c72b0b69df372c551e4b137d9bde2d1b06aeadabe18d9934e58;
    bytes32 public constant LEAF =
        0xbc76fddc0bc9d81689aee819e1f8735ad69d0efdbfff5ecf56675c41e2cff35f;
    uint256 public constant BOND = 1 ether;
    uint256 public constant REWARD = 0.06 ether;
    BitcoinFacts public immutable facts;
    address public immutable recipient;
    bytes32 public immutable seed;
    bytes32 public fundedBlock;
    bytes32 public spendBlock;
    bytes32 public spendingTx;
    bytes32 public approvedTx;
    bool public confirmed;
    uint256 public immutable deadline;
    bytes32[256] public keys;
    mapping(uint8 => address) public depositor;
    mapping(uint8 => bool) public reported;
    mapping(address => uint256) public credit;
    uint256 public joined;
    uint256 public receipt;
    uint256 public reportCount;
    uint256 public releaseAt;
    uint256 public collected;
    bool public issued;
    bool public loss;
    address public beneficiary;
    bytes32 public permit;
    error Invalid();
    event Forfeited(
        uint8 indexed seat,
        bytes32 indexed signedHash,
        address reporter
    );
    event Payment(bytes32 indexed approved, address claimant);
    event ObservedSpend(bytes32 indexed txid, bool loss, uint256 releaseAt);
    constructor(
        bytes32 network,
        bytes32[256] memory roster,
        BitcoinFacts verifier,
        address beneficiary_
    ) TaxisGate(network) {
        if (block.chainid != 31337 || keccak256(abi.encode(roster)) != ROSTER)
            revert Invalid();
        keys = roster;
        if (beneficiary_ == address(0)) revert Invalid();
        facts = verifier;
        recipient = beneficiary_;
        seed = keccak256(
            abi.encode(
                "Taxis/one/v1",
                block.chainid,
                address(this),
                network,
                ROSTER,
                OUTPUT,
                beneficiary_
            )
        );
        deadline = block.timestamp + 1 days;
    }
    // 33 bytes. Enrollment signatures must never qualify as 32-byte payment evidence.
    function enrollment(
        uint8 i,
        address payer
    ) public view returns (bytes memory) {
        return
            abi.encodePacked(
                bytes1(0x01),
                keccak256(
                    abi.encode(
                        block.chainid,
                        address(this),
                        ROSTER,
                        i,
                        payer,
                        BOND
                    )
                )
            );
    }
    function join(uint8 i, bytes32 r, bytes32 s) external payable {
        if (
            block.timestamp >= deadline ||
            msg.value != BOND ||
            depositor[i] != address(0) ||
            !BIP340.verify(keys[i], enrollment(i, msg.sender), r, s)
        ) revert Invalid();
        depositor[i] = msg.sender;
        joined++;
    }
    function issue(BitcoinFacts.Deposit calldata d) external {
        if (issued || joined != 256) revert Invalid();
        (bytes32 txid, bytes32 anchor) = facts.admit(d, OUTPUT, seed);
        issued = true;
        fundedBlock = anchor;
        receipt = lock.idOf(txid, 0);
        lock.issue(
            recipient,
            TaxisLock.Record(
                txid,
                0,
                10000000,
                0,
                seed,
                OUTPUT,
                LEAF,
                classOf(ROSTER)
            )
        );
    }
    function _onBurn(uint256 id, address owner, bytes32 K) internal override {
        if (!issued || id != receipt || beneficiary != address(0) || loss)
            revert Invalid();
        TaxisLock.Record memory r = lock.record(id);
        approvedTx = facts.approved(r.txid, K);
        permit = digest(r.txid, r.vout, r.sats, OUTPUT, LEAF, K, 30000);
        if (permit == 0) revert Invalid();
        beneficiary = owner;
        emit Payment(permit, owner);
    }
    // A dedicated seat signs only the approved digest. Evidence of signing
    // and evidence of a mined loss are different facts.
    function releasable() public view returns (bool) {
        return
            releaseAt != 0 &&
            block.timestamp >= releaseAt &&
            (!loss || reportCount >= 171);
    }
    function report(uint8 i, bytes32 m, bytes32 r, bytes32 s) external {
        if (
            !issued ||
            reported[i] ||
            releasable() ||
            (permit != 0 && m == permit) ||
            !BIP340.verify(keys[i], abi.encodePacked(m), r, s)
        ) revert Invalid();
        reported[i] = true;
        reportCount++;
        if (loss && reportCount == 171 && releaseAt < block.timestamp + 1 days)
            releaseAt = block.timestamp + 1 days;
        credit[msg.sender] += REWARD;
        collected += BOND - REWARD;
        emit Forfeited(i, m, msg.sender);
    }
    // Bitcoin inclusion has been checked. Pre-burn losses follow the
    // receipt through full-lot withdrawal and consumption, without a BTC permit.
    function claimLoss() external {
        if (
            !loss ||
            beneficiary != address(0) ||
            lock.ownerOf(receipt) != msg.sender ||
            msg.sender == address(vault)
        ) revert Invalid();
        beneficiary = msg.sender;
        lock.consume(receipt);
    }
    function observe(BitcoinFacts.Spend calldata s) external {
        if (!issued || releaseAt != 0) revert Invalid();
        (spendingTx, spendBlock) = facts.settle(
            s,
            lock.record(receipt).txid,
            fundedBlock
        );
        loss = permit == 0 || spendingTx != approvedTx;
        releaseAt = block.timestamp + 14 days;
        emit ObservedSpend(spendingTx, loss, releaseAt);
    }
    function confirm(BitcoinFacts.Spend calldata s) external {
        if (confirmed || !releasable()) revert Invalid();
        (bytes32 txid, bytes32 anchor) = facts.settle(
            s,
            lock.record(receipt).txid,
            fundedBlock
        );
        if (txid != spendingTx || anchor != spendBlock) revert Invalid();
        confirmed = true;
    }
    function settleRange(uint8 start) external {
        if (start % 16 != 0) revert Invalid();
        for (uint8 j = 0; j < 16; j++) settleSeat(start + j);
    }
    function settleSeat(uint8 i) public {
        if (issued ? !confirmed : block.timestamp < deadline || joined == 256)
            revert Invalid();
        address payer = depositor[i];
        if (payer == address(0)) revert Invalid();
        delete depositor[i];
        if (!reported[i]) credit[payer] += BOND;
    }
    function assignRecovery() external {
        if (!confirmed || beneficiary == address(0) || collected == 0)
            revert Invalid();
        credit[beneficiary] += collected;
        collected = 0;
    }
    function withdraw() external {
        uint256 value = credit[msg.sender];
        if (value == 0) revert Invalid();
        delete credit[msg.sender];
        (bool ok, ) = msg.sender.call{value: value}("");
        if (!ok) revert Invalid();
    }
}
