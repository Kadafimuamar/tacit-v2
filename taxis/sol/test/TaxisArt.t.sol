// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {TaxisArt} from "taxis-vault/TaxisArt.sol";
import {TaxisLock} from "taxis-vault/TaxisLock.sol";
import {TaxisVault} from "taxis-vault/TaxisVault.sol";
import {TaxisSeatGateTest} from "./TaxisSeatGate.t.sol";
import {SeatFixture} from "./SeatFixture.sol";
import {TaxisWeGate} from "../src/TaxisWeGate.sol";

interface ArtVm {
    function writeFile(string calldata path, string calldata data) external;
    function envOr(string calldata name, string calldata fallback_) external view returns (string memory);
}

/// reads what `TaxisArt` writes: a `data:` URI of base64 JSON with a base64 SVG inside
abstract contract ArtRead {
    uint256 constant NONE = type(uint256).max;

    function unb64(bytes memory s) internal pure returns (bytes memory o) {
        require(s.length % 4 == 0, "base64 length");
        uint256 pad;
        if (s.length != 0 && s[s.length - 1] == "=") pad = s[s.length - 2] == "=" ? 2 : 1;
        o = new bytes(s.length / 4 * 3 - pad);
        uint256 j;
        for (uint256 i; i < s.length; i += 4) {
            uint256 v;
            for (uint256 k; k < 4; ++k) {
                v = (v << 6) | six(s[i + k]);
            }
            for (uint256 k; k < 3 && j < o.length; ++k) {
                o[j++] = bytes1(uint8(v >> (16 - 8 * k)));
            }
        }
    }

    function six(bytes1 c) private pure returns (uint256) {
        uint8 x = uint8(c);
        if (x >= 65 && x <= 90) return x - 65;
        if (x >= 97 && x <= 122) return x - 71;
        if (x >= 48 && x <= 57) return x + 4;
        if (c == "+") return 62;
        if (c == "/") return 63;
        require(c == "=", "not base64");
        return 0;
    }

    /// where `needle` first is in `hay` at or after `from`, or `NONE`
    function find(bytes memory hay, bytes memory needle, uint256 from) internal pure returns (uint256) {
        for (uint256 i = from; i + needle.length <= hay.length; ++i) {
            uint256 k;
            while (k < needle.length && hay[i + k] == needle[k]) ++k;
            if (k == needle.length) return i;
        }
        return NONE;
    }

    function has(bytes memory hay, bytes memory needle) internal pure returns (bool) {
        return find(hay, needle, 0) != NONE;
    }

    function count(bytes memory hay, bytes memory needle) internal pure returns (uint256 n) {
        for (uint256 pos = find(hay, needle, 0); pos != NONE; pos = find(hay, needle, pos + needle.length)) {
            ++n;
        }
    }

    function tail(bytes memory s, uint256 from) internal pure returns (bytes memory o) {
        o = new bytes(s.length - from);
        for (uint256 i; i < o.length; ++i) {
            o[i] = s[from + i];
        }
    }

    /// the JSON of a URI, and the SVG inside it
    function parts(string memory uri) internal pure returns (bytes memory json, bytes memory svg) {
        bytes memory u = bytes(uri);
        bytes memory head = "data:application/json;base64,";
        for (uint256 i; i < head.length; ++i) {
            require(u[i] == head[i], "not a JSON data URI");
        }
        json = unb64(tail(u, head.length));
        bytes memory mark = '"image":"data:image/svg+xml;base64,';
        uint256 pos = find(json, mark, 0);
        require(pos != NONE, "no image");
        require(json[json.length - 2] == '"' && json[json.length - 1] == "}", "the image is the last field");
        bytes memory b = new bytes(json.length - 2 - pos - mark.length);
        for (uint256 i; i < b.length; ++i) {
            b[i] = json[pos + mark.length + i];
        }
        svg = unb64(b);
    }

    /// the number written at `pos`, in tenths (one decimal place at most), and where it ends
    function tenths(bytes memory s, uint256 pos) private pure returns (uint256 v, uint256 end) {
        end = pos;
        while (uint8(s[end]) >= 48 && uint8(s[end]) <= 57) {
            v = v * 10 + uint8(s[end++]) - 48;
        }
        require(end != pos, "a number");
        v *= 10;
        if (s[end] == ".") {
            v += uint8(s[end + 1]) - 48;
            end += 2;
        }
        require(s[end] == '"', "one decimal place at most");
    }

    /// Every row of type in a picture, held to the rule that keeps it inside: the length it is given is 0.6 of its
    /// size for each of its characters, and no more than 504 of the 600; it sits between the top and the foot; and
    /// its characters are plain. Returns how many rows there are and the widest length, in tenths.
    function rowsOf(bytes memory svg) internal pure returns (uint256 rows, uint256 widest) {
        bytes memory open = '<text y="';
        bytes memory mid = '" font-size="';
        bytes memory len = '" textLength="';
        bytes memory rest = '" lengthAdjust="spacingAndGlyphs" xml:space="preserve">';
        for (uint256 pos = find(svg, open, 0); pos != NONE; pos = find(svg, open, pos)) {
            (uint256 y, uint256 a) = tenths(svg, pos + open.length);
            require(find(svg, mid, a) == a, "then its size");
            (uint256 size, uint256 b) = tenths(svg, a + mid.length);
            require(find(svg, len, b) == b, "then its length");
            (uint256 w, uint256 c) = tenths(svg, b + len.length);
            require(find(svg, rest, c) == c, "then how it is fitted");
            uint256 from = c + rest.length;
            uint256 to = find(svg, "</text>", from);
            require(to != NONE && to > from, "its characters, and its end");
            for (uint256 i = from; i < to; ++i) {
                uint8 ch = uint8(svg[i]);
                require(ch >= 0x20 && ch <= 0x7e && ch != 0x3c && ch != 0x26, "a plain character");
            }
            require(size >= 10 && size % 10 == 0, "a whole size");
            require(w == 6 * (size / 10) * (to - from), "0.6 of its size a character");
            require(w <= 5040, "inside the picture");
            require(y >= 300 && y >= size && y <= 5600, "between the top and the foot");
            if (w > widest) widest = w;
            ++rows;
            pos = to;
        }
        require(rows == count(svg, "<text") && rows == count(svg, "</text>"), "every row is one of these");
    }

    /// what holds for any picture and its JSON: plain characters, every element closed, nothing to escape
    function sound(bytes memory json, bytes memory svg) internal pure {
        for (uint256 i; i < svg.length; ++i) {
            require(uint8(svg[i]) >= 0x20 && uint8(svg[i]) <= 0x7e, "the picture is plain ASCII");
        }
        for (uint256 i; i < json.length; ++i) {
            require(uint8(json[i]) >= 0x20 && uint8(json[i]) <= 0x7e && json[i] != "\\", "the JSON is plain, with no escapes");
        }
        require(find(svg, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 600">', 0) == 0, "an svg");
        require(find(svg, "</g></svg>", 0) == svg.length - 10, "whole");
        require(count(svg, "<g ") == 2 && count(svg, "</g>") == 2 && count(svg, "<svg") == 1, "two groups, closed");
        require(count(svg, "&") == 0 && count(svg, "<") == count(svg, ">"), "nothing to escape");
        require(json[0] == "{" && count(json, '"') % 2 == 0, "an object, its strings closed");
    }

    /// With `ART_OUT` set to a directory the run may write to, the URI goes to a file there, for a look at the real
    /// picture; without it, nothing is written.
    function show(string memory name, string memory uri) internal {
        ArtVm v = ArtVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
        string memory dir = v.envOr("ART_OUT", string(""));
        if (bytes(dir).length != 0) v.writeFile(string.concat(dir, "/", name, ".uri"), uri);
    }
}

contract TaxisArtTest is ArtRead {
    TaxisArt art = new TaxisArt();
    bytes32 constant TXID = 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20;
    /// the first Bitcoin transaction's id, in the hash's own byte order
    bytes32 constant TXID2 = 0x3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a;
    uint256 constant CLASS = 0xaabbccdd5a17c3e09b4f6d21887e03fa1c9d54b7e2a6f03d19c84b7deeff0011;
    string constant ROW = '" lengthAdjust="spacingAndGlyphs" xml:space="preserve">';

    function row(string memory y, string memory size, string memory len, string memory s) internal pure returns (bytes memory) {
        return bytes(string.concat('<text y="', y, '" font-size="', size, '" textLength="', len, ROW, s, "</text>"));
    }

    function test_a_locks_picture_is_its_txid_set_as_a_shield() public {
        string memory uri = art.lockURI(TXID, 1, 100_000, CLASS);
        show("lock-0.001", uri);
        (bytes memory json, bytes memory svg) = parts(uri);
        sound(json, svg);
        require(has(json, '{"name":"txBTC lock, 0.001 BTC","description":"Receipt for 0.001 BTC held'), "name and amount");
        // the txid as explorers show it: the record's bytes in the other order
        require(
            has(json, "output 201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201:1. In the vault"), "the output"
        );
        require(
            has(
                json,
                '"attributes":[{"trait_type":"BTC","value":"0.001"},{"trait_type":"Output","value":"201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201:1"},{"trait_type":"Class","value":"0xaabbccdd5a17c3e09b4f6d21887e03fa1c9d54b7e2a6f03d19c84b7deeff0011"}],"image":"data:image/svg+xml;base64,'
            ),
            "the attributes"
        );
        // black, and every row centered in cream, in one bold monospace face
        require(
            has(
                svg,
                '<style>text{white-space:pre;font-variant-ligatures:none}</style><rect width="600" height="600" fill="#0a0a0a"/><g transform="translate(300)" font-family="Menlo,Consolas,monospace" font-weight="bold" text-anchor="middle" fill="#f4efe6">'
            ),
            "the ground and the type"
        );
        // the mark, the only color: three strands crossing
        require(
            has(
                svg,
                bytes.concat(
                    '<g fill="#f7931a">', row("58", "20", "84", "'-. .-'"), row("75", "20", "84", "---X---"), row("92", "20", "84", ".-' '-."), "</g>"
                )
            ),
            "the mark"
        );
        require(count(svg, "#f7931a") == 1 && count(svg, "#0a0a0a") == 1 && count(svg, "#f4efe6") == 1 && count(svg, "fill=") == 3, "three colors, once each");
        // the txid's 32 bytes, in order, in rows of 6, 6, 6, 5, 5, 3 and 1: straight sides, then in to a point
        require(
            has(
                svg,
                bytes.concat(
                    row("160", "30", "306", "20 1f 1e 1d 1c 1b"),
                    row("200", "30", "306", "1a 19 18 17 16 15"),
                    row("240", "30", "306", "14 13 12 11 10 0f"),
                    row("280", "30", "252", "0e 0d 0c 0b 0a"),
                    row("320", "30", "252", "09 08 07 06 05"),
                    row("360", "30", "144", "04 03 02"),
                    row("400", "30", "36", "01"),
                    row("500", "40", "216", "0.001 BTC"),
                    row("532", "15", "90", "txBTC LOCK"),
                    row("555", "15", "72", "OUTPUT 1"),
                    "</g></svg>"
                )
            ),
            "the shield, the amount, what it is and its output"
        );
        (uint256 rows, uint256 widest) = rowsOf(svg);
        require(rows == 13 && widest == 3060, "thirteen rows, the widest 306 of the 600");
    }

    function test_an_amount_reads_in_bitcoin_with_no_trailing_zeros() public {
        uint64[9] memory sats =
            [uint64(1), 100_000, 1_000_000, 10_000_000, 100_000_000, 123_456_789, 2_100_000_000_000_000, 2_099_999_999_999_999, type(uint64).max];
        string[9] memory btc =
            ["0.00000001", "0.001", "0.01", "0.1", "1", "1.23456789", "21000000", "20999999.99999999", "184467440737.09551615"];
        // the amount is the largest type, 40, as long as it fits in 504 at 24 a character: 21 characters, which is
        // every amount there can be (21 million bitcoin to the satoshi); a longer one is set smaller, to fit
        string[9] memory fit =
            ['40" textLength="336', '40" textLength="216', '40" textLength="192', '40" textLength="168', '40" textLength="120', '40" textLength="336', '40" textLength="288', '40" textLength="504', '33" textLength="495'];
        for (uint256 i; i < sats.length; ++i) {
            string memory uri = art.lockURI(TXID2, 0, sats[i], CLASS);
            show(string.concat("lock-", btc[i]), uri);
            (bytes memory json, bytes memory svg) = parts(uri);
            sound(json, svg);
            require(has(json, bytes(string.concat('"txBTC lock, ', btc[i], ' BTC"'))), btc[i]);
            require(has(json, bytes(string.concat('{"trait_type":"BTC","value":"', btc[i], '"}'))), btc[i]);
            require(has(svg, bytes(string.concat('<text y="500" font-size="', fit[i], ROW, btc[i], " BTC</text>"))), btc[i]);
            (uint256 rows,) = rowsOf(svg);
            require(rows == 13, "thirteen rows");
        }
    }

    function test_a_classs_picture_is_its_id_set_as_a_coin() public {
        string memory uri = art.classURI(CLASS, 1_100_000);
        show("class-0.011", uri);
        (bytes memory json, bytes memory svg) = parts(uri);
        sound(json, svg);
        require(
            has(
                json,
                '{"name":"txBTC","description":"txBTC units of one class of Tacit Bitcoin locks: one unit for each satoshi. The locks of this class hold 0.011 BTC.","decimals":8,"attributes":[{"trait_type":"BTC in locks","value":"0.011"},{"trait_type":"Class","value":"0xaabbccdd5a17c3e09b4f6d21887e03fa1c9d54b7e2a6f03d19c84b7deeff0011"}],"image":"data:image/svg+xml;base64,'
            ),
            "what it is, what its locks hold, 8 decimals, its class"
        );
        // the class id's 32 bytes, in order, in rows of 2, 5, 6, 6, 6, 5 and 2: round
        require(
            has(
                svg,
                bytes.concat(
                    row("92", "20", "84", ".-' '-."),
                    "</g>",
                    row("160", "30", "90", "aa bb"),
                    row("200", "30", "252", "cc dd 5a 17 c3"),
                    row("240", "30", "306", "e0 9b 4f 6d 21 88"),
                    row("280", "30", "306", "7e 03 fa 1c 9d 54"),
                    row("320", "30", "306", "b7 e2 a6 f0 3d 19"),
                    row("360", "30", "252", "c8 4b 7d ee ff"),
                    row("400", "30", "90", "00 11"),
                    row("500", "40", "120", "txBTC"),
                    row("532", "15", "45", "CLASS"),
                    row("555", "15", "162", "IN LOCKS 0.011 BTC"),
                    "</g></svg>"
                )
            ),
            "the coin, its name and what its locks hold"
        );
        (uint256 rows, uint256 widest) = rowsOf(svg);
        require(rows == 13 && widest == 3060, "thirteen rows, the widest 306 of the 600");
    }

    function test_a_class_with_nothing_locked_gives_no_figure() public {
        string memory uri = art.classURI(CLASS, 0);
        show("class-empty", uri);
        (bytes memory json, bytes memory svg) = parts(uri);
        sound(json, svg);
        require(
            has(
                json,
                '{"name":"txBTC","description":"txBTC units of one class of Tacit Bitcoin locks: one unit for each satoshi.","decimals":8,"attributes":[{"trait_type":"Class","value":"0x'
            ),
            "no sentence and no attribute for a zero"
        );
        require(!has(json, "hold") && !has(json, "BTC in locks") && !has(json, '"0"'), "no zero in the JSON");
        require(has(svg, bytes.concat(row("532", "15", "45", "CLASS"), "</g></svg>")), "the picture ends at its second line");
        require(!has(svg, "IN LOCKS") && !has(svg, " BTC"), "no zero in the picture");
        (uint256 rows,) = rowsOf(svg);
        require(rows == 12, "twelve rows");
    }

    /// the longest of everything: each row is fitted, none is wider than 504 of the 600
    function test_the_longest_values_stay_inside() public {
        string memory uri = art.lockURI(bytes32(type(uint256).max), type(uint32).max, type(uint64).max, type(uint256).max);
        show("lock-longest", uri);
        (bytes memory json, bytes memory svg) = parts(uri);
        sound(json, svg);
        require(has(svg, row("500", "33", "495", "184467440737.09551615 BTC")), "the amount, set smaller");
        require(has(svg, row("555", "15", "153", "OUTPUT 4294967295")), "the output");
        (uint256 rows, uint256 widest) = rowsOf(svg);
        require(rows == 13 && widest == 4950, "the widest row is 495");

        uri = art.lockURI(0, 0, 1, 0);
        show("lock-least", uri);
        (json, svg) = parts(uri);
        sound(json, svg);
        require(has(svg, row("400", "30", "36", "00")) && has(svg, row("500", "40", "336", "0.00000001 BTC")), "zeros, and a satoshi");

        uri = art.classURI(type(uint256).max, type(uint256).max);
        show("class-longest", uri);
        (json, svg) = parts(uri);
        sound(json, svg);
        // 92 characters, at 9: 496.8 wide
        require(
            has(
                svg,
                row("555", "9", "496.8", "IN LOCKS 1157920892373161954235709850086879078532699846656405640394575840079131.29639935 BTC")
            ),
            "what its locks hold, set small enough"
        );
        (rows, widest) = rowsOf(svg);
        require(rows == 13 && widest == 4968, "the widest row is 496.8");
    }

    function testFuzz_a_locks_rows_are_fitted_and_plain(bytes32 txid, uint32 vout, uint64 sats, uint256 classId) public view {
        (bytes memory json, bytes memory svg) = parts(art.lockURI(txid, vout, sats, classId));
        sound(json, svg);
        (uint256 rows, uint256 widest) = rowsOf(svg);
        require(rows == 13 && widest <= 5040, "thirteen rows, inside");
    }

    function testFuzz_a_classs_rows_are_fitted_and_plain(uint256 classId, uint256 lockedSats) public view {
        (bytes memory json, bytes memory svg) = parts(art.classURI(classId, lockedSats));
        sound(json, svg);
        (uint256 rows, uint256 widest) = rowsOf(svg);
        require(rows == (lockedSats == 0 ? 12 : 13) && widest <= 5040, "its rows, inside");
    }

    /// what the contract costs to create and to read, for the record: with `ART_OUT` set the figures go to a file
    function test_what_it_costs() public {
        uint256 g = gasleft();
        TaxisArt a = new TaxisArt();
        uint256 create = g - gasleft();
        g = gasleft();
        a.lockURI(TXID, 1, 1_000_000, CLASS);
        uint256 lock = g - gasleft();
        g = gasleft();
        a.classURI(CLASS, 1_100_000);
        uint256 class_ = g - gasleft();
        require(address(a).code.length < 24_576 / 2, "well under the code limit");
        show(
            "cost",
            string.concat(
                "runtime bytes ", str(address(a).code.length), ", creation code bytes ", str(type(TaxisArt).creationCode.length),
                ", create (inner) gas ", str(create), ", lockURI gas ", str(lock), ", classURI gas ", str(class_)
            )
        );
    }

    function str(uint256 v) internal pure returns (string memory s) {
        if (v == 0) return "0";
        while (v != 0) {
            s = string.concat(string(abi.encodePacked(bytes1(uint8(48 + v % 10)))), s);
            v /= 10;
        }
    }
}

/// The seat gate's own tests again, on a gate that names an art contract: nothing else changes, and a receipt and
/// its class have their pictures.
contract TaxisSeatArtTest is TaxisSeatGateTest, ArtRead {
    function setUp() public virtual override {
        artAt = address(new TaxisArt());
        super.setUp();
        require(gate.art() == artAt && gate.ART() == artAt, "the gate names the art contract");
    }

    function test_a_receipt_and_its_class_have_their_pictures() public {
        four(1);
        TaxisLock nft = gate.lock();
        uint256 id = fill(ALICE, listed(S[1]));
        (bytes memory json, bytes memory svg) = parts(nft.tokenURI(id));
        sound(json, svg);
        require(has(json, '"name":"txBTC lock, 0.0001 BTC"') && has(svg, ">0.0001 BTC</text>"), "the receipt's picture");
        (uint256 rows,) = rowsOf(svg);
        require(rows == 13, "thirteen rows");
        // nothing is in the vault yet: the class's picture gives no figure
        (json, svg) = parts(gate.vault().uri(nft.record(id).classId));
        sound(json, svg);
        require(has(json, '"name":"txBTC"') && !has(json, "hold") && !has(svg, "IN LOCKS"), "the class's picture");
        (rows,) = rowsOf(svg);
        require(rows == 12, "twelve rows");
    }
}

/// A gate of the sizes a deploy has, 0.01 BTC and 0.001 BTC: a lock of each from the asking to the vault and back,
/// with its receipt's picture and its class's.
contract TaxisSeatSmallLockTest is SeatFixture, ArtRead {
    uint64 constant LARGE = 1_000_000;
    uint64 constant SMALL_LOCK = 100_000;

    function sizeList() internal pure override returns (uint64[] memory s) {
        s = new uint64[](2);
        s[0] = LARGE;
        s[1] = SMALL_LOCK;
    }

    function setUp() public virtual override {
        artAt = address(new TaxisArt());
        super.setUp();
    }

    /// the txid of receipt `id` as explorers show it, in the spaced pairs the picture sets it in: its first row
    function firstRow(TaxisLock nft, uint256 id) internal view returns (bytes memory o) {
        bytes32 txid = nft.record(id).txid;
        bytes16 digits = "0123456789abcdef";
        o = new bytes(17);
        for (uint256 i; i < 6; ++i) {
            uint8 b = uint8(txid[31 - i]);
            if (i != 0) o[3 * i - 1] = " ";
            o[3 * i] = digits[b >> 4];
            o[3 * i + 1] = digits[b & 15];
        }
    }

    function test_a_lock_of_a_thousandth_of_a_bitcoin_issues_and_goes_through_the_vault() public {
        crew(3, 6);
        require(drawn(1, RAND), "drawn");
        TaxisLock nft = gate.lock();
        TaxisVault vault = gate.vault();
        bytes32 key = listed(S[1]);
        require(gate.size() == LARGE && gate.sizes(1) == SMALL_LOCK, "0.01 BTC and 0.001 BTC");
        asAsker(ALICE);
        gate.reserve(key, ALICE, 0, SMALL_LOCK, address(tac), type(uint256).max);
        // a payment of the larger size to it issues nothing; the reserved 0.001 BTC does
        payFor(ALICE, key, LARGE, TaxisWeGate.WrongAmount.selector);
        uint256 id = payFor(ALICE, key, SMALL_LOCK, 0);
        require(nft.ownerOf(id) == ALICE && nft.record(id).sats == SMALL_LOCK, "a lock of 0.001 BTC");

        string memory uri = nft.tokenURI(id);
        show("gate-lock-0.001", uri);
        (bytes memory json, bytes memory svg) = parts(uri);
        sound(json, svg);
        require(has(json, '"name":"txBTC lock, 0.001 BTC"') && has(svg, ">0.001 BTC</text>"), "the receipt's picture");
        require(has(svg, bytes.concat('textLength="306" lengthAdjust="spacingAndGlyphs" xml:space="preserve">', firstRow(nft, id), "</text>")), "its own txid");
        (uint256 rows,) = rowsOf(svg);
        require(rows == 13, "thirteen rows");

        uint256 class_ = nft.record(id).classId;
        vm.prank(ALICE);
        nft.approve(address(vault), id);
        vm.prank(ALICE);
        vault.deposit(id);
        require(vault.balanceOf(ALICE, class_) == 100_000 && vault.lockedSats(class_) == 100_000, "one unit for each satoshi");
        uri = vault.uri(class_);
        show("gate-class-0.001", uri);
        (json, svg) = parts(uri);
        sound(json, svg);
        require(has(json, 'hold 0.001 BTC.","decimals":8,') && has(svg, ">IN LOCKS 0.001 BTC</text>"), "the class's picture");
        (rows,) = rowsOf(svg);
        require(rows == 13, "thirteen rows");

        // and out again: the units buy the receipt back
        vm.prank(ALICE);
        vault.withdraw(id);
        require(nft.ownerOf(id) == ALICE && vault.balanceOf(ALICE, class_) == 0, "the receipt for its units");
        (json, svg) = parts(vault.uri(class_));
        require(!has(json, "hold") && !has(svg, "IN LOCKS"), "nothing in the vault: no figure");
    }

    function test_a_lock_of_a_hundredth_of_a_bitcoin_has_its_picture_and_its_classs() public {
        crew(3, 6);
        require(drawn(1, RAND), "drawn");
        TaxisLock nft = gate.lock();
        TaxisVault vault = gate.vault();
        bytes32 key = listed(S[1]);
        asAsker(ALICE);
        gate.reserve(key, ALICE, 0, LARGE, address(tac), type(uint256).max);
        uint256 id = payFor(ALICE, key, LARGE, 0);
        require(nft.ownerOf(id) == ALICE && nft.record(id).sats == LARGE, "a lock of 0.01 BTC");

        uint256 g = gasleft();
        string memory uri = nft.tokenURI(id);
        uint256 used = g - gasleft();
        show("gate-lock-0.01", uri);
        (bytes memory json, bytes memory svg) = parts(uri);
        sound(json, svg);
        require(has(json, '"name":"txBTC lock, 0.01 BTC"') && has(svg, ">0.01 BTC</text>"), "the receipt's picture");
        require(has(svg, bytes.concat('textLength="306" lengthAdjust="spacingAndGlyphs" xml:space="preserve">', firstRow(nft, id), "</text>")), "its own txid");

        uint256 class_ = nft.record(id).classId;
        vm.prank(ALICE);
        nft.approve(address(vault), id);
        vm.prank(ALICE);
        vault.deposit(id);
        g = gasleft();
        uri = vault.uri(class_);
        uint256 usedClass = g - gasleft();
        show("gate-class-0.01", uri);
        (json, svg) = parts(uri);
        sound(json, svg);
        require(has(json, 'hold 0.01 BTC.","decimals":8,') && has(svg, ">IN LOCKS 0.01 BTC</text>"), "the class's picture");
        // a view of this size is read off chain: it is held here to what any node gives an `eth_call`
        require(used < 3_000_000 && usedClass < 3_000_000, "each read fits a call");
    }
}
