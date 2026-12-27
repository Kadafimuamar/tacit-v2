// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title TaxisArt
/// @notice The pictures and metadata of txBTC, made on chain: one for a lock's receipt (`TaxisLock.tokenURI`) and one
/// for a class's units (`TaxisVault.uri`). Each is a `data:` URI of JSON with an SVG inside, and each picture is type
/// alone, in one monospace face on black. A lock's picture is its own txid, the 32 bytes as explorers show them, set
/// as a shield (rows of 6, 6, 6, 5, 5, 3 and 1 bytes); a class's is its class id, set as a coin (2, 5, 6, 6, 6, 5 and
/// 2). Over each sit the three crossing strands of the txBTC mark, the only color; under it one line of the largest
/// type (a lock's amount, a class's `txBTC`) and two short lines (a class's second is what its locks hold, and is
/// left out when that is zero).
/// @dev Every row of type is centered and carries its own length (`textLength`), 0.6 of its size for each character
/// and never more than 504 of the picture's 600, so a row keeps its place and its width in any font and nothing
/// written here can reach an edge. Besides fixed text, everything the two functions put into the JSON and the SVG is
/// digits, lowercase hex, a dot or a colon, so both are well formed for every input. Nothing here holds state, funds
/// or a key, and nothing reads it but those two views.
contract TaxisArt {
    bytes private constant TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    bytes16 private constant HEX = "0123456789abcdef";
    /// how many of the 32 bytes each of the seven rows takes, the first row in the highest byte: a shield, and a coin
    uint256 private constant SHIELD = 0x06060605050301;
    uint256 private constant COIN = 0x02050606060502;

    /// @notice The metadata and picture of a lock's receipt.
    /// @param txid the lock's Bitcoin transaction, as the hash's raw bytes (explorers show them in the other order)
    /// @param vout the lock's output in that transaction
    /// @param sats what the lock holds, in satoshis
    /// @param classId the receipt's class
    /// @return a `data:application/json;base64,` URI: the name, a description, the attributes `BTC`, `Output` (txid
    /// and output as explorers show them) and `Class`, and the picture as a base64 SVG `image`
    function lockURI(bytes32 txid, uint32 vout, uint64 sats, uint256 classId) external pure returns (string memory) {
        bytes32 shown = _reverse(txid);
        string memory btc = _btc(sats);
        string memory n = _dec(vout);
        string memory out = string.concat(_hex(shown, 0, 32, 2), ":", n);
        string[13] memory rows = _rows(shown, SHIELD);
        rows[10] = string.concat(btc, " BTC");
        rows[11] = "txBTC LOCK";
        rows[12] = string.concat("OUTPUT ", n);
        return _json(
            string.concat(
                '{"name":"txBTC lock, ',
                btc,
                ' BTC","description":"Receipt for ',
                btc,
                " BTC held in a Tacit txBTC lock on Bitcoin, output ",
                out,
                '. In the vault it is one txBTC unit for each satoshi.","attributes":[{"trait_type":"BTC","value":"',
                btc,
                '"},{"trait_type":"Output","value":"',
                out,
                '"},{"trait_type":"Class","value":"0x',
                _hex(bytes32(classId), 0, 32, 2),
                '"}],"image":"data:image/svg+xml;base64,'
            ),
            _svg(rows)
        );
    }

    /// @notice The metadata and picture of a class's units. One unit is one satoshi, so the JSON gives 8 decimals.
    /// @param classId the class
    /// @param lockedSats what the class's locks in the vault hold now, in satoshis; when it is zero no figure is
    /// given, in the picture or in the JSON
    /// @return a `data:application/json;base64,` URI: the name, a description, `decimals`, the attributes
    /// `BTC in locks` (unless zero) and `Class`, and the picture as a base64 SVG `image`
    function classURI(uint256 classId, uint256 lockedSats) external pure returns (string memory) {
        bytes32 id = bytes32(classId);
        bool some = lockedSats != 0;
        string memory btc = _btc(lockedSats);
        string[13] memory rows = _rows(id, COIN);
        rows[10] = "txBTC";
        rows[11] = "CLASS";
        if (some) rows[12] = string.concat("IN LOCKS ", btc, " BTC");
        return _json(
            string.concat(
                '{"name":"txBTC","description":"txBTC units of one class of Tacit Bitcoin locks: '
                "one unit for each satoshi.",
                some ? string.concat(" The locks of this class hold ", btc, " BTC.") : "",
                '","decimals":8,"attributes":[',
                some ? string.concat('{"trait_type":"BTC in locks","value":"', btc, '"},') : "",
                '{"trait_type":"Class","value":"0x',
                _hex(id, 0, 32, 2),
                '"}],"image":"data:image/svg+xml;base64,'
            ),
            _svg(rows)
        );
    }

    /// the URI: the JSON `head` (which ends inside its image field), the picture in base64, and the closing
    function _json(string memory head, string memory svg) private pure returns (string memory) {
        return string.concat("data:application/json;base64,", _b64(bytes(string.concat(head, _b64(bytes(svg)), '"}'))));
    }

    /// The first ten rows of a picture: the mark's three, then the 32 bytes of `v` in seven rows of hex pairs, `shape`
    /// giving each row's count. The last three are the caller's.
    function _rows(bytes32 v, uint256 shape) private pure returns (string[13] memory rows) {
        rows[0] = "'-. .-'";
        rows[1] = "---X---";
        rows[2] = ".-' '-.";
        uint256 from;
        for (uint256 i; i < 7; ++i) {
            uint256 n = uint8(shape >> (8 * (6 - i)));
            rows[3 + i] = _hex(v, from, n, 3);
            from += n;
        }
    }

    /// A picture: black; over it thirteen rows of type, centered, cream. The mark's three rows, in orange; seven rows
    /// of bytes; the largest line; and two lines under it (an empty row is left out). The three colors are the
    /// landing page's: the token marks' disc and ring, and `--orange`.
    function _svg(string[13] memory rows) private pure returns (string memory out) {
        out =
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 600">'
            "<style>text{white-space:pre;font-variant-ligatures:none}</style>"
            '<rect width="600" height="600" fill="#0a0a0a"/>'
            '<g transform="translate(300)" font-family="Menlo,Consolas,monospace" font-weight="bold" '
            'text-anchor="middle" fill="#f4efe6"><g fill="#f7931a">';
        for (uint256 i; i < 13; ++i) {
            if (i == 3) out = string.concat(out, "</g>");
            if (bytes(rows[i]).length == 0) continue;
            // each row's baseline and size: the mark, the bytes, the largest line, the two under it
            (uint256 y, uint256 size) = i < 3
                ? (58 + 17 * i, 20)
                : i < 10 ? (160 + 40 * (i - 3), 30) : i == 10 ? (500, 40) : (532 + 23 * (i - 11), 15);
            out = string.concat(out, _line(y, size, rows[i]));
        }
        out = string.concat(out, "</g></svg>");
    }

    /// `n` bytes of `v` from byte `from`, as hex pairs: with `step` 3 a space between pairs, with 2 none
    function _hex(bytes32 v, uint256 from, uint256 n, uint256 step) private pure returns (string memory) {
        bytes memory o = new bytes(step * n + 2 - step);
        for (uint256 j; j < n; ++j) {
            uint8 b = uint8(v[from + j]);
            if (j != 0 && step == 3) o[3 * j - 1] = " ";
            o[step * j] = HEX[b >> 4];
            o[step * j + 1] = HEX[b & 15];
        }
        return string(o);
    }

    /// one row of type with its baseline at `y`: `s` at `size`, or smaller if `s` would be wider than 504 at
    /// 0.6 of the size a character (`s` is never empty and never longer than 92 characters here); the row's length is
    /// set to exactly that width, so a font with wider or narrower characters is fitted to it
    function _line(uint256 y, uint256 size, string memory s) private pure returns (string memory) {
        uint256 n = bytes(s).length;
        if (6 * size * n > 5040) size = 840 / n;
        // the width in tenths
        uint256 w = 6 * size * n;
        return string.concat(
            '<text y="',
            _dec(y),
            '" font-size="',
            _dec(size),
            '" textLength="',
            _dec(w / 10),
            w % 10 == 0 ? "" : string.concat(".", _dec(w % 10)),
            '" lengthAdjust="spacingAndGlyphs" xml:space="preserve">',
            s,
            "</text>"
        );
    }

    /// satoshis as bitcoin, with no trailing zeros: 100000 is "0.001"
    function _btc(uint256 sats) private pure returns (string memory s) {
        s = _dec(sats / 1e8);
        uint256 frac = sats % 1e8;
        if (frac != 0) {
            // nine digits: a one, then the fraction's eight; the one becomes the point and the zeros at the end go
            bytes memory d = bytes(_dec(1e8 + frac));
            uint256 kept = 9;
            while (d[kept - 1] == "0") --kept;
            bytes memory f = new bytes(kept);
            f[0] = ".";
            for (uint256 i = 1; i < kept; ++i) {
                f[i] = d[i];
            }
            s = string.concat(s, string(f));
        }
    }

    /// `v` in decimal
    function _dec(uint256 v) private pure returns (string memory) {
        uint256 n = 1;
        for (uint256 t = v; t > 9; t /= 10) {
            ++n;
        }
        bytes memory o = new bytes(n);
        while (n != 0) {
            o[--n] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
        return string(o);
    }

    /// `v` with its bytes in the other order: a txid as explorers show it
    function _reverse(bytes32 v) private pure returns (bytes32 r) {
        for (uint256 i; i < 32; ++i) {
            r |= bytes32(uint256(uint8(v[i])) << (8 * i));
        }
    }

    /// `d` in standard base64, padded. The groups of three bytes are read and written a word at a time (the plain
    /// loop costs four times the gas, and a picture is some 5,000 bytes of this); the last one or two bytes, which
    /// need the padding, are done after.
    function _b64(bytes memory d) private pure returns (string memory) {
        bytes memory t = TABLE;
        uint256 n = d.length;
        bytes memory o = new bytes(4 * ((n + 2) / 3));
        uint256 whole = n - (n % 3);
        assembly ("memory-safe") {
            // `t + 1 + i` is the word whose last byte is the table's character i; `at` the word whose last three
            // bytes are the group; neither reads past its array, and `to` stays inside `o`
            let table := add(t, 1)
            let to := add(o, 32)
            for { let at := d let end := add(d, whole) } lt(at, end) {} {
                at := add(at, 3)
                let v := mload(at)
                mstore8(to, mload(add(table, and(shr(18, v), 63))))
                mstore8(add(to, 1), mload(add(table, and(shr(12, v), 63))))
                mstore8(add(to, 2), mload(add(table, and(shr(6, v), 63))))
                mstore8(add(to, 3), mload(add(table, and(v, 63))))
                to := add(to, 4)
            }
        }
        if (whole != n) {
            bool two = whole + 2 == n;
            uint256 v = uint256(uint8(d[whole])) << 16;
            if (two) v |= uint256(uint8(d[whole + 1])) << 8;
            uint256 j = o.length - 4;
            o[j] = t[v >> 18];
            o[j + 1] = t[(v >> 12) & 63];
            o[j + 2] = two ? t[(v >> 6) & 63] : bytes1("=");
            o[j + 3] = "=";
        }
        return string(o);
    }
}
