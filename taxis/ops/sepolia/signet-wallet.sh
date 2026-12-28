#!/usr/bin/env bash
# Rehearsal only: load one 32-byte hex key (a file) into a Bitcoin Core wallet as a single-key descriptor, without
# printing the key or putting it on a command line.
#   signet-wallet.sh <key file> <wallet name> [<unix time to rescan from; default two days ago>]
# BITCOIN_CLI is the bitcoin-cli command with its options. WIF_BYTE is ef (signet, testnet, regtest; default) or 80.
# KIND is wpkh (default: an ordinary wallet key) or tr: the key is then a taproot internal key with no script tree, which
# is what `taxis open` writes for a lock (its .key file). Bitcoin Core applies the BIP-341 tweak itself, so the wallet's
# address is the lock's address and the wallet can spend the lock's coin (`sendall`).
# Prints the wallet's address and balance. The wallet file then holds the key: delete the wallet when the run is over.
set -euo pipefail
keyf=${1:?the key file}; wallet=${2:?a wallet name}; since=${3:-$(( $(date +%s) - 172800 ))}
cli=${BITCOIN_CLI:-bitcoin-cli}
desc=$(WIF_BYTE=${WIF_BYTE:-ef} KIND=${KIND:-wpkh} node -e '
  const c = require("crypto"), fs = require("fs");
  const k = fs.readFileSync(process.argv[1], "utf8").trim().replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(k)) { console.error("the key file is not 32 bytes of hex"); process.exit(1); }
  const body = Buffer.from(process.env.WIF_BYTE + k + "01", "hex");
  const sum = c.createHash("sha256").update(c.createHash("sha256").update(body).digest()).digest().subarray(0, 4);
  let n = BigInt("0x" + Buffer.concat([body, sum]).toString("hex")), s = "";
  const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  while (n > 0n) { s = A[Number(n % 58n)] + s; n /= 58n; }
  if (!["wpkh", "tr"].includes(process.env.KIND)) { console.error("KIND is wpkh or tr"); process.exit(1); }
  process.stdout.write(process.env.KIND + "(" + s + ")");
' "$keyf")
$cli listwallets | grep -q "\"$wallet\"" || $cli -named createwallet wallet_name="$wallet" blank=true descriptors=true >/dev/null
sum=$(printf '%s\n' "$desc" | $cli -stdin getdescriptorinfo | sed -n 's/.*"checksum": *"\([a-z0-9]*\)".*/\1/p')
printf '[{"desc":"%s#%s","timestamp":%s,"label":"rehearsal"}]\n' "$desc" "$sum" "$since" | $cli -rpcwallet="$wallet" -stdin importdescriptors | grep -E '"success"|"message"'
echo "address $($cli -rpcwallet="$wallet" getaddressesbylabel rehearsal | sed -n 's/^ *"\([a-z0-9]*\)": *{.*/\1/p' | head -1)"
echo "balance $($cli -rpcwallet="$wallet" getbalance) BTC"
