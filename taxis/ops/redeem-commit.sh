#!/usr/bin/env bash
# The NFT's owner: burn a lock's NFT and name the key the lock is to be opened for (`redeemCommit`).
#   redeem-commit.sh <nft id> <secret file> [send]
# The key is sha256("tacit-taxis/redeem/v2" ‖ gateValues(seed) ‖ r) for a secret r of 32 bytes. <secret file> holds r as
# 64 hex characters: it is made here (mode 600) when it is not there, and never printed. Without the word `send` the
# script prints the key and sends nothing.
# THE BURN CANNOT BE UNDONE, and the gate does not look into the key. Whoever holds r can make the proof that opens the
# lock, and nobody else can: back <secret file> up before sending, and keep it private until the coin is spent.
# EXPIRY: the unix time after which the call is refused (default: one hour after the latest block's time).
. "$(dirname "$0")/lib.sh"
id=${1:?the NFT id}; rfile=${2:?the file that keeps the secret}; go=${3:-}
rec=$(call "$NFT" "record(uint256)((bytes32,uint32,uint64,uint64,bytes32,bytes32,bytes32,uint256))" "$id" 2>/dev/null) || die "there is no NFT $id (burned already, or never issued)"
# the record's 32-byte words in order: the payment's txid, the seed, the output key, the commitment
seed=$(grep -o '0x[0-9a-fA-F]\{64\}' <<<"$rec" | sed -n 2p); key32=$(grep -o '0x[0-9a-fA-F]\{64\}' <<<"$rec" | sed -n 3p)
[ -n "$seed" ] || die "no record for the NFT $id"
zero=0x0000000000000000000000000000000000000000000000000000000000000000
[ "$(word "$GATE" "redeemKeyOf(bytes32)(bytes32)" "$seed")" = "$zero" ] || die "the lock $seed is redeemed already"
owner=$(word "$NFT" "ownerOf(uint256)(address)" "$id" 2>/dev/null) || die "the NFT $id has no owner (burned)"
if [ ! -e "$rfile" ]; then (umask 077; head -c 32 /dev/urandom | od -An -tx1 -v | tr -d ' \n' > "$rfile"); echo "made the secret in $rfile: back it up now"; fi
S=$(call "$GATE" "gateValues(bytes32)(bytes)" "$seed")
key=$(node -e '
  const c = require("crypto"), fs = require("fs");
  const r = fs.readFileSync(process.argv[1], "utf8").trim().replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(r)) { console.error("the secret file does not hold 64 hex characters"); process.exit(1); }
  const all = Buffer.concat([Buffer.from("tacit-taxis/redeem/v2"), Buffer.from(process.argv[2].slice(2), "hex"), Buffer.from(r, "hex")]);
  process.stdout.write("0x" + c.createHash("sha256").update(all).digest("hex"));
' "$rfile" "$S")
# an hour past the chain's own clock (the latest block's time), which is what the gate compares it with
expiry=${EXPIRY:-$(( $(cast block --rpc-url "$ETH_RPC_URL" latest -f timestamp | awk '{print $1}') + 3600 ))}
echo "seed $seed"
echo "output key $key32"
echo "owner $owner"
echo "statement $S"
echo "key $key"
[ "$go" = send ] || { echo "nothing sent (add the word send)"; exit 0; }
[ "$(lower <<<"$owner")" = "$(me | lower)" ] || die "the NFT's owner is $owner, not this account: take it out of the vault first (vault-withdraw.sh)"
send "$GATE" "redeemCommit(uint256,uint64,bytes32)" "$id" "$expiry" "$key"
got=$(word "$GATE" "redeemKeyOf(bytes32)(bytes32)" "$seed")
[ "$got" = "$key" ] || die "the gate holds another key ($got)"
echo "burned: the gate holds the key for $seed. Save the proof's inputs once this block is finalized (taxis-gate-host inputs --pool $GATE --seed $seed --key $rfile --save <file>)"
