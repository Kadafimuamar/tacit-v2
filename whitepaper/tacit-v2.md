# Tacit V2: Bitcoin and Ethereum, Joined by Proofs

*A private, programmable layer for both chains, uniting DeFi liquidity and user custody.*

z0r0z (ross@tacit.finance). Draft, 28 December 2026.

## 1. Summary

Bitcoin holds more value than any other chain, and its Script cannot run general programs. Ethereum
runs any program, and its programs stop at its border. Both are public by default. The usual ways to
join the two put the coins under a standing set of signers: a custodian, a committee, or the
validators of a new chain.

Tacit joins them with proofs. Each chain keeps a record that anyone can check: Bitcoin's proof of
work, and Ethereum's finality. Tacit checks that record inside a proof, and the other chain acts on
the proof. We call this reflection. It runs in both directions, and the value it moves is private.

```
        ETHEREUM                                                     BITCOIN
  +--------------------+     a contract's finalized state     +--------------------+
  | programs and state | ------ releases a Bitcoin output --> | coins and keys     |
  |                    |                                      |                    |
  | contracts act on   | <----- blocks, payments, assets ---- | Tacit assets with  |
  | Bitcoin facts      |        proven, never signed for      | hidden amounts     |
  +--------------------+                                      +--------------------+
            private notes: value moves between the two without naming its owner
```

- **Ethereum's programs reach Bitcoin.** The finalized state of an Ethereum contract becomes the
  rule that releases a Bitcoin output. Bitcoin needs no soft fork and sees an ordinary spend.
- **Bitcoin reaches Ethereum.** Its blocks, payments and assets become facts that Ethereum contracts
  act on.
- **Private on both.** On Ethereum, notes hide their owner and amount. On Bitcoin, Tacit assets hide
  their amounts.

Tacit V2 builds this out in four parts: one shielded pool on Ethereum for every asset, a bridge to
Bitcoin checked by proof, Bitcoin locks that open on a proof, and txBTC, which is bitcoin that stays
on Bitcoin and is used privately on Ethereum. With V2 a person can:

- hold ETH or any plain ERC-20 privately in one pool, with no listing committee and no deposit cap;
- put BTC, or a Tacit asset, under a rule written as an Ethereum contract;
- lock BTC on Bitcoin, use it privately on Ethereum as txBTC, and take it back with a proof, with
  nobody online to sign;
- swap ETH or any ERC-20 against BTC, or against a Tacit asset on Bitcoin, atomically and from a
  private balance;
- earn while private, in two pools that are live today:
  - **Starfish**, a shielded pool on Ethereum, run as a rollup, for ETH, TAC, DAI and wstETH. Every
    spend and every exit leaves a fee behind, and those fees go to the holders who stay.
  - **The Tide Pool**, a Starfish-style shielded pool for liquidity positions. Who holds a position
    is private, and it earns the pair's swap fees as well.

Tacit V1 is live on mainnet beside them. The V2 pool, the bridge and txBTC are complete and under
independent review by two teams, JadeWard and ShredSec. They launch next, as a public production
alpha (section 12).

Three rules shape every part:

- **Check twice.** In the pool, the bridge and Starfish, what a pairing-based proof protects is also
  checked by a second, hash-based proof, and both must pass.
- **Fix it at deployment.** The pool, the bridge and each txBTC design have no owner, no admin key,
  no pause and no upgrade. Better cryptography arrives as a next generation beside the old one.
- **Ask nothing of the base chains.** Neither chain upgrades for any of this.

## 2. A third way

Each chain holds half of what a financial system needs. Bitcoin has the coins, and the most
conservative custody there is: a key, a signature, and rules that do not change. Ethereum has the
programs: shared state that any contract can read. Neither can read the other, and neither keeps its
users' balances private.

### 2.1 How the two are joined today

| Approach | How BTC reaches programs | What the coins rest on |
|---|---|---|
| Custodial wrapper | a custodian holds the BTC and issues a token | the custodian |
| Signing committee | a threshold of signers holds the BTC | an honest majority of signers, for as long as the token exists |
| A new chain | BTC moves to a chain with validators of its own | that chain's validators and its bridge |
| Challenge-game bridge | a proof is disputed on Bitcoin, and operators front withdrawals | one honest party at setup, live operators and a challenge period |

Atomic swaps need no signer at all. They exchange value and carry no program, and Tacit uses them
too (section 7).

Every row has one cause: Bitcoin cannot check a proof. So someone is appointed to check in its
place, and the coins rest on that someone.

### 2.2 Tacit's answer

Tacit does not ask Bitcoin to check a proof. The check is made where it can be made, and Bitcoin is
given only what it already understands: a key and a signature.

- **Reflection.** One chain's record is checked inside a proof by that chain's own rules: Bitcoin's
  header chain with the most work, Ethereum's finality as its sync committees sign it. The only
  signatures in the path are those of each chain's own consensus. Nobody is appointed to sign for a
  crossing.
- **The proof is the key.** A Bitcoin key is encrypted to a statement, and only a proof that the
  statement is true recovers it. The statement can be about any Ethereum contract. Bitcoin never
  checks the proof: whoever holds it decrypts the key and spends an ordinary output.
- **Privacy on both sides.** The pool on Ethereum hides owners and amounts. Tacit assets on Bitcoin
  hide amounts. Value moves between them without naming its owner.

### 2.3 What still needs trust

A key that is encrypted to a statement must first be made, and whoever makes it could keep a copy.
This is the one place where the signers used to stand. What stands there now is much smaller.

Proof systems meet the same problem in their setup ceremonies, and solve it the same way: several
parties each contribute a secret and destroy it, and one honest contributor is enough. Tacit makes
every lock like that. A lock's key is the sum of shares. Each share is made by a different maker,
encrypted to the lock's statement and destroyed. We call such a lock a lethe, after the river of
forgetting: its key is forgotten as it is made, and one maker that forgets is enough.

To make a lethe between named parties, the parties are the makers, and each trusts only itself
(6.1). For a shared token such as txBTC, the makers are a small group drawn fresh for that lethe
from staked seats (6.2).

| | A signing committee | A lethe's makers |
|---|---|---|
| Who | a fixed set of signers | a small group drawn at random for each lethe |
| When they act | at every withdrawal, for as long as the token exists | once, when the lethe is made |
| What must hold | an honest majority, the whole time | one maker that destroys its share |
| Power afterwards | they hold the coins | none: redemption needs nobody's signature |
| What a dishonest group reaches | everything the committee holds | the coins of one lethe |

The seats are not new. They already serve Tacit's rollup, Starfish, which is live today: seat
holders take turns landing its blocks (section 8). Starfish is the testing ground for the more
advanced rollup abstractions Tacit builds on top of both chains, and the seats that make lethes are
the same seats, with the same stake.

### 2.4 A layer that value can live in

A layer is useful only if value can live in it. V2 has four properties that the two chains have
never had in one place.

- **Liquid and composable.** One pool holds every asset, and contracts around it connect to swaps,
  liquidity and pools that earn (4.7, 8, 9). Value is put to work without leaving the layer.
- **Programs native to both chains.** Bitcoin locks obey Ethereum contracts, and Ethereum contracts
  act on Bitcoin facts (6.1, 5.3).
- **A stake with no issuer.** TAC was issued once on Bitcoin, with a fixed supply and no mint
  authority, and lives on both chains. It is the stake behind every seat (section 10).
- **An open network that is paid.** Seat holders order Starfish's blocks and make txBTC's lethes,
  and are paid for both. Every other role is open to anyone (section 10).

Neither chain upgrades for this. Bitcoin gains private assets and coins that obey programs, with no
soft fork. Ethereum gains a private pool for every asset, with no change to its protocol. Both gain
a hash-based second check on what the pool, the bridge and Starfish verify, ahead of their own
post-quantum transitions. Section 11 names every curve that is still in a path, and what removes
it.

### 2.5 What Tacit builds on

Tacit stands on current research and on parts that already run in production. Each is used for the
one job it does best, and Tacit supplies what joins them.

| Building block | What it gives | What Tacit builds with it |
|---|---|---|
| Praxis witness encryption [2] | a key that only a proof releases | Taxis, a from-scratch implementation, and locks opened on Bitcoin mainnet (6.1) |
| Practical Quantum Safe Bitcoin [3] | a Bitcoin output with no public key at rest | a txBTC lethe of that kind, made by several makers with no joint key generation: the class after the first (6.3) |
| Two zkVMs, SP1 and Ziren | one program proved twice, on two instruction sets, by two provers and two verifiers | the bridge, which accepts a statement only when both proofs pass (5.5) |
| Hash-based proofs, FRI and WHIR | soundness with no curve and no ceremony | the garnish, made on the user's device, and a verifier that settles such proofs on Ethereum (4.3, 4.5) |
| ML-KEM-768, NIST's post-quantum key-encapsulation standard | a shared secret that does not rest on a curve | note delivery sealed with ML-KEM and ECDH at once (4.2) |
| Each chain's own light client | Bitcoin's most-work chain and Ethereum's finality, checked by their own rules | the header relay on Ethereum and the gate programs that open locks (5.3, 6) |
| Taproot, Pedersen commitments, Bulletproofs+ | confidential amounts on Bitcoin today | the Tacit asset protocol [1] (5.1) |
| Public DeFi: swap venues, liquid staking, liquidity pairs | markets and yield | routers, zaps, Starfish and the Tide Pool, which reach them without naming the owner (4.7, 8, 9) |

### 2.6 From V1 to V2

Tacit V1 put a confidential token layer on Bitcoin and joined it to a shielded pool on Ethereum with
a two-way bridge checked by proof. TAC was issued on Bitcoin, sent out of the Ethereum pool,
re-minted on Bitcoin, burned there and minted back, with no signer in the path [1]. Three limits of
V1 shaped V2.

| V1's limit | V2's answer |
|---|---|
| **One curve is one point of failure.** V1's proofs rest on an elliptic curve alone. | In the pool and the bridge, every pairing-based check is paired with a hash-based one, and once the switch is thrown every note is spent on its hash-based proof alone (4.6). |
| **Immutable code cannot be patched.** V1 has no owner and no upgrade key, by design: whoever can change a pool's rules can take what it holds. V1 moves forward only by a next generation that users move into. | V2 keeps the rule: the pool and the bridge have no owner, admin key, pause or upgrade. It adds a way forward inside the deployment itself: a permissionless switch retires the curve with nobody moving, and migration to a next generation stays open. |
| **Bitcoin came across only over-collateralized.** V1 has cBTC: BTC in a lock whose owner keeps the key, fungible on Ethereum, held honest by an escrow worth 1.5 times the coins. The custody is economic, and every coin ties up more than its own value. | Witness encryption: a Bitcoin key encrypted to a statement, made once and destroyed. A Taxis lock has no key holder to keep honest, so no escrow stands behind the coins: one BTC locked is one txBTC, and it opens only by proof (section 6). |

## 3. Architecture

What crosses between the chains, and where this paper describes it:

| Direction | Value | Programs |
|---|---|---|
| Ethereum to Bitcoin | ETH and ERC-20s become Tacit assets with hidden amounts, and return by a burn (5) | a contract's state releases a Bitcoin output: a Taxis lock (6.1) |
| Bitcoin to Ethereum | BTC becomes txBTC (6.2) | a Bitcoin payment or spend moves an Ethereum contract (5.3) |
| Bitcoin alone | | a proof about Bitcoin itself releases a Bitcoin output (6.1) |

```
  ETHEREUM: shared state, proofs checked on chain          BITCOIN: coins, spending conditions
 +----------------------------------------------+        +-----------------------------------+
 | V2 POOL    one tree of notes, every asset    |        | TAXIS LOCKS                       |
 |   fast mode: both proofs in one transaction  |        |   a key encrypted to a statement; |
 |   slow mode: hash proof shared by a batch    |        |   a proof of it opens the lock    |
 +----------------------+-----------------------+        +-----------------+-----------------+
                        |                                                  ^
 +----------------------+-----------------------+    Ethereum finality,    |
 | BRIDGE    each chain's rules inside proofs   |    proven  --------------+
 |   Bitcoin's blocks, proven to Ethereum       |
 |   value out to Bitcoin and back              | <----> +-----------------------------------+
 +----------------------------------------------+ value  | TACIT ASSETS                      |
                                                         |   confidential tokens on Bitcoin  |
 +----------------------------------------------+        +-----------------------------------+
 | AROUND THE POOL    txBTC, the swap escrow,   |
 |   deposit boxes, routers, Starfish           |
 +----------------------------------------------+
```

The V2 pool is the hub. Everything else attaches through the two things the pool offers anyone: a
deposit and an ordinary spend. Three principles decide how the parts fit.

- **Each chain does what it is best at.** Ethereum holds the shared state and verifies proofs.
  Bitcoin holds the coins and their spending conditions.
- **Open roles.** In the pool and the bridge, anyone lists a token, publishes a proof, relays a
  spend or feeds the Bitcoin header relay. No role there is held by a named party.
- **Exits need nobody.** A pool spend needs only a proof and a transaction. Starfish has forced
  inclusion, and an exit that needs no proof system at all (8.1).

## 4. The V2 pool

The pool holds every asset and sets the pattern that the bridge and Starfish repeat: two proofs of
one statement, one pairing-based and one hash-based.

### 4.1 Notes and spends

A note is a Poseidon2 hash of an asset, a value, and an inner value that binds the owner's key and a
secret. Notes are leaves of one depth-32 Merkle tree shared by all assets. A spend consumes one or
two notes, creates up to two, and can pay value out. Its proof shows that the notes are in the tree,
that the spender owns them, and that value in equals value out. A spent note is marked by its
nullifier, a value only its owner can compute, so it can never be spent twice.

The proof is checked against eight public words: the tree root, the asset, two nullifiers, two new
notes, the amount leaving the pool, and one hash that binds everything else (chain, pool, recipient,
payout, relayer, fee, caller, memos and exit data). Whoever carries a spend to the chain cannot
redirect it.

ETH is listed when the pool is deployed. Anyone lists any other plain ERC-20 in one call. Plain
means exact transfers, no rebasing, no pause or blocklist, and no upgrade. An asset's id and unit
are derived from the token itself, and a listing can never be changed or removed. The pool accounts
for each asset separately, so one token's behavior never touches another asset's notes. There is no
deposit cap.

### 4.2 What is hidden, and from whom

An observer of the chain does not see who owns a note, how much it holds, or which earlier note a
spend consumed. The observer does see what enters and leaves at the pool's edge (the asset and
amount of a deposit or a payout) and which asset a spend moves. A spend therefore hides among the
notes of its own asset.

Every new note travels with an encrypted memo that only its recipient can open. The memo is sealed
with two key agreements at once, ML-KEM-768 and secp256k1 ECDH, and both must be broken to read it.
A ciphertext recorded today is not opened by a later break of elliptic curves alone.

### 4.3 Two proofs for every spend: the garnish

Every spend is proved twice on the user's device, and its secrets never leave the device. The
second proof sits beside the main one, so we call it the garnish.

| Leg | Proof | Rests on |
|---|---|---|
| Pairing leg | Groth16 over BLS12-381, 512 bytes | pairings, and the spend circuit's setup ceremony |
| Hash leg | the garnish, about 120 KB | hash functions only: no curve, no setup |

The rule is AND, never OR: a prover chooses which leg to present, so an OR would be only as strong
as its weaker leg.

The garnish is there for one case: a break of the pairing-based proof that nobody announces. A
forger would then still need an accepting hash-based proof of the same false statement. With
SHA-256 and Keccak modeled as random oracles, and FRI analyzed in its proven list-decoding regime
with no proximity-gap conjecture, that takes about 2^101 classical hash evaluations for even odds.

A laptop can make the garnish because it proves one fixed circuit, the spend, and nothing else. A
general zkVM, which batches and the bridge use, proves any program, and that generality is what
needs a server.

The garnish is a FRI proof over a trace of the spend relation: a SHA-256 Fiat-Shamir transcript;
Merkle commitments of 224-bit Keccak digests; a domain of 262,144 points at rate 33/1024, folded by
8, 8 and 4; 32 queries; and a 23-bit proof-of-work step before the queries are drawn. Its verifier
is a separate
contract whose code hash is pinned when the pool's verifier is deployed, so the hash leg can never
be swapped.

### 4.4 Two modes, one state

The two proofs reach the chain in one of two modes, which differ only in where the garnish is
checked.

```
                              user's device
                +--------------------------------------+
                |  prove one spend: Groth16 + garnish  |
                +---------+------------------+---------+
            both proofs   |                  |  public words + garnish
                          |                  v
                          |        +--------------------+
                          |        | batcher: one       |
                          |        | hash-based proof   |
                          |        | of many garnishes  |
                          |        +---------+----------+
               fast mode  |                  |  slow mode: batch, then
                          v                  v  path + Groth16 per spend
  +--------------------------------------------------------------------------+
  |  V2 pool: one tree of notes, one set of nullifiers, every asset          |
  +--------------------------------------------------------------------------+
```

| | Fast mode | Slow mode |
|---|---|---|
| Where the garnish is checked | on chain, in the spend's own transaction | in a batch program, proved once for up to 256 spends |
| Who else is needed | nobody | a batcher, which never sees a secret and cannot change where a spend pays |
| Gas for the spend's transaction | about 4.9 million | about 0.9 million |
| The same under the gas rules of Glamsterdam, Ethereum's next fork (12) | about 7.9 million | about 1.5 million |
| Wait | none | until the batch is proved and published |

A batch is proved in a hash-based zkVM on a server, and its proof costs about 66 million gas to
settle (4.5), or about 68 million under Glamsterdam's rules. A batch therefore pays for itself once
it holds 17 spends (11 under Glamsterdam's rules), and slow mode is the cheaper way to spend
whenever many people spend. It is not a rollup:
each spend is still its own transaction against the same pool, there is no operator, and anyone can
run a batcher.

The pool has one verifier and one state. The first byte of every proof names its mode, and both
modes prove against the same tree. A note has the same nullifier in either mode, so a note spent one
way can never be spent the other.

One state means one security level. A note forged through a weaker mode would sit in the same tree
as every honest note and could never be told apart from them, so a mode that asked for less would
set the level for the whole pool. That is why there is no curve-only mode: slow mode saves gas by
sharing the hash check, never by skipping it. While the pairing leg runs, every spend through either
mode needs both families of proof.

### 4.5 Hash-based verification on Ethereum

Slow mode needs Ethereum to check a batch's hash-based proof with no pairing step at the end. Such a
proof is about 380 KB, more than one transaction can verify. V2 verifies it as a stream.

```
  hash-based proof --> tx 1 --> tx 2 --> ... --> tx n --> "verified", recorded on chain
                       each step checks its part and         any contract reads it
                       commits the state it hands on         with a view call
```

Each transaction stays inside Ethereum's per-transaction gas limit. The whole stream costs about 66
million gas, and anyone can publish it. It rests on hash functions only (SHA-256, Keccak and
Poseidon2, with FRI and WHIR as the proximity tests): there is no curve and no ceremony anywhere on
that path.

One verifier design does three jobs, each with its own deployment: slow-mode batches in the pool,
batches of bridge proofs (5.5), and the hash-based leg of every Starfish block (8.1). This is what
lets the system keep running in a world where pairing-based proofs can no longer be trusted.

### 4.6 The switch

A pool that can never be upgraded must not freeze because Ethereum changed a precompile. The
verifier carries one permissionless switch for that case. It exists for liveness, not for safety.

**It is thrown only when the pairing leg has stopped working.** At deployment the verifier keeps one
real proof that its pairing leg accepted. If a later change to Ethereum means the leg no longer
accepts that proof within a fixed, generous gas allowance, anyone can show it by calling the
verifier, which reruns the check itself. A person decides nothing: the contract asks its own pairing
leg.

**A broken curve does not throw it.** A weakened curve still costs an attacker work, and the garnish
must be forged as well, so dropping the pairing leg at that moment would only take a layer away.

| | Before the switch | After the switch |
|---|---|---|
| Fast spend | Groth16 AND garnish, on chain | the garnish, on chain |
| Slow spend | Groth16 on chain AND garnish in a published batch | a path into a published batch |

Every note stays spendable, from the same tree, with nothing to migrate. After the switch the pool
rests on one family of cryptography where there were two, and the lasting answer to such a change of
the base chain is a next generation.

### 4.7 Around the pool

Other contracts act on a spend through its payout. A payout carries exit data and can name a caller,
and both are bound into the spend's proof. The payout pays a contract, the contract reads its
instructions, and only the named caller can submit the transaction. We call a contract used this
way an arm. An arm needs no change to the pool, and an arm that fails leaves the pool whole.

- **Swap and shield.** A router spends a note, swaps the payout on a public venue and shields the
  output, in one transaction. The swap is public; who made it is not.
- **The swap escrow** (section 7) and **the txBTC adapter** (6.2).
- **The Starfish deposit router**, which spends a pool note and deposits it into Starfish (8).

## 5. Value across: the bridge

The bridge carries the pool's assets (ETH and ERC-20s) to Bitcoin, where they become Tacit assets
with hidden amounts, and back. It takes every asset the pool lists: an asset's first crossing
records it, with no closed token list and no cap.

### 5.1 Tacit assets

A crossing lands in the Tacit protocol [1], the confidential token protocol on Bitcoin. A Tacit
asset is carried in Taproot outputs. Its amounts are Pedersen commitments with Bulletproofs+ range
proofs, and its rules live in the protocol, so every indexer applies the same rules to the same
Bitcoin history. A holding is a Tacit note: it lives at a Taproot output and is spent by that
output's key.

The protocol is crypto-agile. A new commitment scheme, range proof or signature is adopted as a
protocol version, with no Bitcoin soft fork. A Pedersen commitment hides its amount
unconditionally. Its binding, which keeps supply sound, rests on discrete logarithms, and is the
first part to move to hash-based commitments.

### 5.2 Out and back

```
  Ethereum   pool note --spend--> bridge: escrow + log entry       escrow released --> pool note
                                          |                               ^
                                          |  the entry, read under        |  proof that the burn
                                          v  Bitcoin's block times        |  is in Bitcoin's chain
  Bitcoin                       mint a Tacit note --> hold, send --> burn the note
```

**Out.** The user makes an ordinary pool spend that pays the bridge contract. The contract holds the
value in escrow and appends the crossing to its log. On Bitcoin, a mint operation creates the
matching Tacit note. What a Bitcoin block does to the bridge is decided by the two chains' own data,
never by whoever proves it.

**Back.** The holder burns the Tacit notes on Bitcoin. A proof that the burn is in Bitcoin's chain
releases the escrow into the pool as a private note. A release can never exceed what crossed out for
that asset.

The amount that crosses is visible at the bridge contract, as any pool payout is. Who sent it is
not, and on Bitcoin amounts are hidden from the first transfer on.

### 5.3 Bitcoin's chain on Ethereum

A header relay contract follows Bitcoin's chain. Anyone feeds it 80-byte block headers, and it
checks each as Bitcoin does: the proof of work, the difficulty its branch requires, and the
timestamp rules. Its tip is the stored block with the most cumulative work. It has no owner and one
state-changing function.

A contract that reads the relay asks for a depth in confirmations, and can ask since which Ethereum
block a Bitcoin block has been on the relay's chain without interruption. A wait before acting on a
Bitcoin block therefore restarts by itself if the block ever leaves that chain, and one honest
feeder is enough to put the true chain in front of the relay.

**Bitcoin facts for Ethereum programs.** The relay is open to every contract. A contract that is
given a Bitcoin transaction, its Merkle branch and its block's headers learns from the relay that
the transaction is in Bitcoin's chain. A Bitcoin payment, or the spend of a named coin, can
therefore move any Ethereum contract. This is the mirror of a Taxis lock (6.1), and txBTC uses
both: one to mint and one to redeem.

### 5.4 Tacit's rules, enforced by proof

Most token protocols on Bitcoin rest on their indexers, or on a custodian's signature when they
bridge. Tacit's bridge is a second, independent implementation of the Tacit rules that runs inside a
proof. Its reflection program:

- reads Bitcoin blocks in order, anchored to the header relay's chain;
- checks the transactions it reads against each header's Merkle root;
- re-checks every Tacit operation it accepts, and never accepts one that fails;
- extends a digest chain from the previous proof, so no block can be skipped or replayed.

Ethereum accepts a Tacit asset only through that chain of proofs, so an invalid operation never
becomes a valid asset on Ethereum, whatever any indexer reports.

### 5.5 Two proofs for every statement

The bridge follows the pool's rule: AND, never OR.

| Leg | What it checks | Rests on |
|---|---|---|
| Pairing leg | an SP1 proof of the bridge program, wrapped in Groth16 over BLS12-381 | SP1, pairings and a setup ceremony |
| Hash leg | a proof of the same program with the same public values, made with a second zkVM (Ziren) and settled through the stream verifier (4.5) | Ziren and hash functions only |

The two legs prove one Rust program, built once for each zkVM. The hash leg is batched: a small
batch program checks up to 256 bridge proofs, one stream settles the batch, and each statement then
shows its place in it with a short Merkle path. Anyone can prove and publish a batch.

The bridge carries the pool's switch (4.6). If Ethereum can no longer run the pairing leg on a real
proof kept from deployment, anyone can show that, and from then on a statement is accepted on its
hash leg alone. A change to the precompiles therefore never strands value on the Bitcoin side.

## 6. Programs across: Taxis locks and txBTC

The bridge carries value. Locks carry programs: a rule that lives on one chain comes to govern coins
on the other.

### 6.1 Taxis locks

A Taxis lock is an ordinary Taproot output whose key is witness-encrypted to a statement. Witness
encryption encrypts to a statement where ordinary encryption encrypts to a key: anyone who holds a
valid proof that the statement is true can decrypt. Praxis [2] is a practical scheme for it, and
Taxis is a from-scratch implementation of Praxis. In Taxis every statement has one form: a valid
Groth16 proof exists for these public values, under the verifying key of a circuit that checks a
zkVM proof. So a lock's statement reads: a valid proof of this program exists, with these public
values. Praxis is proved secure in the generic bilinear group and random-oracle models, under
Module-SIS. Taxis runs it over BLS12-381, and a lock also rests on that circuit's setup ceremony.

The program whose proof opens a lock is its gate:

- **Balance gate:** an Ethereum balance or a contract's record, read from a finalized Ethereum
  state.
- **Vending gate:** a Bitcoin payment.
- **Tripwire gate:** the spend of a named Bitcoin coin.

```
  1. lock     coins are sent to a key that is encrypted to statement S
                     |
  2. fact     S becomes true (a contract records an outcome, a payment arrives, a coin is spent)
                     |
  3. prove    someone proves S with the gate program
                     |
  4. open     the proof decrypts the key; the coins are spent like any other output
```

**What a lock is.** A lock is a conditional, one-time release of a key. Its statement decides when
the key is released and to whom: the contract it names records a commitment to a secret, and only a
proof made with that secret opens the lock. A lock is funded once and spent once, and after it opens
the coins move like any others. It does not constrain the spending transaction, so it is not a
covenant. What it adds is the condition, and the condition can be anything an Ethereum contract can
decide.

**Reflected programs.** The balance gate reads Ethereum's finalized state through Ethereum's own
light client, and every contract's storage is part of that state. A lock's statement names a
contract, and the lock opens for whoever that contract records. The contract is the program, and the
lock is its hand on Bitcoin. Nothing is deployed on Bitcoin, and all a Bitcoin node ever sees is a
signature.

**A worked example: a loan against bitcoin.** Alice borrows DAI from Bob against 1 BTC, with no
custodian.

1. *The contract.* A lending contract on Ethereum holds Bob's DAI and the loan's terms. For this
   loan it will record one commitment: Alice's if she repays in time, Bob's if she does not.
2. *The lethe.* Alice and Bob make a lethe between them. Each makes one share of a Bitcoin key,
   encrypts it to the statement "the lending contract recorded a commitment for this loan, and I
   know the secret behind it", and destroys it. The key is the sum of the two shares. Each party
   made a share, so each needs to trust only itself that the key is gone.
3. *Funding.* Alice pays 1 BTC to the lethe. The payment is shown to the contract through the
   header relay (5.3), and the contract releases the DAI to her.
4. *Settlement.* Alice repays and the contract records her commitment, or the deadline passes and
   it records Bob's.
5. *Opening.* The party named proves the statement: a finalized Ethereum state, the contract's
   record in it, and knowledge of the secret. The proof decrypts both shares, and that party spends
   the bitcoin.

Step 3 is a Bitcoin fact moving an Ethereum contract, and step 5 is an Ethereum contract releasing
bitcoin. Escrow without an arbiter and payments conditional on a contract's state have the same
shape.

**On mainnet.** All three gates have opened demonstration locks on Bitcoin mainnet. On 19 December
2026, 7,000 sats were locked to one statement: the Starfish pool holds at least 75 ETH in a
finalized Ethereum state. On 20 December the pool crossed that line. A proof of the balance, built
from Ethereum's own light-client data, opened the lock, and the coins were spent on Bitcoin, with no
oracle, signer set or bridge. A vending lock opened on a 600-sat payment, and a tripwire lock opened
when another coin was spent.

**Assets and cost.** A Tacit note lives at a Taproot output (5.1), so the lock that holds sats holds
a Tacit asset the same way, and the rule then governs the asset as well as the coins. A lock is a
large object: its file runs to tens of gigabytes (31 GB for the 75 ETH lock), and making or opening
one is a job for a large server, measured in hours. This is why txBTC's lethes come in fixed sizes.

### 6.2 txBTC

txBTC is bitcoin locked on Bitcoin and tokenized on Ethereum, where it becomes a private note in the
pool beside every other asset. The BTC never leaves Bitcoin. txBTC comes in classes. A class is one
generation: it fixes its makers' rule, its sizes, its statement and its gate program for good,
with no owner and no admin. This section describes the first class.

**Making a lethe.** Every txBTC lock is a lethe (2.3): a Taproot output with its own key, made in a
small ceremony of its own. The key is the sum of its makers' shares, and nobody can rebuild it
ahead of a redemption unless every one of its makers kept its share.

```
  seats (staked TAC) --drawn per lethe by beacon randomness--> a lethe's makers

  each maker:   make a key share --> encrypt it to the statement --> prove the file --> destroy

  every maker vouches for every other's file --> key = sum of the shares --> the lethe is offered
```

The makers are not a fixed committee. Every lethe gets its own small group, up to five drawn at
random from seats. A seat is TAC staked in the seats contract, and the same seats order Starfish's
blocks (8.1). The draw uses Ethereum's beacon randomness, and everything it reads is fixed before
that randomness exists. Each maker publishes its share file with a zkVM proof that the file is well
formed. The other makers verify it without seeing the share, and vouch for it on chain. A maker that
fails to deliver is left out of later draws, and one shown to have kept a share is excluded for
good.

**Minting.** A depositor asks for a lethe and leaves a deposit in TAC: it pays the makers once the
lethe is made, and returns if it is not. The depositor reserves the finished lethe with a fee in
TAC, then pays it exactly its size, in a transaction that names the Ethereum account to credit. The
first class has five sizes: 1, 0.1, 0.01, 0.001 and 0.0001 BTC. Anyone shows the payment to the gate
contract through the header relay. After 12 confirmations and a six-hour wait, the gate contract
issues a receipt, one NFT for the Bitcoin output.

A vault takes receipts of a class and issues units against them, one unit per satoshi, which wrap
into an ordinary ERC-20. Lethes of every size mint the same token. The pool lists that token like
any other, and an adapter shields it into a private note in one transaction. The first class issues
at most 30 lethes a day, which bounds what a false branch of Bitcoin headers could mint in a day.

```
  Bitcoin:   pay the lethe, exactly its size ................................. spend the lethe
                    |                                                              ^
                    v  shown through the header relay                              |  the proof
  Ethereum:  receipt NFT --> vault units --> txBTC --> private note                |  decrypts
                                                          |                        |  every share
                                                          v                        |
                                       redeem: burn a receipt, name a secret --> gate program
```

**Redeeming.** A holder, from a private note if they wish, turns units back into a receipt of that
size, burns it and names a commitment to a secret only they know, in one Ethereum transaction. Units
of a class are interchangeable, so any receipt of that size in the vault will do. The gate program
then proves three things: that an Ethereum state is finalized, following Ethereum's sync-committee
light client from a pinned checkpoint; that in this state the gate contract recorded the redemption
of this lethe; and that the prover knows the secret. That proof decrypts every maker's share. The
shares sum to the lethe's key, and the redeemer spends the Bitcoin output. Nobody else signs, and no
maker needs to be online.

**What a lethe rests on.**

| It rests on | In full |
|---|---|
| One honest maker | The key can be rebuilt ahead of a redemption only if every maker of that lethe kept its share. A party with a fraction f of the enlisted seats holds every drawn seat of a lethe with k drawn makers with probability about f^k. |
| Ethereum's finality | A lethe opens on what two thirds of a sync committee sign as final, following the committees from the class's pinned checkpoint. |
| The witness encryption | Praxis over BLS12-381, proved in the generic bilinear group and random-oracle models under Module-SIS, and one setup ceremony with one honest contributor. |
| The gate's proof | One proof system (SP1, wrapped in Groth16 over BLS12-381). A lethe has no second leg. |
| Bitcoin's signature | The Taproot key is public for the lethe's life (6.3). |

A lethe stacks fewer checks than a pool note, and it says so about itself: its statement carries a
version, which names what the lethe rests on, and a horizon, the date by which its holders are meant
to have moved to a stronger class.

**Following Ethereum.** The gate program hardcodes no date for a fork still to come. The fork a
block belongs to is part of what a sync committee signs, so its signatures settle it. A rescheduled
fork, or a later one that keeps what the program reads, strands no lethe. A fork that changes what
it reads, such as a new state tree, is announced long ahead: holders redeem first, and a new class
takes over.

**Classes.** Each class has its own ERC-1155 id in the vault and its own security setup. Every lethe
of a class is made by the same rule, so the txBTC of a class is one token. A stronger design is
added as a new class beside the old ones. One vault holds them all, and holders choose when to move.
The class after the first hardens the Bitcoin side against a quantum attacker: its lethes are PQSB
outputs [3], which are spent by a hash-based signature and show no public key while they rest (6.3).

### 6.3 PQSB: hash-based Bitcoin outputs for txBTC

A Taproot output always keeps a key-path spend against its output key [4], and that key is public
for the lock's whole life: an attacker who could compute discrete logarithms on secp256k1 would need
nothing else. Hardening that survives such a break needs an output where a script is the only
spending path.

Espresso Systems' Practical Quantum Safe Bitcoin (PQSB) [3] is such an output, and it works on
Bitcoin today with no soft fork. It is a P2WSH script that checks a hash-based one-time signature.
At rest the chain shows only a script hash, with no public key to attack. At spend, a forger must
out-search the signer before the transaction confirms, and the difficulty of that search is a
parameter chosen with the output.

This fits a lethe, which is funded once and spent once, and Tacit has built it. The script is cut
into one block per maker. Each maker witness-encrypts a seed that derives its block's one-time keys,
so one honest maker is still enough, with no joint key generation. A PQSB lethe has been made, spent
and carried through a reorganization on a Bitcoin Core test network. Script's size limits leave such
a lethe room for two or three makers, where a Taproot lethe takes any number. So the first txBTC
class uses Taproot, and the PQSB lethe is the class that follows it: the same vault, a new class id,
and a Bitcoin output that a break of secp256k1 does not open.

PQSB changes exactly one thing: it removes the public key from the Bitcoin output. It does not
change the witness encryption that holds the shares, which rests on pairings, or the light-client
proof that opens them. A lock is as strong as the weakest of its parts, so PQSB closes one curve
dependency of a lock and leaves the next one visible (section 13).

## 7. Atomic swaps across chains

A swap between ETH (or an ERC-20) and BTC (or a Tacit asset on Bitcoin) carries nothing across, so
it needs no bridge at all: each side locks on its own chain, and one secret opens both.

The Ethereum leg is the swap escrow. A pool spend pays the escrow and binds the terms into its
proof: an adaptor point T = t·G on secp256k1, a deadline, and the private notes that a claim or a
refund will create. The Bitcoin leg is a Taproot output whose key already contains T: the claimer
can sign for it only with their own key plus t, and the locker can take it back after a timelock.

```
  Ethereum   pool note --> escrow, locked to T ---- claim(t) ----> private note for the claimer
                                                       |
                                                 t is now public
                                                       v
  Bitcoin    output keyed to P_claimer + T ------- sign with d_claimer + t --> coins move
```

Whoever knows t claims the Ethereum leg, and the claim publishes t, which completes the key for the
Bitcoin leg. The escrow checks that the revealed number is exactly the discrete logarithm of T, so
the secret that opens one leg is the one secret that opens the other. If nobody claims before the
deadline, both sides take their funds back. The leg locked first always carries the longer timelock.

On Ethereum the swap starts from a private note and ends in one. The Bitcoin leg is an ordinary
output. An adaptor swap leaves no shared value on the two chains, where a classic hash-locked swap
shows the same hash on both. The escrow supports the hash-locked form too, for a swap that must not
rest on the curve on the Ethereum side.

## 8. Starfish and the Tide Pool

The V2 pool holds private value, and the bridge, locks and swaps move it. Starfish is where it
earns. The two are separate pools with separate designs. The V2 pool takes any asset, is fixed for
good and has no governance. Starfish is a rollup for four assets whose fees stay with its
holders, and it keeps a narrow governance role. Value moves between them through the Starfish
deposit router (4.7).

Starfish is a line of generations, named for the starfish's power to regenerate: a spend can carry
its value to a successor generation, so holders migrate privately, and nothing is left behind in a
contract someone must be trusted to wind down. No pool can be upgraded.

### 8.1 Starfish

Starfish is the second version of TacitBlocks, Tacit's rollup design: a rollup on Ethereum whose
every block is proven. Private spends are gathered into blocks, and each block is landed by the
seat whose turn it is.

- **Four assets, each a share pool:** ETH, TAC, DAI and wstETH. A note counts shares of its asset's
  pool. A deposit buys shares at the pool's rate.
- **Staying earns.** An exit sells shares at the pool's rate less 0.1%, and every spend pays a fee
  in shares. Both stay in the pool, so each exit and each spend raises the value of every note that
  remains. wstETH adds staking yield underneath.
- **Two verifier legs.** Every block must be accepted by a hash-based leg, checked through the
  stream verifier (4.5), and by an SP1 leg. A forged block needs both broken.
- **Seats.** Time runs in slots, and each slot one seat leads, drawn from the beacon chain's
  randomness. The protocol holds standing seats, so an epoch is never without a leader. A leader can
  delay blocks but never stop them: once its window passes, or a forced spend is overdue, anyone can
  land the next block. A seat is left only by its holder.
- **Forced inclusion and the exodus.** Anyone can post a spend to Ethereum directly, and blocks must
  serve that queue in order. If the chain stops serving it, anyone can freeze the chain, and every
  note leaves with no proof system at all.

Spends are proved on the user's device with a hash-based proof. Observers of the chain do not see
who paid whom or how much inside the pool. Deposits and exits at the pool's edge are public, and the
block builder sees the spends it includes.

Starfish has a narrow governance role, held by a multisig. It can set deposit caps, which bound
deposits only and never exits, schedule the drop of a verifier leg, replace once the TAC token the
chain pays in, and retire the chain to its successor. It cannot add a verifier, take funds or change
what a block may do.

### 8.2 The Tide Pool

The Tide Pool applies Starfish's design to liquidity. A Tide Pool's notes are shares of a liquidity
position in a public pair. Nothing in the design is specific to a pair: the first Tide Pool carries
TAC/ETH, SPX/ETH and PEPE/ETH, and further pairs follow the same pattern. A position in a public
market normally shows its owner. Here the position sits in the public market and keeps earning that
market's swap fees, while who holds how much of it is private. It earns twice: the pair's swap fees,
and the fees that the pool's own spends and exits leave behind.

## 9. Connecting private value to public DeFi

A private pool is only useful if value can reach it from where it is and leave to where it is
needed.

**Zaps.** A zap is a small contract with no owner that turns a public asset into a private position
in one transaction: staking ETH on the way in, swapping into the pool's asset, or building a
liquidity position and depositing it. It holds nothing between calls and chooses nothing, because
the deposit is the wallet's own, prepared in advance. Exit boxes do the reverse.

**Deposit boxes.** A box is an address that exists before any contract is deployed to it. Anything
can pay it with a plain transfer, which matters because many sources of funds can only send to an
address: an exchange withdrawal, another protocol's payout, a migration. A Starfish box is
completed into the pool by its owner's signature. A V2 pool box fixes its note in its own address,
so anyone completes it. A wallet finds its boxes from its seed alone.

Value moves across the whole system this way without surfacing an owner. Where it touches a public
market, the market sees a contract and an amount.

## 10. The economic base

**Value at work.** What each pool holds is public: anyone can read a contract's balance. Who holds
it is not. Privacy systems usually treat the value they hold as a cost, an anonymity set to be
subsidized. Starfish and the Tide Pool turn it around: the value that stays is the value that earns.
The V2 pool and the bridge add every other asset and the path to Bitcoin. On day one txBTC is held,
sent and swapped privately, and it earns when a Starfish generation carries it (section 13).

**Fees, and who gets them.**

| Where | Fee | Goes to |
|---|---|---|
| V2 pool, bridge | none of the protocol's own; a relayer's fee if the user names one | the relayer |
| Starfish | 0.1% on exits, a small fee on each spend | the pool, so the holders who remain |
| Starfish | a tip above the fee | whoever lands the block |
| Tide Pool | the same, plus the pairs' swap fees | the position's holders |
| txBTC | a deposit in TAC to ask for a lethe, a fee in TAC to reserve it | the deposit and half the fee to the lethe's makers; half the fee burned |

No line in this table is a fee to an owner. Each pays whoever does the work or holds the pool.

**The network.** One stake does two jobs.

```
                          +--> turns to land Starfish blocks ---> tips
  a seat: staked TAC -----+
                          +--> the draw for txBTC's makers -----> pay for each lethe, in TAC
```

Every other role needs no seat and no permission:

| Role | Who can do it | What pays for it |
|---|---|---|
| Relay a spend | anyone | the fee the user names |
| Prove and publish a batch (pool or bridge) | anyone with a server | relayer fees; at launch Tacit runs one |
| Prove the bridge's statements | anyone with a server | at launch Tacit runs the provers |
| Feed the header relay | anyone | gas only; at launch Tacit runs feeders |

None of these roles holds a privilege. A proof is accepted from whoever brings it, so a user who
will not wait for someone else can do the work themselves.

**Where the value goes.** Use of the layer pays those who hold it up. Holders earn the fees that
Starfish and the Tide Pool keep. Seat holders earn tips and are paid for each lethe they make. TAC
is the stake behind every seat and the unit that pay is in, and half of each reservation fee is
burned. The base chains gain as well: Bitcoin's miners are paid for every lock and every Tacit
transfer, and Ethereum is paid in gas for every proof it settles and gains Bitcoin's value as
private liquidity.

**TAC.** TAC was issued once on Bitcoin as a Tacit asset, with a fixed supply of 21,000,000 and no
mint authority. On Ethereum it is an ERC-20 that can be minted only from TAC proven to have left
Bitcoin [1]. It is one asset native to both chains, and confidential on both: amounts are hidden on
Bitcoin, and on Ethereum it can be held as private notes, so a stake need not expose the rest of
its holder's balance.

Where two chains cannot fully verify each other, cryptography alone cannot close the gap, and an
incentive has to secure what is left. TAC is the stake for that. In the first txBTC class it admits
makers, pays them, and is burned in part; nothing is forfeited. A later class puts the stake itself
behind a maker's conduct: TAC forfeited on a proof of a kept share, on either chain.

## 11. Security model

### 11.1 What two proofs do

The proof system is the most intricate part of a shielded pool, and V2 never rests on one alone. In
the pool, the bridge and Starfish, every statement is proved twice, by two proof systems of
different families, and the verifier requires both.

- **Different mathematics.** One leg rests on pairings and a setup ceremony. The other rests on hash
  functions alone, which are not among the problems a quantum computer is known to break. An advance
  against one family leaves the other standing.
- **Different code.** The legs are separate provers and separate verifiers. In the bridge, two
  zkVMs run the same program: SP1 on RISC-V and Ziren on MIPS, each ending in a different proof
  system. A bug in one implementation forges nothing by itself.
- **Different setup.** A fault in a ceremony touches the pairing leg only. The hash leg has none.

What the two legs share is the statement they prove: the spend relation, the bridge program, and
Poseidon2 for notes and nullifiers. That part is kept small and fixed so that review can concentrate
on it, and the alpha runs in the open with real funds before it is called beta (section 12). Nothing
is patched in place: a better statement arrives the way every Tacit upgrade does, as a next
generation that holders move into.

### 11.2 Proof systems and setup

- **Spend circuit:** Groth16 over BLS12-381, with a sealed phase-2 ceremony. One honest contributor
  suffices.
- **SP1 wrap circuit**, used by the bridge's pairing leg and by txBTC's lethes: Groth16 over
  BLS12-381, with its own sealed phase-2 ceremony. One honest contributor suffices.
- **The garnish:** the hash-based proof of every spend, made on the device. No setup.
- **Ziren and the stream verifier:** slow-mode batches, the bridge's hash leg, and Starfish's
  hash-based leg. No setup.
- **Light clients inside proofs:** Bitcoin's proof of work and block rules for the bridge;
  Ethereum's sync-committee finality for Taxis gates.
- **The file check:** a zkVM proof that a maker's share file is well formed.

The V2 pool, the bridge and txBTC's lethes use no BN254. Starfish keeps an SP1 leg over BN254 beside
its hash-based leg.

### 11.3 What each part rests on

| Part | Rests on | Hash-based, no curve |
|---|---|---|
| Fast-mode spends | BLS12-381 pairings AND the garnish | the garnish is |
| Slow-mode spends | BLS12-381 pairings AND the garnish, checked inside a hash-based batch proof | the garnish and the batch proof are |
| Any spend after the switch (4.6) | the garnish; a batched spend also the batch proof | yes |
| Notes and nullifiers | Poseidon2 | yes |
| Note delivery | ML-KEM-768 AND secp256k1 ECDH (both must break) | one of the two |
| Bridge proofs | Bitcoin's block rules; an SP1 proof under BLS12-381 Groth16 AND a hash-based Ziren proof (that proof alone after the bridge's switch) | one leg is |
| The header relay | Bitcoin's proof of work, one honest feeder, and the wait each reader applies | yes |
| Tacit asset amounts and supply | Pedersen commitments and Bulletproofs+ (discrete logarithms) | a later protocol version |
| Starfish blocks | a hash-based proof AND an SP1 proof | one leg is |
| The swap escrow | secp256k1 (adaptor form), or a hash lock | the hash-locked form is |
| A txBTC lethe | one honest maker; Ethereum's sync committees; Praxis and its ceremony; one SP1 proof under Groth16; Bitcoin's signature (6.2) | no; class by class (6.3, 13) |
| Ethereum accounts | secp256k1 ECDSA | waits on Ethereum |

### 11.4 Base-chain dependencies

Four things sit outside the design, and it meets each as it arrives:

- **Ethereum's curve precompiles.** The switch (4.6) keeps the pool and the bridge live if they
  change.
- **What Ethereum's light client reads.** A fork that changes it starts a new txBTC class (6.2).
- **Ethereum account signatures.** The answer is account abstraction with post-quantum signatures.
- **Bitcoin output types.** Until Bitcoin offers a post-quantum signature, the Bitcoin side is
  hardened class by class (6.3).

## 12. Status

The first V2 release is the alpha: the pool, the bridge and txBTC. Its code is complete and under
independent review by two teams, JadeWard and ShredSec. It launches as a public production alpha: on
mainnet, with real funds and in the open, so that anyone can watch it work before it is called beta.
Every part of it is immutable once deployed, so the contracts that open as the alpha are the
contracts that run in production. Alpha and beta name how long the system has been observed, not
different code.

The alpha deploys before Ethereum's Glamsterdam fork, scheduled for 26 January 2027, and is built to
run on both sides of it: the pool's spends and deposits and the bridge's proof steps have been
measured under Glamsterdam's gas rules, and each fits in one transaction.

| | Part |
|---|---|
| **Live on mainnet** | Starfish (beta), reviewed by JadeWard before it was deployed [5], with its seats, zaps and deposit boxes; the Tide Pool; Tacit V1, including the two-way bridge and TAC on both chains [1]; Taxis locks, demonstrated on Bitcoin |
| **The alpha: complete, under independent review, deploying next** | The V2 pool with both modes, the garnish and the switch; the stream verifier and the batch programs; deposit boxes, the swap-and-shield router, the swap escrow and the Starfish deposit router; the header relay and the bridge with its two-leg verifier and its switch; txBTC's first class (the seat draw, the file check, the gate and its program, the receipts, the vault, the token with its on-chain art, and the pool adapter) |
| **Next** | A batch prover for ordinary hardware; a PQSB class of txBTC; txBTC and Bitcoin assets in a Starfish generation |

## 13. What comes next

Each part of V2 is built to be replaced without disturbing the rest.

**Cryptography.**

- **Witness encryption without pairings.** A practical lattice-based or hash-based witness
  encryption would remove the last curve from a lock's opening condition. It arrives as a new class.
- **PQSB lethes** for txBTC, then whatever post-quantum output type Bitcoin adopts. Each is a new
  txBTC class.
- **Hash-based commitments for Tacit assets**, adopted as a protocol version.
- **Lighter hash-based proofs.** The stream's cost falls with every improvement in proof size, and a
  batch prover that fits an ordinary machine widens who settles batches.

**Programs and assets.**

- **More reflected programs.** A statement can name any Ethereum contract. Lending against a
  Bitcoin lock, conditional payments and escrow without an arbiter are new statements over the same
  lock (6.1).
- **Locks that hold assets.** A lock governs any Tacit asset on Bitcoin the way txBTC's lethes
  govern sats: dollars, TAC or a bridged ERC-20, released by a proof of a fact on either chain.
- **Assets issued on Bitcoin, in the pool.** Each joins through an adapter of its own, as txBTC
  does.

**Economics.**

- **More assets that earn.** Later Starfish generations carry txBTC, Tacit assets and other
  positions, each as a share pool.
- **Stake that answers for conduct.** A class in which a maker's TAC is forfeited on a proof of a
  kept share.

Tacit asks nothing of either chain. Bitcoin stays a ledger of coins and keys, and Ethereum stays a
shared computer. The layer between them is made of proofs, and it gives each chain what it lacks:
Bitcoin's coins obey programs, Ethereum's programs reach Bitcoin's coins and assets, and the value
that moves between them names no owner. Each part is fixed when it is deployed and succeeded by a
next generation, so the layer follows cryptography as it improves and never asks a holder to trust
an upgrade of the pool, the bridge or a txBTC class.

## 14. Glossary and references

- **Arm**: a contract that a pool payout can run, with instructions bound in the spend's proof.
- **Batcher**: anyone who proves the garnishes of many spends in one batch and publishes the proof.
- **Box**: an address derived in advance that anything can pay, later completed into a pool.
- **Class**: one generation of txBTC, fixed at deployment, with its own ERC-1155 id in the vault.
- **Fast / slow mode**: the garnish checked on chain in the spend's transaction / checked under one
  batched proof for up to 256 spends.
- **Garnish**: a second, hash-based proof that a verifier requires beside the main one.
- **Gate**: the program whose proof opens a lock; for txBTC, also the contract that records
  redemptions.
- **Generation**: a pool fixed at deployment; upgrades arrive as the next one.
- **Header relay**: a contract that follows Bitcoin's header chain by Bitcoin's own rules.
- **Leg**: one of the two proofs a verifier requires of the same statement.
- **Lethe**: a lock with a forgotten key: the key was made as shares by several makers, and each
  destroyed its share. Every txBTC lock is a lethe. Named for the river of forgetting.
- **Maker**: whoever makes one share of a lethe's key, encrypts it to the lock's statement and
  destroys it. For txBTC, a seat holder drawn for that lethe.
- **Note / nullifier**: a private holding in a pool / the value that marks a note as spent.
- **PQSB**: a P2WSH output whose spend carries a hash-based one-time signature [3]; the Bitcoin
  output of the txBTC class after the first.
- **Receipt**: the NFT a txBTC gate issues for one lethe; the vault turns receipts into units.
- **Reflected program**: an Ethereum contract whose finalized state is the rule of a Bitcoin lock.
- **Reflection**: one chain's record, checked inside a proof by that chain's own rules, and acted on
  by the other side.
- **Seat**: TAC staked in the seats contract; it gives turns to land blocks and enters the draw for
  makers.
- **Stream verifier**: a contract that checks a hash-based proof over a series of transactions,
  with no curve and no ceremony.
- **Switch**: the permissionless step that retires a pairing leg once Ethereum can no longer run it.
- **Tacit asset**: a confidential token in the Tacit protocol on Bitcoin.
- **TacitBlocks**: Tacit's rollup design. Starfish is its second version.
- **Taxis lock**: a Bitcoin output whose key is witness-encrypted to a statement.
- **Zap**: an ownerless contract that turns a public asset into a private position in one
  transaction.

1. *Tacit: Confidential Assets and DeFi on Bitcoin, Bridged by Zero-Knowledge Reflection*,
   whitepaper v1. https://tacit.finance/tacit-v1. The confidential asset layer, the two-way bridge
   and the TAC round trip that V2 builds on.
2. David Tse, Nikhil Vanjani, Psi Vesely, *Praxis: Practical Witness Encryption for NP*, IACR ePrint
   2026/2971. https://eprint.iacr.org/2026/2971. The witness-encryption scheme behind Taxis locks.
3. Espresso Systems, *Practical Quantum Safe Bitcoin*. https://github.com/EspressoSystems/PQSB.
4. BIP-341, Taproot. https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki.
5. JadeWard, *Tacit Starfish Beta: Pre-Deploy Review*.
   https://github.com/z0r0z/starfish-beta/tree/main/review/jadeward.
