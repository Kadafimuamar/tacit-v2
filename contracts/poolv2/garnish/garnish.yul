// Garnish v2 (FRI32G23): DualMode checks a spend's packet with it, beside the BLS proof in fast mode and alone once fast mode is off. The
// calldata is the eight public words followed by the packet; the program returns the word 1 or reverts with a reject code (one 32-byte
// word). It reads no storage and calls only the SHA-256 and modexp precompiles. Each of those calls must succeed and return exactly 32
// bytes: a call to an address without code succeeds and returns nothing, and the program then rejects (3 or 4) and does not read what
// memory held before the call as the answer.
//
// The template is garnish/verify.yul. garnish/render.py makes from it the program that solc compiles to the pinned runtime (smoke/garnish.bin);
// the comments describe that program. The render changes the template as follows:
//  1. Every upper-case word in the code is a placeholder that becomes its number: the field modulus, the primitive roots of unity of order 8192
//     and 2^18 and the inverse of the second, the inverses of 8192, 7 and of the primitive eighth root of unity, one half, the root of the fixed
//     table, the query count (32), the words of a query block (48) and the four diagonal constants of the width-4 internal layer.
//  2. Digest width: trim keeps 28 bytes of a Keccak-256 hash (the template's mask keeps 12), and the sibling steps in the path code are 28, 56
//     and 84 bytes (the template's are 12, 24 and 36).
//  3. Grind: after the tail, the nonce word 83 must be below 2^64 (reject 5) and the state after absorbing it with tag 13 must have 23 leading
//     zero bits (reject 13); that state seeds the query indices. The template has no nonce word: its query indices are seeded by the state after
//     the tail, and its query data starts at word 83 where the program's starts at word 84.
// The numbers in the comments are those of the defaults of render.py: 32 queries, 28-byte digests, 23 grind bits.
//
// Calldata words: 0 to 7 the public words; 8, 9 and 10 the roots of the witness, permutation and quotient trees; 11 to 41 the openings of the 31
// committed columns at z; 42 to 46 the openings of the wires a, b, c, d and of the permutation product at z times the trace generator; 47 to
// 49 the roots of the three FRI layers; 50 to 82 the 33 tail coefficients; 83 the grind nonce; from 84 the 32 query blocks of 48 words (19
// fixed, 5 witness, 1 permutation and 6 quotient leaf values, then the leaves of the three FRI layers without the queried slot: 7, 7 and 3
// values). The Merkle siblings follow the last block, 28 bytes each, in the order the openings consume them (an opening that reaches a cached
// node carries no siblings above it); the calldata ends with the last one.
// Trees: Keccak-256 truncated to 28 bytes. The fixed, witness, permutation and quotient trees have 2^18 leaves; the FRI layers have 2^15, 2^12
// and 2^10 leaves of 8, 8 and 4 values.
// Transcript: a SHA-256 chain, each step hashing the state, the data and one tag byte: 1 the statement (fixed-table root, query count, public
// words), 2 to 4 the witness, permutation and quotient roots, 5 the 36 openings, 6 to 8 the FRI roots, 9 the tail, 13 the nonce. Tags 10 and
// 11 give the two permutation challenges and tag 12 the query indices.
// Reject codes: 1 packet length, 2 inverse of zero, 3 modexp failure, 4 SHA-256 failure, 5 non-canonical word or nonce, 6 z in the trace
// domain, 7 quotient identity, 8 Merkle root, 10 tail, 11 cached node mismatch, 12 zero node, 13 grind. Code 9 is not used.
// Memory: 0x300 leaf columns of the current query; 0x1000 lane accumulators; 0x1200 fold buffer; 0x1400 fold challenges; 0x1800 sibling cursor;
// 0x1900 and 0x1920 weighted openings; 0x1940 query seed; 0x2000 weights; 0x3000 to 0x10fff node caches; 0x12000 query records.
{
 // Reverts with the reject code as one 32-byte word. Reject code 1 is the same word as the success answer; the two differ in how the call
 // ends (a revert here, a return on success). DualMode._garnish takes an answer only when the call succeeded, returned exactly 32 bytes
 // and the word is 1 (the test reference Fast does the same), so a revert that carries the word 1 is a refusal there. A caller must test
 // the call's success flag, never the returned word alone.
 function reject(c){mstore(0,c) revert(0,32)}
 // Arithmetic in the BLS12-381 scalar field. Operands are canonical; minus is exact for any subtrahend up to the modulus.
 function plus(x,y)->z{z:=addmod(x,y,52435875175126190479447740508185965837690552500527637822603658699938581184513)}
 function minus(x,y)->z{z:=addmod(x,sub(52435875175126190479447740508185965837690552500527637822603658699938581184513,y),52435875175126190479447740508185965837690552500527637822603658699938581184513)}
 function times(x,y)->z{z:=mulmod(x,y,52435875175126190479447740508185965837690552500527637822603658699938581184513)}
 // x to the fifth power, the Poseidon2 S-box.
 function fifth(x)->y{let t:=times(x,x) y:=times(times(t,t),x)}
 // x to the power n by square and multiply.
 function power(x,n)->y{
  y:=1
  for {} n {n:=shr(1,n)} {if and(n,1){y:=times(x,y)} x:=times(x,x)}
 }
 // Inverse of a nonzero x as x to the modulus minus two through the modexp precompile; rejects 2 for zero and 3 if the call fails or does
 // not return 32 bytes.
 function inv(x)->y{
  if iszero(x){reject(2)}
  mstore(0,32) mstore(32,32) mstore(64,32) mstore(96,x) mstore(128,sub(52435875175126190479447740508185965837690552500527637822603658699938581184513,2)) mstore(160,52435875175126190479447740508185965837690552500527637822603658699938581184513)
  if iszero(staticcall(gas(),5,0,192,0,32)){reject(3)}
  if iszero(eq(returndatasize(),32)){reject(3)}
  y:=mload(0)
 }
 // SHA-256 (precompile 2) of the first len bytes of memory as one word; rejects 4 if the call fails or does not return 32 bytes.
 function sha(len)->s{
  if iszero(staticcall(gas(),2,0,len,0,32)){reject(4)}
  if iszero(eq(returndatasize(),32)){reject(4)}
  s:=mload(0)
 }
 // SHA-256 of the n bytes at memory zero followed by one domain-tag byte.
 function tagged(n,tag)->s{mstore8(n,tag) s:=sha(add(n,1))}
 // Transcript step: SHA-256 of the state h, the n calldata words starting at word i, and the tag byte.
 function absorb(h,i,n,tag)->s{mstore(0,h) calldatacopy(32,shl(5,i),shl(5,n)) s:=tagged(shl(5,add(1,n)),tag)}
 // SHA-256 of the state h, the word x and the tag byte t; gives the permutation challenges and the query indices.
 function digest(h,x,t)->s{mstore(0,h) mstore(32,x) s:=tagged(64,t)}
 // Calldata word i. ev(i) is the opening of committed column i at z, and nxt(j) the opening of wire j (4 is the permutation product) at z
 // times the trace generator.
 function cd(i)->v{v:=calldataload(shl(5,i))}
 function ev(i)->v{v:=cd(add(11,i))}
 function nxt(j)->v{v:=cd(add(42,j))}
 // Rejects 5 unless the n calldata words from word i are all below the modulus. The sizes 1, 3, 5 and 7 are unrolled; other sizes loop
 // four words at a time, then one at a time.
 function field(i,n){
  if eq(n,1){if iszero(lt(cd(add(i,0)),52435875175126190479447740508185965837690552500527637822603658699938581184513)){reject(5)} leave}
  if eq(n,3){if iszero(and(and(lt(cd(add(i,0)),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,1)),52435875175126190479447740508185965837690552500527637822603658699938581184513)),lt(cd(add(i,2)),52435875175126190479447740508185965837690552500527637822603658699938581184513))){reject(5)} leave}
  if eq(n,5){if iszero(and(and(and(lt(cd(add(i,0)),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,1)),52435875175126190479447740508185965837690552500527637822603658699938581184513)),and(lt(cd(add(i,2)),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,3)),52435875175126190479447740508185965837690552500527637822603658699938581184513))),lt(cd(add(i,4)),52435875175126190479447740508185965837690552500527637822603658699938581184513))){reject(5)} leave}
  if eq(n,7){if iszero(and(and(and(lt(cd(add(i,0)),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,1)),52435875175126190479447740508185965837690552500527637822603658699938581184513)),and(lt(cd(add(i,2)),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,3)),52435875175126190479447740508185965837690552500527637822603658699938581184513))),and(and(lt(cd(add(i,4)),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,5)),52435875175126190479447740508185965837690552500527637822603658699938581184513)),lt(cd(add(i,6)),52435875175126190479447740508185965837690552500527637822603658699938581184513)))){reject(5)} leave}

  for {} gt(n,3) {n:=sub(n,4) i:=add(i,4)} {if iszero(and(and(lt(cd(i),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,1)),52435875175126190479447740508185965837690552500527637822603658699938581184513)),and(lt(cd(add(i,2)),52435875175126190479447740508185965837690552500527637822603658699938581184513),lt(cd(add(i,3)),52435875175126190479447740508185965837690552500527637822603658699938581184513)))){reject(5)}}
  for {} n {n:=sub(n,1) i:=add(i,1)} {if iszero(lt(cd(i),52435875175126190479447740508185965837690552500527637822603658699938581184513)){reject(5)}}
 }
 // Returns the public-input polynomial at z (the sum of public word i times the Lagrange basis of row i over the eight public rows),
 // the Lagrange basis of row zero at z, and z to the 8192 minus one. Rejects 6 when z is a point of the trace domain.
 function publicEval(z)->pi,l0,v{
  v:=minus(power(z,8192),1)
  if iszero(v){reject(6)}
  let c:=times(v,52429474311457351833148979797674712668032631290505600757439766651757436338177)
  let x:=1
  for {let i:=0} lt(i,8) {i:=add(i,1)}{
   let l:=times(times(c,x),inv(minus(z,x)))
   if iszero(i){l0:=l}
   pi:=plus(pi,times(cd(i),l)) x:=times(x,32731401973776920074999878620293785439674386180695720638377027142500196583783)
  }
 }
 // Adds the selector in column sel times (val minus wire j of the next row) to lane accumulator j, held at 0x1000 plus 32 j.
 function lane(j,val,sel){
  let loc:=add(0x1000,shl(5,j))
  mstore(loc,plus(mload(loc),times(ev(sel),minus(val,nxt(j)))))
 }
 // Poseidon2 round relation of one row type: k is 0 for the initial linear layer, 1 for a full round and 2 for a partial round; wide is 0
 // for the width-3 permutation and 1 for the width-4 one. Each lane receives the selector times (state after the round minus the next row).
 function pose(k,wide){
  let sel:=add(5,add(k,mul(3,wide)))
  let a:=ev(19) let b:=ev(20) let c:=ev(21) let d:=ev(22)
  if k{a:=fifth(plus(a,ev(11)))}
  if eq(k,1){b:=fifth(plus(b,ev(12))) c:=fifth(plus(c,ev(13))) d:=fifth(plus(d,ev(14)))}
  switch wide
  case 0{
   let t:=plus(plus(a,b),c)
   lane(0,plus(a,t),sel) lane(1,plus(b,t),sel)
   if eq(k,2){c:=plus(c,c)}
   lane(2,plus(c,t),sel)
  }
  default{
   switch k
   case 2{
    let t:=plus(plus(a,b),plus(c,d))
    lane(0,plus(t,times(0x07564ad691bf01c8601d68757a561d224f00f313ada673ab83e6255fb4fd5b3d,a)),sel) lane(1,plus(t,times(0x6184e3be38549f7c0850cd069b32f6decbfde312dd4b8c18349b1b3776a6eaa4,b)),sel)
    lane(2,plus(t,times(0x419289088178ad742be6f78425c0156b6546a18fd338f0169937dea46cfb64d2,c)),sel) lane(3,plus(t,times(0x3244cdec173b71a4659e2529b499362dac10cb2fd17562860c8bb9d0fd45b787,d)),sel)
   }
   default{
    let r:=plus(plus(b,b),plus(c,d)) let l:=plus(plus(d,d),plus(a,b))
    let m:=plus(times(4,plus(c,d)),l) let n:=plus(times(4,plus(a,b)),r)
    lane(0,plus(l,n),sel) lane(1,n,sel) lane(2,plus(r,m),sel) lane(3,m,sel)
   }
  }
 }
 // Arithmetic gate (qM a b + qL a + qR b + qO c + qC minus the public polynomial, columns 0 to 4) combined with the four Poseidon2 lane
 // accumulators in powers of the challenge a.
 function gate(pi,a)->s{
  s:=minus(ev(4),pi)
  s:=plus(s,times(ev(0),times(ev(19),ev(20))))
  for {let i:=0} lt(i,3) {i:=add(i,1)}{
   s:=plus(s,times(ev(add(i,1)),ev(add(i,19))))
   pose(i,0) pose(i,1)
  }
  for {let i:=4} i {}{i:=sub(i,1) s:=plus(times(s,a),mload(add(0x1000,shl(5,i))))}
 }
 // Copy-constraint transition at z: the product column times the wire terms labelled z times 7^i, minus the product column at the next row
 // times the wire terms labelled by the permutation columns 15 to 18, with challenges b and g.
 function permutation(z,b,g)->r{
  let u:=ev(24) let v:=nxt(4)
  for {let i:=0} lt(i,4) {i:=add(i,1)}{
   let f:=plus(g,ev(add(19,i)))
   u:=times(u,plus(f,times(b,z))) v:=times(v,plus(f,times(b,ev(add(15,i)))))
   z:=times(z,7)
  }
  r:=minus(u,v)
 }
 // Quotient identity at z: a^2 times the gate relation plus a times the permutation transition plus the row-zero term, equal to the
 // quotient (reassembled from its six chunks) times (z to the 8192 minus one). Rejects 7.
 function relation(z,b,g,a){
  let pi,l0,v:=publicEval(z)
  let u:=plus(times(a,gate(pi,a)),permutation(z,b,g))
  u:=plus(times(a,u),times(l0,minus(ev(24),1)))
  let q:=0
  for {let i:=31} gt(i,25) {}{i:=sub(i,1) q:=plus(times(q,plus(v,1)),ev(i))}
  if iszero(eq(u,times(q,v))){reject(7)}
 }
 // Truncates a Keccak-256 hash to the 28-byte (224-bit) Merkle digest by zeroing its low 4 bytes (the template zeroes 20).
 function trim(h)->v{v:=and(h,not(0xffffffff))}
 // Opens one Merkle leaf of n words under the root rt. At depth 18 the words are read from calldata at word pos and must be canonical; at
 // smaller depths they come from the fold buffer at 0x1200. The leaf hash is climbed depth levels with the siblings at the path cursor
 // (memory 0x1800) and must equal rt (reject 8). The seven levels below the root use a node cache per tree: a cached node must equal the
 // recomputed one (reject 11) and ends the climb, so the packet holds no sibling for that level or any above it; otherwise the node and its
 // sibling are stored (a zero node or sibling is reject 12).
 function open(pos,n,idx,depth,rt){
  if eq(depth,18){field(pos,n) calldatacopy(0,shl(5,pos),shl(5,n))}
  if lt(depth,18){mcopy(0,0x1200,shl(5,n))}
  let h:=trim(keccak256(0,shl(5,n)))
  let path:=mload(0x1800)
  let key:=or(shl(depth,1),idx)
  let base:=0x3000
  // One node cache per tree (seven trees), selected by leaf width and depth.
  switch depth
  case 18 {
    switch n
    case 19 {base:=0x3000}
    case 5 {base:=0x5000}
    case 1 {base:=0x7000}
    default {base:=0x9000}
  }
  case 15 {base:=0xb000}
  case 12 {base:=0xd000}
  default {base:=0xf000}
  
  // The levels nearest the leaf are unrolled: three always, then two more above depth 10, three more above depth 12 and three more above
  // depth 15 (11, 8, 5 and 3 levels at depths 18, 15, 12 and 10). Each level takes one sibling digest, 28 bytes (12 in the template); the
  // loop below climbs the remaining seven levels through the cache.
   {let slot:=shl(5,and(shr(0,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,0)))) h:=trim(keccak256(0,64))}
   {let slot:=shl(5,and(shr(1,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,28)))) h:=trim(keccak256(0,64))}
   {let slot:=shl(5,and(shr(2,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,56)))) h:=trim(keccak256(0,64))}
   key:=shr(3,key) path:=add(path,84)
  if gt(depth,10){
   {let slot:=shl(5,and(shr(0,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,0)))) h:=trim(keccak256(0,64))}
   {let slot:=shl(5,and(shr(1,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,28)))) h:=trim(keccak256(0,64))}
   key:=shr(2,key) path:=add(path,56)
  }
  if gt(depth,12){
   {let slot:=shl(5,and(shr(0,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,0)))) h:=trim(keccak256(0,64))}
   {let slot:=shl(5,and(shr(1,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,28)))) h:=trim(keccak256(0,64))}
   {let slot:=shl(5,and(shr(2,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,56)))) h:=trim(keccak256(0,64))}
   key:=shr(3,key) path:=add(path,84)
  }
  if gt(depth,15){
   {let slot:=shl(5,and(shr(0,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,0)))) h:=trim(keccak256(0,64))}
   {let slot:=shl(5,and(shr(1,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,28)))) h:=trim(keccak256(0,64))}
   {let slot:=shl(5,and(shr(2,key),1)) mstore(slot,h) mstore(xor(32,slot),trim(calldataload(add(path,56)))) h:=trim(keccak256(0,64))}
   key:=shr(3,key) path:=add(path,84)
  }
  for {} gt(key,1) {key:=shr(1,key)}{
   let slot:=shl(5,and(key,1))
   let sibling:=trim(calldataload(path))
   {
    let loc:=add(base,shl(5,key))
    let old:=mload(loc)
    if old{
     if iszero(eq(old,h)){reject(11)}
     mstore(0x1800,path)
     leave
    }
    if or(iszero(h),iszero(sibling)){reject(12)}
    mstore(loc,h) mstore(add(base,shl(5,xor(key,1))),sibling)
   }
   mstore(slot,h) mstore(xor(32,slot),sibling) h:=trim(keccak256(0,64))
   path:=add(path,28)
  }
  mstore(0x1800,path)
  if iszero(eq(h,rt)){reject(8)}
 }
 // base to the power exponent modulo the field prime through the modexp precompile (address 5); rejects 3 on failure.
 function rootPower(base,exponent)->v{
  mstore(0,32) mstore(32,32) mstore(64,32)
  mstore(96,base) mstore(128,exponent) mstore(160,52435875175126190479447740508185965837690552500527637822603658699938581184513)
  if iszero(staticcall(gas(),5,0,192,0,32)){reject(3)}
  if iszero(eq(returndatasize(),32)){reject(3)}
  v:=mload(0)
 }
 // Query point 7 times the 2^18-th root of unity to the power i, and its inverse.
 function point(i)->x{x:=times(7,rootPower(20439484849038267462774237595151440867617792718791690563928621375157525968123,i))}
 function recip(i)->x{x:=times(14981678621464625851270783002338847382197300714436467949315331057125308909861,rootPower(8012864205405530136335554100414544723366478244354019730357473889026796229075,i))}
 // x to the 8th power and to the 256th power by repeated squaring.
 function pow8(x)->y{y:=x  y:=times(y,y) y:=times(y,y) y:=times(y,y) }
 function pow256(x)->y{y:=x  y:=times(y,y) y:=times(y,y) y:=times(y,y) y:=times(y,y) y:=times(y,y) y:=times(y,y) y:=times(y,y) y:=times(y,y) }
 // Stores the 67 powers of the batching challenge rho at 0x2000 plus 32 j. Weights 0 to 30 batch the 31 columns opened at z, weight 31 scales
 // the (x minus z) term of the combined opening, and weights 62 to 66 batch the five columns opened at z times the trace generator.
 function weights(rho){
  let a:=1
  for {let j:=0} lt(j,67) {j:=add(j,1)} {mstore(add(0x2000,shl(5,j)),a) a:=times(a,rho)}
 }
 function wt(j)->v{v:=mload(add(0x2000,shl(5,j)))}
 // Before the queries: stores the weighted openings at z (0x1900) and at z times the trace generator (0x1920). For each query it stores a
 // record at 0x12000 plus 128 j: the index (the low 18 bits of the digest of the seed, j and tag 12), the point, the product (x minus z)
 // (x minus z times the generator) and, after one shared inversion, the inverse of that product at offset 96.
 function prepareBatch(z){
  let value:=0
  for {let i:=0} lt(i,31) {i:=add(i,1)}{value:=plus(value,times(ev(i),wt(i)))}
  mstore(0x1900,value)
  value:=0
  for {let i:=0} lt(i,5) {i:=add(i,1)}{value:=plus(value,times(nxt(i),wt(add(i,62))))}
  mstore(0x1920,value)
  let acc:=1
  for {let j:=0} lt(j,32) {j:=add(j,1)}{
    let loc:=add(0x12000,mul(j,128))
    let idx:=and(digest(mload(0x1940),j,12),262143)
    let x:=point(idx)
    mstore(loc,idx) mstore(add(loc,32),x)
    let product:=times(minus(x,z),minus(x,times(z,32731401973776920074999878620293785439674386180695720638377027142500196583783)))
    mstore(add(loc,64),product)
    mstore(add(loc,96),acc)
    acc:=times(acc,product)
  }
  acc:=inv(acc)
  for {let j:=32} j {}{
    j:=sub(j,1)
    let loc:=add(0x12000,mul(j,128))
    mstore(add(loc,96),times(acc,mload(add(loc,96))))
    acc:=times(acc,mload(add(loc,64)))
  }
 }
 // Combined opening at the query point x: the weighted sum h of the 31 leaf columns (memory 0x300 and up, weights at 0x2000), plus weight 31
 // times (h minus its value at z) over (x minus z), plus the five-column sum minus its value at the shifted point over (x minus the shifted
 // point). inverse is one over the product of both denominators.
 function batch(x,z,inverse)->h{
  let v:=0
  h:=plus(h,times(mload(768),mload(8192)))
  h:=plus(h,times(mload(800),mload(8224)))
  h:=plus(h,times(mload(832),mload(8256)))
  h:=plus(h,times(mload(864),mload(8288)))
  h:=plus(h,times(mload(896),mload(8320)))
  h:=plus(h,times(mload(928),mload(8352)))
  h:=plus(h,times(mload(960),mload(8384)))
  h:=plus(h,times(mload(992),mload(8416)))
  h:=plus(h,times(mload(1024),mload(8448)))
  h:=plus(h,times(mload(1056),mload(8480)))
  h:=plus(h,times(mload(1088),mload(8512)))
  h:=plus(h,times(mload(1120),mload(8544)))
  h:=plus(h,times(mload(1152),mload(8576)))
  h:=plus(h,times(mload(1184),mload(8608)))
  h:=plus(h,times(mload(1216),mload(8640)))
  h:=plus(h,times(mload(1248),mload(8672)))
  h:=plus(h,times(mload(1280),mload(8704)))
  h:=plus(h,times(mload(1312),mload(8736)))
  h:=plus(h,times(mload(1344),mload(8768)))
  h:=plus(h,times(mload(1376),mload(8800)))
  h:=plus(h,times(mload(1408),mload(8832)))
  h:=plus(h,times(mload(1440),mload(8864)))
  h:=plus(h,times(mload(1472),mload(8896)))
  h:=plus(h,times(mload(1504),mload(8928)))
  h:=plus(h,times(mload(1536),mload(8960)))
  h:=plus(h,times(mload(1568),mload(8992)))
  h:=plus(h,times(mload(1600),mload(9024)))
  h:=plus(h,times(mload(1632),mload(9056)))
  h:=plus(h,times(mload(1664),mload(9088)))
  h:=plus(h,times(mload(1696),mload(9120)))
  h:=plus(h,times(mload(1728),mload(9152)))
  v:=plus(v,times(mload(1376),mload(10176)))
  v:=plus(v,times(mload(1408),mload(10208)))
  v:=plus(v,times(mload(1440),mload(10240)))
  v:=plus(v,times(mload(1472),mload(10272)))
  v:=plus(v,times(mload(1536),mload(10304)))
  let u:=times(wt(31),minus(h,mload(0x1900)))
  v:=minus(v,mload(0x1920))
  h:=plus(h,times(plus(times(u,minus(x,times(z,32731401973776920074999878620293785439674386180695720638377027142500196583783))),times(v,minus(x,z))),inverse))
 }
 // One FRI fold round. The leaf values at pos (all but the queried slot, which takes the value carried from the previous layer) are opened
 // against the root of word 47 plus round and folded by the round challenge into the next layer's value: three binary folds for width 8,
 // two for width 4, each with a factor one half. The other literal factors are powers of the primitive eighth root of unity that place each
 // slot of the leaf.
 function fold(pos,idx,x,round,expected)->next{
  let width:=8 let depth:=sub(15,mul(round,3))
  if eq(round,2){width:=4 depth:=10}
  let i:=and(idx,sub(shl(depth,1),1))

  let offset:=shr(depth,idx)
  field(pos,sub(width,1))
  calldatacopy(0x1200,shl(5,pos),shl(5,offset))
  let pointAt:=add(0x1200,shl(5,offset))
  mstore(pointAt,expected)
  calldatacopy(add(pointAt,32),shl(5,add(pos,offset)),shl(5,sub(sub(width,offset),1)))
  open(pos,width,i,depth,cd(add(47,round)))
  // step is assigned and not read below.
  let step:=43750592090951839482975286585531043674810095682058858279538876507215901405139
  if eq(width,4){step:=times(step,step)}
  let r:=mload(add(0x1400,shl(5,round)))
  let scale:=times(r,x)
  if eq(width,4){offset:=shl(1,offset)}
  if and(offset,1){scale:=times(scale,23674694431658770659612952115660802947967373701506253797663184111817857449850)}
  if and(offset,2){scale:=times(scale,3465144826073652318776269530687742778270252468765361963008)}
  if and(offset,4){scale:=times(scale,52435875175126190479447740508185965837690552500527637822603658699938581184512)}
  if eq(width,8){
  {let a:=mload(4608) let b:=mload(4736) mstore(4608,times(26217937587563095239723870254092982918845276250263818911301829349969290592257,plus(plus(a,b),times(minus(a,b),scale))))}
  {let a:=mload(4640) let b:=mload(4768) mstore(4640,times(26217937587563095239723870254092982918845276250263818911301829349969290592257,plus(plus(a,b),times(minus(a,b),times(scale,43750592090951839482975286585531043674810095682058858279538876507215901405139)))))}
  {let a:=mload(4672) let b:=mload(4800) mstore(4672,times(26217937587563095239723870254092982918845276250263818911301829349969290592257,plus(plus(a,b),times(minus(a,b),times(scale,52435875175126190475982595682112313518914282969839895044333406231173219221505)))))}
  {let a:=mload(4704) let b:=mload(4832) mstore(4704,times(26217937587563095239723870254092982918845276250263818911301829349969290592257,plus(plus(a,b),times(minus(a,b),times(scale,28761180743467419819834788392525162889723178799021384024940474588120723734663)))))}
  scale:=times(scale,scale)
  }
  {let a:=mload(4608) let b:=mload(4672) mstore(4608,times(26217937587563095239723870254092982918845276250263818911301829349969290592257,plus(plus(a,b),times(minus(a,b),scale))))}
  {let a:=mload(4640) let b:=mload(4704) mstore(4640,times(26217937587563095239723870254092982918845276250263818911301829349969290592257,plus(plus(a,b),times(minus(a,b),times(scale,52435875175126190475982595682112313518914282969839895044333406231173219221505)))))}
  scale:=times(scale,scale)
  {let a:=mload(4608) let b:=mload(4640) mstore(4608,times(26217937587563095239723870254092982918845276250263818911301829349969290592257,plus(plus(a,b),times(minus(a,b),scale))))}
  next:=mload(0x1200)
 }
 // One query: opens the fixed, witness, permutation and quotient leaves at the query index, evaluates the combined opening, folds it through
 // the three FRI layers, and compares with the tail polynomial (33 coefficients in x to the 256th) at the query point. Rejects 10 on a mismatch.
 function query(pos,loc,z){
  let idx:=mload(loc)
  open(pos,19,idx,18,0x4f733bf9f23d716571f939ed1434bd930ad66b3a0eaf7466515250cc00000000)
  calldatacopy(0x300,shl(5,pos),608)
  pos:=add(pos,19)
  open(pos,5,idx,18,cd(8))
  open(add(pos,5),1,idx,18,cd(9))
  open(add(pos,6),6,idx,18,cd(10))
  calldatacopy(0x560,shl(5,pos),384)
  let x:=mload(add(loc,32))
  let y:=batch(x,z,mload(add(loc,96)))
  x:=recip(idx) y:=fold(add(pos,12),idx,x,0,y)
  x:=pow8(x) idx:=and(idx,32767)
  y:=fold(add(pos,19),idx,x,1,y)
  x:=pow8(x) idx:=and(idx,4095)
  y:=fold(add(pos,26),idx,x,2,y)
  x:=pow256(mload(add(loc,32)))
  let f:=0
  f:=plus(times(f,x),cd(82))
f:=plus(times(f,x),cd(81))
f:=plus(times(f,x),cd(80))
f:=plus(times(f,x),cd(79))
f:=plus(times(f,x),cd(78))
f:=plus(times(f,x),cd(77))
f:=plus(times(f,x),cd(76))
f:=plus(times(f,x),cd(75))
f:=plus(times(f,x),cd(74))
f:=plus(times(f,x),cd(73))
f:=plus(times(f,x),cd(72))
f:=plus(times(f,x),cd(71))
f:=plus(times(f,x),cd(70))
f:=plus(times(f,x),cd(69))
f:=plus(times(f,x),cd(68))
f:=plus(times(f,x),cd(67))
f:=plus(times(f,x),cd(66))
f:=plus(times(f,x),cd(65))
f:=plus(times(f,x),cd(64))
f:=plus(times(f,x),cd(63))
f:=plus(times(f,x),cd(62))
f:=plus(times(f,x),cd(61))
f:=plus(times(f,x),cd(60))
f:=plus(times(f,x),cd(59))
f:=plus(times(f,x),cd(58))
f:=plus(times(f,x),cd(57))
f:=plus(times(f,x),cd(56))
f:=plus(times(f,x),cd(55))
f:=plus(times(f,x),cd(54))
f:=plus(times(f,x),cd(53))
f:=plus(times(f,x),cd(52))
f:=plus(times(f,x),cd(51))
f:=plus(times(f,x),cd(50))
  if iszero(eq(f,y)){reject(10)}
 }
 // Sibling cursor: starts after the 32 query blocks of 48 words, which begin at word 84 (word 83 in the template).
 mstore(0x1800,shl(5,add(84,mul(32,48))))
 // Public words, evaluations and tail coefficients must be canonical.
 field(0,8) field(11,36) field(50,33)
 // Transcript in order: the statement (fixed-table root, query count, public words); the witness root, then the two permutation challenges;
 // the permutation root, then a; the quotient root, then z.
 mstore(0,0x4f733bf9f23d716571f939ed1434bd930ad66b3a0eaf7466515250cc00000000) mstore(32,32) calldatacopy(64,0,256)
 let s:=absorb(tagged(320,1),8,1,2)
 let b:=mod(digest(s,1,10),52435875175126190479447740508185965837690552500527637822603658699938581184513) let g:=mod(digest(s,2,11),52435875175126190479447740508185965837690552500527637822603658699938581184513)
 s:=absorb(s,9,1,3)
 let a:=mod(s,52435875175126190479447740508185965837690552500527637822603658699938581184513) s:=absorb(s,10,1,4)
 let z:=mod(s,52435875175126190479447740508185965837690552500527637822603658699938581184513)
 // Constraint relation at z.
 relation(z,b,g,a)
 // The evaluations give the batching challenge; the three FRI roots give the fold challenges, kept at 0x1400 plus 32 j.
 s:=absorb(s,11,36,5) weights(mod(s,52435875175126190479447740508185965837690552500527637822603658699938581184513))
 for {let j:=0} lt(j,3) {j:=add(j,1)}{
  s:=absorb(s,add(47,j),1,add(6,j)) mstore(add(0x1400,shl(5,j)),mod(s,52435875175126190479447740508185965837690552500527637822603658699938581184513))
 }
 // The tail joins the transcript. The render inserts the grind after it (the template has none): the nonce, calldata word 83, must be below
 // 2^64 (reject 5), and the state after absorbing it with tag 13 must have 23 leading zero bits (reject 13). The state stored at 0x1940
 // seeds the query indices.
 s:=absorb(s,50,33,9)
 if iszero(lt(cd(83),0x10000000000000000)){reject(5)}
 s:=absorb(s,83,1,13)
 if shr(233,s){reject(13)}
 mstore(0x1940,s) prepareBatch(z)
 // The 32 queries: query j reads its block of 48 words from word 84 plus 48 j (83 plus 48 j in the template) and its record at 0x12000 plus 128 j.
 for {let j:=0} lt(j,32) {j:=add(j,1)}{
  query(add(84,mul(j,48)),add(0x12000,mul(j,128)),z)
 }
 // The packet must end exactly at the sibling cursor (reject 1); success returns the word 1.
 if iszero(eq(calldatasize(),mload(0x1800))){reject(1)} mstore(0,1) return(0,32)
}
