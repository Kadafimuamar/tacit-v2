import {sha256} from '@noble/hashes/sha256';
import {concatBytes,hexToBytes} from '@noble/hashes/utils';
// Garnish v2 (FRI32G23) packet encoding. Root of the fixed-column table with 224-bit digests (28 bytes, zero padded).
export const fixed=hexToBytes('4f733bf9f23d716571f939ed1434bd930ad66b3a0eaf7466515250cc00000000');
export const QUERIES=32,WIDTH=28,GRIND=23;
// Largest packet the verifier can accept (no shared Merkle node below the top 7 levels): DualMode's FAST_MAX_PROOF is 512 + this.
export const MAX_PACKET=123964;
export function word(n){let b=new Uint8Array(32);new DataView(b.buffer).setUint32(28,n);return b}
export const hash=(tag,...a)=>sha256(concatBytes(...a,new Uint8Array([tag])));
export function encode(raw,q,pub,cached=false){
 const part=(i,n)=>raw.subarray(i*32,(i+n)*32);
 let s=hash(1,fixed,word(q),pub),at=0,tag=2;
 for(const n of [1,1,1,36,1,1,1,33]){s=hash(tag++,s,part(at,n));at+=n}
 {const nonce=part(at,1);s=hash(13,s,nonce);at+=1} // grind nonce word, tag 13
 const data=[part(0,at)],paths=[],seen=Array.from({length:7},()=>new Set());
 for(let j=0;j<q;j++){
  const h=hash(12,s,word(j)),idx=(h[29]&3)*65536+h[30]*256+h[31];
  for(let t=0;t<7;t++){
   const n=[19,5,1,6,8,8,4][t],d=[18,18,18,18,15,12,10][t];
   if(t===0&&cached){at+=n+d;continue}
   if(t<4)data.push(part(at,n));
   else{
    const k=(idx>>d)&(n-1);
    data.push(part(at,k),part(at+k+1,n-1-k));
   }
   at+=n;
   let key=(1<<d)|(idx&((1<<d)-1));
   for(let l=0;l<d;l++,key>>=1){
    if(key<256){
     if(seen[t].has(key))break;
     seen[t].add(key);seen[t].add(key^1);
    }
    paths.push(part(at+l,1).subarray(0,WIDTH));
   }
   at+=d;
  }
 }
 if(at*32!==raw.length)throw Error('size');
 return concatBytes(...data,...paths)
}
