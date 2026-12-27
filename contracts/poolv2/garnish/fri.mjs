// Pool v2 trace, reference BigInt prover and WebAssembly driver: garnish v2 (FRI32G23): 32 queries, 224-bit Keccak
// Merkle digests, a 23-bit SHA-256 grind before the query seed. Derived from the FRI17 prover's fri.mjs.
import {sha256} from '@noble/hashes/sha256';
import {bytesToHex} from '@noble/hashes/utils';
const p=52435875175126190479447740508185965837690552500527637822603658699938581184513n;
const mod=x=>((x%p)+p)%p,zero=n=>Array(n).fill(0n);
function pow(x,y){let a=1n;for(;y;y>>=1n,x=x*x%p)if(y&1n)a=a*x%p;return a}
function powers(x,n){let a=[1n];while(a.length<n)a.push(a.at(-1)*x%p);return a}
const twiddles=new Map();
function fft(a,rev=false){
 const n=a.length,key=rev?-n:n;
 if(!twiddles.has(key)){
  const w=pow(7n,(p-1n)/BigInt(n));twiddles.set(key,powers(rev?pow(w,p-2n):w,n/2));
 }
 const v=twiddles.get(key);
 for(let i=1,j=0;i<n;i++){let b=n>>1;for(;j&b;b>>=1)j^=b;j^=b;if(i<j){const x=a[i];a[i]=a[j];a[j]=x}}
 for(let s=1;s<n;s*=2)for(let i=0;i<n;i+=2*s)for(let j=0;j<s;j++){
  const x=a[i+j],y=a[i+j+s]*v[j*(n/(2*s))]%p;
  a[i+j]=x+y>=p?x+y-p:x+y;a[i+j+s]=x<y?x-y+p:x-y;
 }
 if(rev){const inv=pow(BigInt(n),p-2n);for(let i=0;i<n;i++)a[i]=a[i]*inv%p}
 return a
}
function evalAt(v,x){let a=0n;for(let i=v.length-1;i>=0;i--)a=(a*x+v[i])%p;return a}
function cat(...arr){let b=new Uint8Array(arr.reduce((s,x)=>s+x.length,0)),at=0;for(const x of arr){b.set(x,at);at+=x.length}return b}
function read(b){return BigInt('0x'+bytesToHex(b))}
function put(d,i,x){for(let j=24;j>=0;j-=8){d.setBigUint64(i+j,x);x>>=64n}}
function enc(v){const b=new Uint8Array(v.length*32),d=new DataView(b.buffer);v.forEach((x,i)=>put(d,i*32,x));return b}
let coins=new Uint8Array(65536),cursor=coins.length;
function random(){
 for(;;){if(cursor===coins.length){crypto.getRandomValues(coins);cursor=0}
 const x=read(coins.subarray(cursor,cursor+32));cursor+=32;if(x<p)return x}
}
function check(b){if(!b)throw Error('invalid')}
import {RC3,RC4,DIAG4_M_1} from '../../../dapp/pool-v2/poseidon2-bls-constants.js';
const N=8192,M=262144,D=N+256,inv=x=>pow(x,p-2n),root=n=>pow(7n,(p-1n)/BigInt(n)),w=root(N);
const diag=DIAG4_M_1.map(BigInt),rc3=RC3.map(row=>row.map(BigInt)),rc4=RC4.map(row=>row.map(BigInt));
const fifth=x=>{let t=x*x%p;return t*t%p*x%p};
function mix(s,t,partial){
 const [a,b,c,d]=s;
 if(t===3){let u=a+b+c;return [u+a,u+b,u+c+(partial?c:0n),0n]}
 if(partial){let u=a+b+c+d;return s.map((v,i)=>u+v*diag[i])}
 let r=2n*b+c+d,l=2n*d+a+b,m=4n*(c+d)+l,n=4n*(a+b)+r;
 return [l+n,n,r+m,m]
}
// Each occurrence of the same object is connected in the copy permutation.
export function trace(input){
 const val=x=>({x:mod(BigInt(x))});
 const rows=[],fixed=[],cycles=new Map(),id=powers(7n,4),omega=powers(w,N);
 function row(v,q=[],type=-1,rc=[]){
  const i=rows.length;check(i<N);
  const f=zero(19);q.forEach((a,j)=>f[j]=mod(a));if(type>=0)f[5+type]=1n;rc.forEach((a,j)=>f[11+j]=a);
  for(let j=0;j<4;j++){
   f[15+j]=id[j]*omega[i]%p;
   if(v[j]){if(!cycles.has(v[j]))cycles.set(v[j],[]);cycles.get(v[j]).push([i,j])}
  }
  rows.push(Array.from({length:4},(_,j)=>v[j]?.x??0n));fixed.push(f)
 }
 const pub=[input.root,input.asset,...input.nf,...input.out,input.publicOut,input.extHash].map(val);
 pub.forEach(v=>row([v],[0n,1n]));
 const [rt,asset,n0,n1,o0,o1,exit,ext]=pub;
 function constant(x){const u=val(x);row([u],[0n,1n,0n,0n,-x]);return u}
 const tags=[0n,1n,2n,3n,4n].map(constant),Z=tags[0],one=tags[1];
 function add(x,y,k=1n){const u=val(x.x+k*y.x);row([x,y,u],[0n,1n,k,-1n]);return u}
 function mul(x,y){const u=val(x.x*y.x);row([x,y,u],[1n,0n,0n,-1n]);return u}
 function eq(x,y){row([x,y],[0n,1n,-1n])}
 function van(x,y){row([x,y],[1n])}
 function iszero(x){let u=val(x.x?0n:1n);row([x,val(inv(x.x)),u],[1n,0n,0n,1n,-1n]);van(x,u);return u}
 function bits(x,count){
  let a=Z,b=[];
  for(let j=count-1;j>=0;j--){
   let bit=val((x.x>>BigInt(j))&1n);row([bit,bit],[1n,-1n]);a=add(bit,a,2n);b[j]=bit
  }eq(a,x);return b
 }
 function hash(tag,...args){
  let s=[...args,tags[tag]],t=s.length,rc=t===3?rc3:rc4;
  for(let i=-1;i<64;i++){
   let part=i>=4&&i<60;
   row(s,[],(t===3?0:3)+(i<0?0:part?2:1),rc[i]??[]);
   const a=s.map((u,j)=>i<0||part&&j>0?u.x:fifth(u.x+rc[i][j]));
   s=mix(a,t,part).slice(0,t).map(val);
  }
  row([s[0]]); // other lanes of the last state are checked as well
  rows[rows.length-1]=[...s.map(v=>v.x),...(t===3?[0n]:[])];
  return s[0]
 }
 let balance=Z;const empty=[];
 for(let i=0;i<2;i++){
  let nf=pub[2+i],v=val(input.inV[i]),nk=val(input.inNk[i]),index=val(input.inIndex[i]);
  bits(v,64);let b=bits(index,32);empty.push(iszero(nf));van(v,empty[i]);
  const inner=hash(2,hash(1,nk,Z),val(input.inRho[i])),leaf=hash(3,asset,v,inner);
  let cur=leaf;
  for(let j=0;j<32;j++){
   let sibling=val(input.inPath[i][j]),delta=mul(add(sibling,cur,-1n),b[j]);
   cur=hash(0,add(cur,delta),add(sibling,delta,-1n));
  }
  van(add(cur,rt,-1n),v);van(add(hash(4,nk,leaf,index),nf,-1n),nf);balance=add(balance,v)
 }
 van(iszero(add(n0,n1,-1n)),n0);
 for(let i=0;i<2;i++){
  let out=pub[4+i],v=val(input.outV[i]);bits(v,64);van(v,iszero(out));
  van(add(hash(3,asset,v,val(input.outInner[i])),out,-1n),out);balance=add(balance,v,-1n)
 }
 bits(exit,65);eq(balance,exit);mul(ext,ext);
 const used=rows.length;
 while(rows.length<N)row([]);
 for(const group of cycles.values()){
  let [i,j]=group.at(-1),last=fixed[i][15+j];
  for(const [r,c] of group){const a=fixed[r][15+c];fixed[r][15+c]=last;last=a}
 }
 return {rows,fixed,used,pub:pub.map(v=>v.x)}
}
function gate(f,v,n,pi,a){
 let s=f[0]*v[0]*v[1]+f[1]*v[0]+f[2]*v[1]+f[3]*v[2]+f[4]-pi;
 const full=v.map((x,i)=>fifth(x+f[11+i])),part=[full[0],v[1],v[2],v[3]];
 let lane=zero(4);
 for(let j=0;j<6;j++){
  if(f[j+5]===0n)continue;
  let t=j<3?3:4,b=mix([v,full,part][j%3],t,j%3===2);
  for(let h=0;h<t;h++)lane[h]+=f[j+5]*(b[h]-n[h])
 }
 for(let h=3;h>=0;h--)s=(s*a+lane[h])%p;
 return mod(s)
}
export function audit(t){
 for(let i=0;i<N;i++)if(gate(t.fixed[i],t.rows[i],t.rows[(i+1)%N],t.pub[i]??0n,153799n))throw Error('trace row '+i)
}
import {hash,encode,fixed,QUERIES,GRIND} from './opening.mjs';
import {grind} from './grind.mjs';
const now=()=>performance.now();
export async function prepare(binary,t,count=4,preload=null){
 const start=now();
 if(!Number.isInteger(count)||count<1||count>8)throw Error('threads');
 if(preload && bytesToHex(sha256(new Uint8Array(preload)))!=='e659bdb2801ae33ba7d9ed0ca9d836ed21eb47eb53c4e2d59083d56336701f44')throw Error('invalid public table');
 const threaded=count>1;
 const mod=await WebAssembly.compile(binary),mem=new WebAssembly.Memory({initial:3200,maximum:4096,shared:threaded});
 const e=new WebAssembly.Instance(mod,{env:{memory:mem}}).exports;
 const v=new Uint8Array(mem.buffer),io=v.subarray(e.buffer(),e.buffer()+19*N*32);
 const pool=Array.from({length:threaded?count:0},()=>new Worker('worker.js'));
 function run(w,data){return new Promise((ok,no)=>{
  w.onmessage=({data})=>data?no(Error(data)):ok();
  w.onerror=ev=>no(Error(ev.message));
  w.postMessage(data);
 })}
 try{
 await Promise.all(pool.map((w,i)=>run(w,{mod,mem,id:i+1})));
 async function parallel(op,n,...args){
  if(!threaded){if(op==='stripe')e.stripe(0,...args,0,n);else e[op](...args,0,n);return}
  let k=Math.min(n,count);
  await Promise.all(pool.slice(0,k).map((w,i)=>run(w,[op,args,Math.floor(i*n/k),Math.floor((i+1)*n/k)])));
 }
 const loadRows=(rows,offset=0)=>{const view=new DataView(io.buffer,io.byteOffset);for(let row of rows)for(let x of row)put(view,32*offset++,x)};
 function node(t,j){
  const b=new Uint8Array(32),ptr=e.tree(t)+28*j;
  b.set(v.subarray(ptr,ptr+28));return b
 }
 async function tree(t,size){
  for(let n=size>>1;n>=512;n>>=1){
   if(!threaded){e.parents(t,n,2*n);continue}
   await Promise.all(pool.map((w,i)=>run(w,['parents',[t],n+Math.floor(i*n/count),n+Math.floor((i+1)*n/count)])));
  }
  e.top(t,512);
  return node(t,1)
 }
 async function commit(t){await parallel('stripe',32,t);return tree(t,M)}
 io.set(enc([root(M),7n,...diag]));e.init();
 await parallel('precompute',32);
 loadRows(t.fixed);await parallel('fixed',19);
 const pre=now();
 if(preload){
  if(preload.byteLength!==M*56)throw Error('table length');
  v.set(new Uint8Array(preload),e.tree(0))
 }
 for(let j=preload?0:3;j>=0;j--){
  await parallel('fixedStripe',8,j);
  if(!preload)await parallel('fixedLeaves',65536,j);
 }
 const got=preload?node(0,1):await tree(0,M);
 if(bytesToHex(got)!==bytesToHex(fixed))throw Error('fixed root');
 return {e,io,v,loadRows,parallel,commit,node,tree,count,setup:now()-start,table_ms:now()-pre,
  busy:false,closed:false,dispose(){if(this.busy)throw Error("busy");this.closed=true;for(const w of pool)w.terminate();v.fill(0)}}
 }catch(err){for(const w of pool)w.terminate();v.fill(0);throw err}
}
// onProgress(tries): the grind's progress (grind.mjs), nonces tried so far; the grind is the one step of unbounded length.
export async function fast(t,c,queries=QUERIES,onProgress=null){
 if(c.busy||c.closed)throw Error('inactive or busy prover');
 c.busy=true;
 try{return await proveOnce(t,c,queries,onProgress)}
 catch(err){c.busy=false;c.dispose();throw err}
 finally{c.busy=false}
}
async function proveOnce(t,c,queries,onProgress){
 if(queries!==QUERIES)throw Error('profile');
 const {e,io,v,loadRows,parallel,commit,node,tree}=c;
 const start=now(),parts=[];
 let tag=2,s=hash(1,cat(fixed,enc([BigInt(queries),...t.pub])));
 function send(bytes){parts.push(bytes);s=hash(tag++,s,bytes);return read(s)%p}
 const challenge=i=>read(hash(9+i,s,enc([BigInt(i)])))%p;
 loadRows(t.rows);io.set(enc([...t.pub,...Array.from({length:11008},random)]),4*N*32);
 e.witness();send(await commit(1));const wit=now();
 io.set(enc([challenge(1),challenge(2)]));loadRows(t.rows,2);loadRows(t.fixed.map(v=>v.slice(15)),2+4*N);
 e.permute();const a=send(await commit(2));const perm=now();
 io.set(enc([a]));e.startQ();await parallel('quotient',65536);e.finishQ();
 const calc=now();
 const z=send(await commit(3)),quot=now();
 io.set(enc([z]),40*32);await parallel('evaluate',36);
 const rho=send(io.slice(0,36*32));io.set(enc([rho]));e.weights();
 await parallel('combine',D);e.divide();await parallel('stripe',32,4);
 const combined=now();
 let len=M;const fri=[];
 for(const [j,k] of [8,8,4].entries()){
  const size=len/k;
  await parallel('friLeaf',size,4+j,len,k);
  io.set(enc([send(await tree(4+j,size))]));
  await parallel('fold',size,len,k);
  fri.push({size,k});len=size
 }
 e.tail();send(io.slice(0,33*32));
 // Proof of work: one nonce word after the tail, absorbed with tag 13; the query seed is the state after it.
 const g0=now(),nonce=await grind(s,GRIND,c.count,onProgress);
 const nb=enc([BigInt(nonce)]);parts.push(nb);s=hash(13,s,nb);
 if(read(s)>>BigInt(256-GRIND))throw Error('grind check');const grind_ms=now()-g0;
 // openMany writes 31 words per query from io[0] and reads indices at io[1024+i]: open in chunks of 32 so the
 // outputs never overrun the index area (the FRI17 prover opened all 17 at once).
 const folded=now(),idx=[];
 for(let q=0;q<queries;q++)idx.push(Number(read(hash(12,s,enc([BigInt(q)])))&262143n));
 const opened=new Uint8Array(queries*31*32);
 for(let c0=0;c0<queries;c0+=32){
  const n=Math.min(32,queries-c0),ind=new Uint32Array(io.buffer,io.byteOffset+1024*32,n*8);
  for(let k=0;k<n;k++)ind[8*k]=idx[c0+k];
  await parallel('openMany',n);opened.set(io.slice(0,n*31*32),c0*31*32);
 }
 function path(t,size,index){for(let key=size+index;key>1;key>>=1)parts.push(node(t,key^1))}
 for(let q=0;q<queries;q++){
  let index=idx[q],pos=q*31*32;
  for(const [t,n] of [19,5,1,6].entries()){
   parts.push(opened.slice(pos,pos+32*n));pos+=32*n;path(t,M,index)
  }
  for(const [j,{size,k}] of fri.entries()){
   index%=size;let at=e.flat(j+4)+index*k*32;
   parts.push(v.slice(at,at+32*k));path(j+4,size,index)
  }
 }
 const proof=encode(cat(...parts),queries,enc(t.pub));
 return {proof,stats:{witness_commit:wit-start,permutation:perm-wit,quotient_calc:calc-perm,quotient_commit:quot-calc,combine:combined-quot,fold:folded-combined,open:now()-folded,grind_ms,nonce:Number(nonce),prove_ms:now()-start,bytes:proof.length}}
}
