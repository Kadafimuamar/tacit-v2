// Garnish v2 proof of work: find a nonce with SHA-256(s || word(nonce) || 0x0d) below 2^(256-bits), using pow.wasm
// (pow.zig). One thread runs in place; more threads search nonces k, k+threads, ... in pow-worker.js, first hit wins.
// Call setPow(WebAssembly.Module of the pinned pow.wasm) before proving.
// With onProgress the search runs in chunks of `chunk` nonces per thread and calls onProgress(nonces tried so far, all threads) after
// each; one thread then yields between chunks. The nonce found on one thread is the same with or without chunks (the first hit in
// 0, 1, 2, ...). The search is geometric (expected 2^bits tries, no bound on its tail): there is no timeout, only the 2^40 cap.
let powModule=null;
export function setPow(module){powModule=module}
const MAX=0xffffffffffffffffn,LIMIT=1n<<40n;
// pow.wasm's grind returns u64 max for no hit, which WebAssembly hands to JS as the i64 -1n
const miss=n=>typeof n!=='bigint'||n<0n||n===MAX;
export const CHUNK=1<<18;
export async function grind(s,bits,threads=1,onProgress=null,chunk=CHUNK){
 if(!powModule)throw Error('pow module not set');
 if(onProgress&&!(Number.isInteger(chunk)&&chunk>0))throw Error('chunk');
 if(threads<=1){
  const e=(await WebAssembly.instantiate(powModule)).exports;
  new Uint8Array(e.memory.buffer,e.seed(),32).set(s);
  if(!onProgress){const n=e.grind(bits,0n,1n,LIMIT);if(miss(n))throw Error('grind');return n}
  const c=BigInt(chunk);
  for(let at=0n;at<LIMIT;at+=c){
   const n=e.grind(bits,at,1n,c);if(!miss(n))return n;
   onProgress(Number(at+c));
   await new Promise(r=>setTimeout(r,0));
  }
  throw Error('grind');
 }
 const ws=Array.from({length:threads},()=>new Worker('pow-worker.js'));
 let tried=0;
 try{
  return await Promise.race(ws.map((w,k)=>new Promise((ok,no)=>{
   w.onmessage=({data})=>{
    if(data&&typeof data==='object'){tried+=data.tries;onProgress?.(tried);return}
    !miss(data)?ok(data):no(Error('grind '+data));
   };
   w.onerror=ev=>no(Error(ev.message));
   w.postMessage({mod:powModule,s,bits,k,stride:threads,chunk:onProgress?chunk:0});
  })));
 }finally{for(const w of ws)w.terminate()}
}
