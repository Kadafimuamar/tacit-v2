// node tools/prove-node.mjs JOBS_JSON OUT_DIR THREADS FIRST:COUNT [TREE_BIN]
// Proves garnish v2 packets for the synthetic jobs in Node 24 (V8 WASM, as in Chromium) and writes
// OUT/job-i.bin (packet) + OUT/job-i.pub (8 words hex) + timing JSON on stdout. Needs @noble/hashes resolvable.
import fs from 'node:fs';
import './web-worker.mjs';
import {trace,prepare,fast} from '../fri.mjs';
import {setPow} from '../grind.mjs';
const [jobsPath,out,th,range,treePath]=process.argv.slice(2);
const threads=+th,[first,count]=range.split(':').map(Number);
const here=new URL('../',import.meta.url);
const jobs=JSON.parse(fs.readFileSync(jobsPath,'utf8'));
const k=fs.readFileSync(new URL(threads===1?'serial.wasm':'mobile.wasm',here));
setPow(await WebAssembly.compile(fs.readFileSync(new URL('pow.wasm',here))));
const tree=treePath?fs.readFileSync(treePath):null;
fs.mkdirSync(out,{recursive:true});
const t0=performance.now();
const c=await prepare(k.buffer.slice(k.byteOffset,k.byteOffset+k.length),trace(jobs[first]),threads,tree&&tree.buffer.slice(tree.byteOffset,tree.byteOffset+tree.length));
const setup=performance.now()-t0,runs=[];
try{for(let i=first;i<first+count;i++){
 const t=trace(jobs[i]),r=await fast(t,c);
 fs.writeFileSync(`${out}/job-${i}.bin`,r.proof);
 fs.writeFileSync(`${out}/job-${i}.pub`,t.pub.map(x=>x.toString(16).padStart(64,'0')).join(''));
 runs.push({job:i,...r.stats});
}}finally{c.dispose()}
console.log(JSON.stringify({threads,setup_ms:setup,table_ms:c.table_ms,max_rss_kib:process.resourceUsage().maxRSS,runs}));
process.exit(0);
