// node tools/table.mjs JOBS_JSON OUT_TREE_BIN : computes the fixed-column Merkle table (no preload; prepare() checks
// its root against opening.mjs `fixed`) and writes the whole tree(0) array, M*2*28 bytes. Its sha256 is pins.json `tree`.
import fs from 'node:fs';
import {trace,prepare} from '../fri.mjs';
import {WIDTH} from '../opening.mjs';
const [jobsPath,out]=process.argv.slice(2);
const k=fs.readFileSync(new URL('../serial.wasm',import.meta.url));
const c=await prepare(k.buffer.slice(k.byteOffset,k.byteOffset+k.length),trace(JSON.parse(fs.readFileSync(jobsPath,'utf8'))[0]),1,null);
const at=c.e.tree(0);fs.writeFileSync(out,c.v.slice(at,at+262144*2*WIDTH));c.dispose();
