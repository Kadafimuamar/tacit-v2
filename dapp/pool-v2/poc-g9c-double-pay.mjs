// PoC for G9C-WALLET-DOUBLE-PAY.md — run: node dapp/pool-v2/poc-g9c-double-pay.mjs
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
const repo = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const spendSrc = readFileSync(repo + '/dapp/pool-v2/spend.js', 'utf8');
const walletSrc = readFileSync(repo + '/dapp/pool-v2/wallet.js', 'utf8');
// The real pickInputs, extracted mechanically (not a hand copy)
const m = spendSrc.match(/export function pickInputs[\s\S]*?\n\}\nexport function shapeOf/);
if (!m) throw new Error('pickInputs not found');
const pickInputs = eval('(' + m[0].replace('export function pickInputs', 'function pickInputs').replace(/\nexport function shapeOf$/, '') + ')');
const line360 = walletSrc.split('\n')[359];
console.log('wallet.js:360 =', line360.trim());
if (!line360.includes('.slice(0, 2)')) throw new Error('slice(0,2) not present on line 360');

// Wallet state model following wallet.js exactly: pending (in-flight), tied groups {nfs,paid,unsure,until}
// spend(): same=tied paid sama; redo=same.filter(eligible).slice(0,2); must=redo.nfs; exclude=pending-open; first=tied.nfs
// tie(): group baru per set nfs; settled refused: pending dibebaskan, tied tetap (wallet.js:428)
const PAY = 150n, FEE = 10n, NEED = PAY + FEE; // example: pay 150 units, relayer fee 10
let notes, pending, tied;
function reset(n) {
  notes = Array.from({length:n}, (_,i)=>({nf:'nf'+(i+1), v:100n}));
  pending = new Set(); tied = [];
}
function spendOnce(label, {slice2=true, mustAll=false}={}) {
  const same = tied.filter(g=>g.paid.includes('P'));
  const reverted = same.find(g=>g.until > Date.now());
  let redo = same.filter(g=>g===reverted || g.unsure || [...g.nfs].some(nf=>!pending.has(nf)));
  if (slice2 && !mustAll) redo = redo.slice(0,2);
  const must = redo.map(g=>g.nfs);
  const inFlight = same.some(g=>!redo.includes(g));
  const open = new Set(); for (const g of redo) if (g.unsure) for (const nf of g.nfs) open.add(nf);
  const exclude = open.size ? new Set([...pending].filter(nf=>!open.has(nf))) : pending;
  const free = notes.filter(n=>!exclude.has(n.nf));
  const pick = pickInputs(free, NEED, tied.map(g=>g.nfs), must);
  console.log(label, 'same=',same.length,'redo=',redo.length,'inFlight=',inFlight,'pick=',pick?pick.map(n=>n.nf):null);
  if (!pick) return null;
  for (const n of pick) pending.add(n.nf);            // holdNotes
  const g = {nfs:new Set(pick.map(n=>n.nf)), paid:['P'], unsure:false, until:0};
  tied.push(g);                                        // tie()
  return {pick, group:g, inFlight};
}
const refuse = (s)=>{ for (const n of s.pick) pending.delete(n.nf); }; // settled refused: pending freed, tied kept, old bytes stay valid

console.log('\n== CANDIDATE: 3 disjoint groups, all refused, then retry ==');
reset(6);
const s1 = spendOnce('spend1 (in-flight)');           // pair nf1,nf2? urutan pickInputs
const s2 = spendOnce('spend2 while s1 in-flight, user approves inFlight');
const s3 = spendOnce('spend3 while s1+s2 in-flight, user approves inFlight');
console.log('groups:', tied.map(g=>[...g.nfs].join('+')).join(' | '));
const disjoint = [s1,s2,s3].every((a,i)=>[s1,s2,s3].every((b,j)=>i===j||a.pick.every(n=>!b.group.nfs.has(n.nf))));
console.log('3 groups pairwise disjoint:', disjoint);
refuse(s1); refuse(s2); refuse(s3);
const retry = spendOnce('retry after 3 refused');
const retryHits = tied.slice(0,3).map(g=>retry.pick.some(n=>g.nfs.has(n.nf)));
console.log('retry touches old groups [1,2,3]:', retryHits);
const group3Alive = !retryHits[2];
console.log('group3 can still land after retry:', group3Alive);
if (group3Alive) console.log(`RESULT: payee receives retry ${PAY} + spend3 old ${PAY} = ${PAY*2n} units; user intended ${PAY}; extra user loss ${PAY} units to payee + extra fee ${FEE} units to relayer = ${PAY+FEE} units total extra out (change returns the rest).`);

console.log('\n== REVERSE CONTROL A: only 2 groups ==');
reset(4);
const a1=spendOnce('spend1'), a2=spendOnce('spend2 in-flight');
refuse(a1); refuse(a2);
const ar=spendOnce('retry');
console.log('retry touches both groups:', tied.slice(0,2).map(g=>ar.pick.some(n=>g.nfs.has(n.nf))), '=> both old spends die, double-pay impossible');

console.log('\n== REVERSE CONTROL B: fix must=all eligible groups (no slice) ==');
reset(6);
const b1=spendOnce('spend1'), b2=spendOnce('spend2'), b3=spendOnce('spend3');
refuse(b1); refuse(b2); refuse(b3);
const br=spendOnce('retry mustAll', {mustAll:true});
console.log('retry mustAll pick:', br, '=> fail-closed (2 inputs cannot touch 3 disjoint groups)');

console.log('\n== CONTROL C: need fits 1 note (small PAY) ==');
// need<=100: must of 2 groups cannot be met by 1 note -> retry is forced to a pair
reset(6);
const c1=spendOnce('spend1'), c2=spendOnce('spend2'), c3=spendOnce('spend3');
refuse(c1); refuse(c2); refuse(c3);
{
  const same=tied, redo=same.slice(0,2), must=redo.map(g=>g.nfs);
  console.log('pick need=90:', pickInputs(notes, 90n, tied.map(g=>g.nfs), must));
}
console.log('\nVERDICT:', disjoint && group3Alive ? 'PROVEN at wallet-logic level with the real pickInputs' : 'NOT proven');
