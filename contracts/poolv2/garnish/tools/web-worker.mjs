// Minimal Web Worker over worker_threads for running the browser prover in Node (fixtures, timing): new Worker(name)
// runs ../NAME (worker.js or pow-worker.js) with self.onmessage / postMessage.
import {Worker as NodeWorker} from 'node:worker_threads';
import {pathToFileURL,fileURLToPath} from 'node:url';
const shim=fileURLToPath(new URL('./shim-worker.mjs',import.meta.url));
globalThis.Worker=class{
 constructor(name){
  this.w=new NodeWorker(shim,{workerData:{script:new URL('../'+name,import.meta.url).href}});
  this.w.on('message',d=>this.onmessage?.({data:d}));
  this.w.on('error',e=>this.onerror?.({message:String(e&&e.stack||e)}));
 }
 postMessage(d){this.w.postMessage(d)}
 terminate(){this.w.terminate()}
};
