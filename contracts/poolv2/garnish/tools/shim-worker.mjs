// Runs the browser worker.js inside a Node worker thread.
import {parentPort,workerData} from 'node:worker_threads';
globalThis.self=globalThis;
globalThis.postMessage=m=>parentPort.postMessage(m);
// The script first: it sets self.onmessage. The port holds a message that arrives before a listener is attached.
await import(workerData.script);
parentPort.on('message',data=>self.onmessage({data}));
