import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fork} from 'node:child_process';
import {performance} from 'node:perf_hooks';
import {OwnerAuthority} from '../src/owner-authority.mjs';
import {ownerCommandBytes} from '../src/owner-command.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';
const url=new URL('../src/stop-fence.mjs',import.meta.url).href;
test('signed STOP while eight workers remain active',{timeout:60000},async()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-contain-')),path=join(dir,'state.db'),file=join(dir,'worker.mjs');
 const owner=generateKeyPairSync('ed25519'),pairs=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
 const keys=new Map(pairs.map((k,i)=>[String(i),k.publicKey]));
 let authority,db;const children=[];
 const command=(action,generation)=>{const payload={v:1,domain:'test',action,generation,iat:100,exp:150};return {payload,signature:sign(null,ownerCommandBytes(payload),owner.privateKey).toString('hex')};};
 try{
 authority=new OwnerAuthority(path,owner.publicKey,'test',()=>120,{keys,domain:'test',clock:()=>120});
 assert.equal(authority.command(command('RESUME',0)),true);
 db=new DatabaseSync(path);
 const digest=db.prepare('SELECT digest FROM stop_audit WHERE generation=1').get().digest;
 writeFileSync(file,`import {StopFence} from ${JSON.stringify(url)};import {createPublicKey} from 'node:crypto';
 let f,items;process.on('message',m=>{if(m.type==='start'){items=m.items;f=new StopFence(m.path,{domain:'test',clock:()=>120,keys:new Map(m.keys.map(([id,k])=>[id,createPublicKey(k)]))});process.send({type:'ready',accepted:f.reserve('org',items[0].id,1,items[0].proof,items[0].proof.payload.challenge)});}else if(m.type==='after'){let accepted=0;for(const item of items.slice(1))if(f.reserve('org',item.id,1,item.proof,item.proof.payload.challenge))accepted++;f.close();process.send({type:'done',accepted},()=>process.disconnect());}});`);
 const workers=Array.from({length:8},()=>{
 const items=Array.from({length:51},()=>{const payload={domain:'test',generation:1,digest,challenge:randomBytes(32).toString('hex'),iat:100,exp:150};return {id:randomBytes(32).toString('hex'),proof:{payload,signatures:pairs.slice(0,3).map((k,i)=>({id:String(i),signature:sign(null,checkpointBytes(payload),k.privateKey).toString('hex')}))}};});
 const p=fork(file,[],{stdio:['ignore','ignore','ignore','ipc']});children.push(p);
 const ready=new Promise((resolve,reject)=>{p.once('error',reject);p.once('message',resolve);p.once('exit',code=>reject(Error('early exit '+code)));});
 p.send({type:'start',path,items,keys:[...keys].map(([id,k])=>[id,k.export({type:'spki',format:'pem'})])});
 return {p,ready};
 });
 for(const r of await Promise.all(workers.map(w=>w.ready)))assert.equal(r.accepted,true);
 const start=performance.now();assert.equal(authority.command(command('STOP',1)),true);const stopMs=performance.now()-start;
 const done=workers.map(({p})=>new Promise((resolve,reject)=>{p.once('message',resolve);p.once('error',reject);p.once('exit',code=>reject(Error('early exit '+code)));p.send({type:'after'});}));
 for(const r of await Promise.all(done))assert.equal(r.accepted,0);
 assert.equal(db.prepare('SELECT count(*) AS n FROM fenced_reservation').get().n,8);
 assert.equal(authority.state().stopped,1);
 console.log(JSON.stringify({benchmark:'coordinated-emergency-stop',workers:8,postStopAttempts:400,postStopAccepted:0,stopMs}));
 }finally{for(const p of children)if(p.exitCode===null)p.kill();db?.close();authority?.close();rmSync(dir,{recursive:true,force:true});}
});
