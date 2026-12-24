import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {performance} from 'node:perf_hooks';
import {StopFence} from '../src/stop-fence.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';
const percentile=(sorted,p)=>sorted[Math.ceil(sorted.length*p)-1];
for(const count of [10,100,1000])test('quorum benchmark '+count,{timeout:60000},()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-bench-')),path=join(dir,'state.db');
 const pairs=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
 const keys=new Map(pairs.map((k,i)=>[String(i),k.publicKey]));
 const clock=()=>Math.floor(Date.now()/1000);
 let fence,db;
 try{
  fence=new StopFence(path,{keys,domain:'benchmark',clock});
  assert.equal(fence.transition(false,0),true);
  db=new DatabaseSync(path);
  const digest=db.prepare('SELECT digest FROM stop_audit WHERE generation=1').get().digest;
  const samples=[],start=performance.now();
  for(let i=0;i<count;i++){
   const t=performance.now(),now=clock(),id=randomBytes(32).toString('hex');
   const payload={domain:'benchmark',generation:1,digest,challenge:randomBytes(32).toString('hex'),iat:now,exp:now+30};
   const proof={payload,signatures:pairs.slice(0,3).map((k,j)=>({id:String(j),signature:sign(null,checkpointBytes(payload),k.privateKey).toString('hex')}))};
   assert.equal(fence.reserve('benchmark',id,1,proof,payload.challenge),true,fence.lastDenial()??'reservation denied');
   samples.push(performance.now()-t);
  }
  const elapsed=performance.now()-start;
  samples.sort((a,b)=>a-b);
  const stopStart=performance.now();
  assert.equal(fence.transition(true,1),true);
  const stopMs=performance.now()-stopStart;
  assert.equal(fence.reserve('benchmark',randomBytes(32).toString('hex'),2),false);
  assert.equal(fence.verifyAudit(),true);
  assert.equal(db.prepare('SELECT count(*) AS n FROM fenced_reservation').get().n,count);
  console.log(JSON.stringify({benchmark:'local-sequential-quorum',node:process.version,count,elapsedMs:elapsed,opsPerSecond:count*1000/elapsed,p50Ms:percentile(samples,.5),p95Ms:percentile(samples,.95),p99Ms:percentile(samples,.99),stopTransitionMs:stopMs}));
 }finally{db?.close();fence?.close();rmSync(dir,{recursive:true,force:true});}
});
