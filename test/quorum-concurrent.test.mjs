import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {StopFence} from '../src/stop-fence.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';
const url=new URL('../src/stop-fence.mjs',import.meta.url).href;
const worker=`import {StopFence} from ${JSON.stringify(url)};import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';
const [path,input]=process.argv.slice(1);const data=JSON.parse(readFileSync(input,'utf8'));const keys=new Map(data.keys.map(([id,pem])=>[id,createPublicKey(pem)]));const f=new StopFence(path,{keys,domain:'test',clock:()=>120});let accepted=0;for(const item of data.items)if(f.reserve('org',item.id,1,item.proof,item.proof.payload.challenge))accepted++;else if(f.state()?.stopped===0)console.error(f.lastDenial());f.close();console.log(accepted);`;
function run(path,input){return new Promise((resolve,reject)=>{
 const p=spawn(process.execPath,['--input-type=module','-e',worker,path,input]);let out='',err='';
 p.stdout.on('data',d=>out+=d);p.stderr.on('data',d=>err+=d);p.on('error',reject);p.on('close',code=>code===0?(err.includes('QUORUM')||err.includes('BEGIN')||err.includes('RESERVATION')||err.includes('AUDIT')||err.includes('POLICY')||err.includes('CHALLENGE')||err.includes('COMMIT')?reject(Error(err)):resolve(Number(out.trim()))):reject(Error(err)));
});}
for(const count of [10,100,1000])test('concurrent quorum '+count,{timeout:60000},async()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-parallel-')),path=join(dir,'state.db');
 const pairs=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
 const keys=new Map(pairs.map((k,i)=>[String(i),k.publicKey]));
 const policy={keys,domain:'test',clock:()=>120};let fence,db;
 try{
 fence=new StopFence(path,policy);assert.equal(fence.transition(false,0),true);
 db=new DatabaseSync(path);const digest=db.prepare('SELECT digest FROM stop_audit WHERE generation=1').get().digest;
 const groups=Array.from({length:Math.min(8,count)},()=>[]);
 for(let i=0;i<count;i++){
 const payload={domain:'test',generation:1,digest,challenge:randomBytes(32).toString('hex'),iat:100,exp:150};
 const signatures=pairs.slice(0,3).map((k,j)=>({id:String(j),signature:sign(null,checkpointBytes(payload),k.privateKey).toString('hex')}));
 groups[i%groups.length].push({id:randomBytes(32).toString('hex'),proof:{payload,signatures}});
 }
 const inputs=groups.map((items,i)=>{const file=join(dir,i+'.json');writeFileSync(file,JSON.stringify({keys:[...keys].map(([id,k])=>[id,k.export({type:'spki',format:'pem'})]),items}),{mode:0o600});return file;});
 const results=await Promise.all(inputs.map(input=>run(path,input)));
 assert.equal(results.reduce((a,b)=>a+b,0),count);
 assert.equal(db.prepare('SELECT count(*) AS n FROM fenced_reservation').get().n,count);
 assert.equal(fence.transition(true,1),true);fence.close();fence=new StopFence(path,policy);
 assert.equal(fence.state().stopped,1);
 assert.equal((await Promise.all(inputs.map(input=>run(path,input)))).reduce((a,b)=>a+b,0),0);
 assert.equal(fence.verifyAudit(),true);
 }finally{db?.close();fence?.close();rmSync(dir,{recursive:true,force:true});}
});
