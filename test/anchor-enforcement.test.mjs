import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StopFence} from '../src/stop-fence.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';
test('configured quorum is mandatory and proof is single use',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-enforce-')),path=join(dir,'state.db');
 const pairs=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
 const keys=new Map(pairs.map((p,i)=>[String(i),p.publicKey]));
 let fence,db;
 try{
 fence=new StopFence(path,{keys,domain:'test',clock:()=>120});
 assert.equal(fence.transition(false,0),true);
 assert.equal(fence.reserve('org','a'.repeat(64),1),false);
 db=new DatabaseSync(path);
 const digest=db.prepare('SELECT digest FROM stop_audit WHERE generation=1').get().digest;
 const payload={domain:'test',generation:1,digest,challenge:'b'.repeat(64),iat:100,exp:150};
 const signatures=pairs.slice(0,3).map((p,i)=>({id:String(i),signature:sign(null,checkpointBytes(payload),p.privateKey).toString('hex')}));
 const proof={payload,signatures};
 assert.equal(fence.reserve('org','a'.repeat(64),1,{payload,signatures:signatures.slice(0,2)},payload.challenge),false);
 assert.equal(fence.reserve('org','a'.repeat(64),1,proof,'c'.repeat(64)),false);
 assert.equal(fence.reserve('org','a'.repeat(64),1,proof,payload.challenge),true);
 assert.equal(fence.reserve('org','d'.repeat(64),1,proof,payload.challenge),false);
 assert.equal(fence.transition(true,1),true);
 assert.equal(fence.reserve('org','d'.repeat(64),2,proof,payload.challenge),false);
 }finally{db?.close();fence?.close();rmSync(dir,{recursive:true,force:true});}
});
