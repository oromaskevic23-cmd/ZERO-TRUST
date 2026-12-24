import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StopFence} from '../src/stop-fence.mjs';
test('persistent policy rejects downgrade including already open legacy handle',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-policy-')),path=join(dir,'state.db');
 const keys=new Map(Array.from({length:4},(_,i)=>[String(i),generateKeyPairSync('ed25519').publicKey]));
 const policy={keys,domain:'test',clock:()=>120};
 let legacy,secure,reopened;
 try{
 legacy=new StopFence(path);
 assert.equal(legacy.transition(false,0),true);
 secure=new StopFence(path,policy);
 assert.equal(legacy.reserve('org','a'.repeat(64),1),false);
 assert.throws(()=>new StopFence(path));
 assert.throws(()=>new StopFence(path,{...policy,domain:'other'}));
 assert.throws(()=>new StopFence(path,{...policy,keys:new Map([...keys,['0',generateKeyPairSync('ed25519').publicKey]])}));
 secure.close();secure=undefined;
 reopened=new StopFence(path,policy);
 assert.equal(reopened.reserve('org','a'.repeat(64),1),false);
 assert.equal(reopened.transition(true,1),true);
 }finally{legacy?.close();secure?.close();reopened?.close();rmSync(dir,{recursive:true,force:true});}
});
