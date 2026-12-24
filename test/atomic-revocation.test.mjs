import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StopFence} from '../src/stop-fence.mjs';
import {RevocationFloor} from '../src/revocation-floor.mjs';
import {revocationBytes} from '../src/revocation.mjs';
test('reservation transaction rejects stale epoch after floor advances',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-atomic-r-')),path=join(dir,'state.db');
 const key=generateKeyPairSync('ed25519'),trust={revocationKey:key.publicKey,minimumEpoch:1};
 const snapshot=epoch=>{const payload={v:1,org:'demo',epoch,iat:100,exp:150,revoked:[]};return {payload,signature:sign(null,revocationBytes(payload),key.privateKey).toString('hex')};};
 let f,r;
 try{
 f=new StopFence(path);r=new RevocationFloor(path);
 assert.equal(f.transition(false,0),true);
 assert.equal(r.observe(snapshot(1),trust,'demo',120),true);
 assert.equal(f.reserve('demo','a'.repeat(64),1,null,null,'agent',1),true);
 assert.equal(r.observe(snapshot(2),trust,'demo',120),true);
 assert.equal(f.reserve('demo','b'.repeat(64),1,null,null,'agent',1),false);
 assert.equal(f.lastDenial(),'REVOCATION');
 assert.equal(f.reserve('demo','b'.repeat(64),1,null,null,'agent'),false);
 assert.equal(f.reserve('demo','b'.repeat(64),1,null,null,'agent',3),false);
 assert.equal(f.reserve('demo','b'.repeat(64),1,null,null,'agent',2),true);
 }finally{r?.close();f?.close();rmSync(dir,{recursive:true,force:true});}
});
