import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StopFence} from '../src/stop-fence.mjs';
import {AgentQuarantine} from '../src/agent-quarantine.mjs';
test('atomic subject quarantine check on shared database',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-atomic-q-')),path=join(dir,'state.db');let f,q;
 try{
 f=new StopFence(path);q=new AgentQuarantine(path);
 assert.equal(f.transition(false,0),true);
 assert.equal(q.quarantine('org','agent1'),true);
 assert.equal(f.reserve('org','a'.repeat(64),1,null,null,'agent1'),false);
 assert.equal(f.lastDenial(),'QUARANTINE');
 assert.equal(f.reserve('org','a'.repeat(64),1,null,null,'agent2'),true);
 assert.equal(f.reserve('other','b'.repeat(64),1,null,null,'agent1'),true);
 assert.equal(f.reserve('org','c'.repeat(64),1,null,null,''),false);
 assert.equal(f.transition(true,1),true);
 assert.equal(f.reserve('org','d'.repeat(64),2,null,null,'agent2'),false);
 }finally{q?.close();f?.close();rmSync(dir,{recursive:true,force:true});}
});
