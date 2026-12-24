import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {AgentQuarantine} from '../src/agent-quarantine.mjs';
test('quarantine is durable, selective and fail closed',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-quarantine-')),path=join(dir,'state.db');
 let a,b;
 try{
 a=new AgentQuarantine(path);b=new AgentQuarantine(path);
 assert.equal(a.permitsCheck('org1','agent1'),true);
 assert.equal(a.quarantine('org1','agent1'),true);
 assert.equal(a.quarantine('org1','agent1'),true);
 assert.equal(b.permitsCheck('org1','agent1'),false);
 assert.equal(b.permitsCheck('org1','agent2'),true);
 assert.equal(b.permitsCheck('org2','agent1'),true);
 a.close();a=new AgentQuarantine(path);
 assert.equal(a.permitsCheck('org1','agent1'),false);
 assert.equal(a.permitsCheck('','agent1'),false);
 assert.equal(a.quarantine('org1',null),false);
 b.close();assert.equal(b.permitsCheck('org2','agent1'),false);b=undefined;
 }finally{a?.close();b?.close();rmSync(dir,{recursive:true,force:true});}
});
