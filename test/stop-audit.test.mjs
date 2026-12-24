import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StopFence} from '../src/stop-fence.mjs';
test('audit chain detects modification',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-audit-')),path=join(dir,'state.db');
 let fence,db;
 try{
 fence=new StopFence(path);
 assert.equal(fence.verifyAudit(),true);
 assert.equal(fence.transition(false,0),true);
 assert.equal(fence.transition(true,1),true);
 assert.equal(fence.verifyAudit(),true);
 db=new DatabaseSync(path);
 db.exec("UPDATE stop_audit SET digest='invalid' WHERE generation=1");
 assert.equal(fence.verifyAudit(),false);
 assert.equal(fence.transition(false,2),false);
 assert.equal(fence.state().stopped,1);
 }finally{db?.close();fence?.close();rmSync(dir,{recursive:true,force:true});}
});
