import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StopFence} from '../src/stop-fence.mjs';
test('STOP fence persists and rejects stale permits across connections',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-stop-')),path=join(dir,'state.db'),id='a'.repeat(64),next='b'.repeat(64);
 let a,b;
 try{
 a=new StopFence(path);b=new StopFence(path);
 assert.equal(a.reserve('org',id,0),false);
 assert.equal(a.transition(false,0),true);
 assert.equal(b.reserve('org',id,1),true);
 assert.equal(a.reserve('org',id,1),false);
 assert.equal(b.transition(true,1),true);
 assert.equal(a.reserve('org',next,1),false);
 assert.equal(a.reserve('org',next,2),false);
 assert.equal(a.transition(false,1),false);
 a.close();a=undefined;b.close();b=undefined;
 a=new StopFence(path);
 assert.equal(a.state().stopped,1);
 assert.equal(a.transition(false,2),true);
 assert.equal(a.reserve('org',next,1),false);
 assert.equal(a.reserve('org',id,3),false);
 assert.equal(a.reserve('org',next,3),true);
 }finally{a?.close();b?.close();rmSync(dir,{recursive:true,force:true});}
});
