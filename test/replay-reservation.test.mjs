import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {ReplayReservation} from '../src/replay-reservation.mjs';
test('durable atomic reservation and tenant isolation',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-replay-')),path=join(dir,'state.db'),id='a'.repeat(64);
 let a,b;
 try{
 a=new ReplayReservation(path); b=new ReplayReservation(path);
 assert.equal(a.reserve('org',id),true);
 assert.equal(b.reserve('org',id),false);
 assert.equal(b.reserve('other',id),true);
 assert.equal(a.reserve('org','invalid'),false);
 a.close();a=undefined;b.close();b=undefined;
 a=new ReplayReservation(path);
 assert.equal(a.reserve('org',id),false);
 a.close();
 assert.equal(a.reserve('org','b'.repeat(64)),false);
 a=undefined;
 }finally{a?.close();b?.close();rmSync(dir,{recursive:true,force:true});}
});
