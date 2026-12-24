import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StopFence} from '../src/stop-fence.mjs';
const moduleUrl=new URL('../src/stop-fence.mjs',import.meta.url).href;
function child(code,path){
 return new Promise((resolve,reject)=>{
  const p=spawn(process.execPath,['--input-type=module','-e',code,path],{stdio:['ignore','pipe','pipe']});
  let out='',err='';
  p.stdout.on('data',d=>out+=d);p.stderr.on('data',d=>err+=d);
  p.on('error',reject);p.on('close',(status,signal)=>resolve({status,signal,out:out.trim(),err}));
 });
}
test('eight independent processes contend for one reservation',{timeout:30000},async()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-race-')),path=join(dir,'state.db');
 let fence;
 try{
  fence=new StopFence(path);assert.equal(fence.transition(false,0),true);
  const code=`import {StopFence} from ${JSON.stringify(moduleUrl)};const f=new StopFence(process.argv[1]);console.log(f.reserve('org','a'.repeat(64),1));f.close();`;
  const results=await Promise.all(Array.from({length:8},()=>child(code,path)));
  for(const r of results){assert.equal(r.status,0,r.err);assert.match(r.out,/^(true|false)$/);}
  assert.equal(results.filter(r=>r.out==='true').length,1);
  assert.equal(fence.verifyAudit(),true);
  assert.equal(fence.transition(true,1),true);
  fence.close();fence=new StopFence(path);
  assert.equal(fence.state().stopped,1);
  assert.equal(fence.reserve('org','b'.repeat(64),2),false);
 }finally{fence?.close();rmSync(dir,{recursive:true,force:true});}
});
test('abrupt exit rolls back uncommitted state and reservation',{timeout:30000},async()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-crash-')),path=join(dir,'state.db');
 let fence;
 try{
  fence=new StopFence(path);fence.close();fence=undefined;
  const code=`import {DatabaseSync} from 'node:sqlite';const db=new DatabaseSync(process.argv[1]);db.exec('BEGIN IMMEDIATE; UPDATE stop_fence SET stopped=0,generation=1;');db.prepare('INSERT INTO fenced_reservation VALUES(?,?)').run('org','a'.repeat(64));process.kill(process.pid,'SIGKILL');`;
  const r=await child(code,path);assert.equal(r.signal,'SIGKILL',r.err);
  fence=new StopFence(path);
  assert.equal(fence.state().stopped,1);
  assert.equal(fence.state().generation,0);
  assert.equal(fence.verifyAudit(),true);
  assert.equal(fence.reserve('org','a'.repeat(64),0),false);
  assert.equal(fence.transition(false,0),true);
  assert.equal(fence.reserve('org','a'.repeat(64),1),true);
 }finally{fence?.close();rmSync(dir,{recursive:true,force:true});}
});
