import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EnterpriseReservation,reservationChallenge} from '../src/enterprise-reservation.mjs';
import {ownerCommandBytes} from '../src/owner-command.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';

const names=['identity','skills','guardian','approval','isolation','boundary','audit'];
function fixture(run){
 const dir=mkdtempSync(join(tmpdir(),'zt-fault-')),path=join(dir,'state.db');
 const owner=generateKeyPairSync('ed25519'),pairs=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
 const anchor={domain:'test',clock:()=>120,keys:new Map(pairs.map((p,i)=>[String(i),p.publicKey]))};
 let gate,peer,db,inject=()=>true;
 const checks=Object.fromEntries(names.map(n=>[n,s=>inject(n,s)]));
 const command=(action,generation)=>{
  const payload={v:1,domain:'test',action,generation,iat:100,exp:150};
  return {payload,signature:sign(null,ownerCommandBytes(payload),owner.privateKey).toString('hex')};
 };
 try{
  gate=new EnterpriseReservation(path,owner.publicKey,'test',()=>120,anchor,checks);
  peer=new EnterpriseReservation(path,owner.publicKey,'test',()=>120,anchor,checks);
  assert.equal(gate.command(command('RESUME',0)),true);
  db=new DatabaseSync(path);
  const scope={org:'org',subject:'agent1',permitId:'a'.repeat(64),generation:1},nonce='b'.repeat(64);
  const payload={domain:'test',generation:1,digest:db.prepare('SELECT digest FROM stop_audit WHERE generation=1').get().digest,challenge:reservationChallenge(scope,nonce),iat:100,exp:150};
  const proof={payload,signatures:pairs.slice(0,3).map((k,i)=>({id:String(i),signature:sign(null,checkpointBytes(payload),k.privateKey).toString('hex')}))};
  run({gate,peer,db,scope,nonce,proof,command,setInject:f=>{inject=f;}});
 }finally{db?.close();peer?.close();gate?.close();rmSync(dir,{recursive:true,force:true});}
}
for(const name of names)test(name+' fails closed on exception, unknown and async response',()=>fixture(({gate,scope,proof,nonce,setInject})=>{
 for(const fault of [()=>{throw Error('injected');},()=>undefined,()=>Promise.resolve(true),()=>1]){
  setInject(n=>n===name?fault():true);
  assert.equal(gate.reserve(scope,proof,nonce),false);
 }
 setInject(()=>true);
 assert.equal(gate.reserve(scope,proof,nonce),true);
}));
test('STOP committed by second connection during checks denies reservation',()=>fixture(({gate,peer,scope,proof,nonce,command,setInject})=>{
 setInject(n=>{if(n==='audit')assert.equal(peer.command(command('STOP',1)),true);return true;});
 assert.equal(gate.reserve(scope,proof,nonce),false);
}));
test('audit deletion during checks denies reservation',()=>fixture(({gate,db,scope,proof,nonce,setInject})=>{
 setInject(n=>{if(n==='audit')db.exec('DELETE FROM stop_audit');return true;});
 assert.equal(gate.reserve(scope,proof,nonce),false);
}));
test('two open handles cannot consume the same proof twice',()=>fixture(({gate,peer,scope,proof,nonce})=>{
 assert.equal(gate.reserve(scope,proof,nonce),true);
 assert.equal(peer.reserve(scope,proof,nonce),false);
}));
