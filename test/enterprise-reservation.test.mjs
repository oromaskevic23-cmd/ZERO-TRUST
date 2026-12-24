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
test('enterprise reservation requires all controls and permit-bound quorum',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-enterprise-')),path=join(dir,'state.db');
 const owner=generateKeyPairSync('ed25519'),pairs=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
 const anchor={domain:'test',clock:()=>120,keys:new Map(pairs.map((p,i)=>[String(i),p.publicKey]))};
 let denied='',gate,db;
 const names=['identity','skills','guardian','approval','isolation','boundary','audit'];
 const checks=Object.fromEntries(names.map(n=>[n,()=>denied!==n]));
 const scope={org:'org',subject:'agent1',permitId:'a'.repeat(64),generation:1},nonce='b'.repeat(64);
 try{
 assert.throws(()=>new EnterpriseReservation(path,owner.publicKey,'test',()=>120,null,checks));
 gate=new EnterpriseReservation(path,owner.publicKey,'test',()=>120,anchor,checks);
 const p={v:1,domain:'test',action:'RESUME',generation:0,iat:100,exp:150};
 assert.equal(gate.command({payload:p,signature:sign(null,ownerCommandBytes(p),owner.privateKey).toString('hex')}),true);
 db=new DatabaseSync(path);
 const digest=db.prepare('SELECT digest FROM stop_audit WHERE generation=1').get().digest;
 const payload={domain:'test',generation:1,digest,challenge:reservationChallenge(scope,nonce),iat:100,exp:150};
 const proof={payload,signatures:pairs.slice(0,3).map((k,i)=>({id:String(i),signature:sign(null,checkpointBytes(payload),k.privateKey).toString('hex')}))};
 for(const n of names){denied=n;assert.equal(gate.reserve(scope,proof,nonce),false);}
 denied='';
 assert.equal(gate.reserve({...scope,subject:undefined},proof,nonce),false);
 assert.equal(gate.reserve({...scope,subject:'agent2'},proof,nonce),false);
 assert.equal(gate.reserve({...scope,permitId:'c'.repeat(64)},proof,nonce),false);
 assert.equal(gate.reserve(scope,proof,nonce),true);
 assert.equal(gate.reserve(scope,proof,nonce),false);
 }finally{db?.close();gate?.close();rmSync(dir,{recursive:true,force:true});}
});
