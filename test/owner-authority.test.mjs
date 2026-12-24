import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {OwnerAuthority} from '../src/owner-authority.mjs';
import {ownerCommandBytes} from '../src/owner-command.mjs';
test('signed commands control persistent fence through facade',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-owner-'));
 const {publicKey,privateKey}=generateKeyPairSync('ed25519');
 const domain='test-deployment',id='a'.repeat(64);
 const command=(action,generation)=>{
  const payload={v:1,domain,action,generation,iat:100,exp:150};
  return {payload,signature:sign(null,ownerCommandBytes(payload),privateKey).toString('hex')};
 };
 let a;
 try{
  a=new OwnerAuthority(join(dir,'state.db'),publicKey,domain,()=>120);
  assert.equal(a.transition,undefined);
  assert.equal(a.reserve('org',id,0),false);
  assert.equal(a.command({payload:command('RESUME',0).payload}),false);
  assert.equal(a.command(command('RESUME',0)),true);
  assert.equal(a.command(command('RESUME',0)),false);
  assert.equal(a.reserve('org',id,1),true);
  assert.equal(a.command(command('STOP',1)),true);
  assert.equal(a.reserve('org','b'.repeat(64),2),false);
  a.close();a=undefined;
  a=new OwnerAuthority(join(dir,'state.db'),publicKey,domain,()=>120);
  assert.equal(a.state().stopped,1);
  assert.equal(a.command(command('RESUME',0)),false);
 }finally{a?.close();rmSync(dir,{recursive:true,force:true});}
});
