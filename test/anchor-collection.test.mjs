import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {AnchorSigner} from '../src/anchor-signer.mjs';
import {collectAnchorProof} from '../src/anchor-collection.mjs';
test('local four-anchor composition',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-collection-'));
 const keys=new Map(),signers=new Map(),opened=[];
 const state={domain:'test',generation:4,digest:'a'.repeat(64)};
 try{
  for(let i=0;i<4;i++){
   const {publicKey,privateKey}=generateKeyPairSync('ed25519');
   keys.set(String(i),publicKey);
   const a=new AnchorSigner(join(dir,String(i)+'.db'),privateKey,'test',()=>120);
   opened.push(a);signers.set(String(i),a);
  }
  const first=collectAnchorProof(state,signers,keys,120);
  assert.equal(first?.signatures.length,3);
  signers.set('0',{attest:()=> '0'.repeat(128)});
  const second=collectAnchorProof(state,signers,keys,120);
  assert.equal(second?.signatures.length,3);
  assert.notEqual(first.payload.challenge,second.payload.challenge);
  assert.equal(collectAnchorProof({...state,generation:3},signers,keys,120),null);
  assert.equal(collectAnchorProof({...state,digest:'c'.repeat(64)},signers,keys,120),null);
  signers.delete('1');
  assert.equal(collectAnchorProof(state,signers,keys,120),null);
 }finally{for(const a of opened)a.close();rmSync(dir,{recursive:true,force:true});}
});
