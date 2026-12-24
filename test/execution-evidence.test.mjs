import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {evidenceBytes,verifyExecutionEvidence} from '../src/execution-evidence.mjs';
test('signed receipt authenticates exact report and expected operation',()=>{
 const key=generateKeyPairSync('ed25519'),rogue=generateKeyPairSync('ed25519');
 const payload={v:1,domain:'test',org:'demo',subject:'agent',operationDigest:'a'.repeat(64),generation:1,resultDigest:'b'.repeat(64),outcome:'SUCCEEDED',iat:120};
 const envelope={payload,signature:sign(null,evidenceBytes(payload),key.privateKey).toString('hex')};
 const check=(e=envelope,k=key.publicKey,x=payload,n=120)=>verifyExecutionEvidence(e,k,x,n);
 assert.equal(check(),true);
 for(const [field,value] of Object.entries({domain:'other',org:'other',subject:'other',operationDigest:'c'.repeat(64),generation:2,resultDigest:'d'.repeat(64),outcome:'FAILED',iat:119}))assert.equal(check({...envelope,payload:{...payload,[field]:value}}),false);
 assert.equal(check(envelope,rogue.publicKey),false);
 assert.equal(check(envelope,key.publicKey,{...payload,generation:2}),false);
 assert.equal(check(envelope,key.publicKey,payload,119),false);
 assert.equal(check({...envelope,signature:'0'.repeat(128)}),false);
});
