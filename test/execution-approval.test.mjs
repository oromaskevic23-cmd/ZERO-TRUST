import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {operationDigest,approvalBytes,verifyExecutionApproval} from '../src/execution-approval.mjs';
test('execution approval binds exact operation, domain, generation and freshness',()=>{
 const key=generateKeyPairSync('ed25519'),rogue=generateKeyPairSync('ed25519');
 const op={v:1,org:'org',subject:'agent',resource:'record',action:'read',payloadDigest:'a'.repeat(64),nonce:'b'.repeat(64)};
 const payload={v:1,domain:'test',operationDigest:operationDigest(op),generation:1,iat:100,exp:150};
 const envelope={payload,signature:sign(null,approvalBytes(payload),key.privateKey).toString('hex')};
 const check=(o=op,e=envelope,k=key.publicKey,d='test',g=1,n=120)=>verifyExecutionApproval(o,e,k,d,g,n);
 assert.equal(check(),true);
 for(const [field,value] of Object.entries({org:'other',subject:'other',resource:'other',action:'write',payloadDigest:'c'.repeat(64),nonce:'d'.repeat(64)}))assert.equal(check({...op,[field]:value}),false);
 assert.equal(check({...op,extra:true}),false);
 assert.equal(check(op,envelope,rogue.publicKey),false);
 assert.equal(check(op,envelope,key.publicKey,'other'),false);
 assert.equal(check(op,envelope,key.publicKey,'test',2),false);
 assert.equal(check(op,envelope,key.publicKey,'test',1,150),false);
 assert.equal(check(op,{...envelope,signature:'0'.repeat(128)}),false);
});
