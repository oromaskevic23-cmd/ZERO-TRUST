import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {passportBytes} from '../src/index.mjs';
import {revocationBytes} from '../src/revocation.mjs';
import {reserveWithPassport} from '../src/passport-reservation.mjs';
const issuer=generateKeyPairSync('ed25519'),revoker=generateKeyPairSync('ed25519'),rogue=generateKeyPairSync('ed25519');
const pp={v:1,kid:'i',sub:'agent',org:'demo',aud:'worker',cap:'read',iat:100,exp:200};
const rp={v:1,org:'demo',epoch:2,iat:100,exp:150,revoked:[]};
const signed=(payload,bytes,key)=>({payload,signature:sign(null,bytes(payload),key.privateKey).toString('hex')});
const p=signed(pp,passportBytes,issuer),r=signed(rp,revocationBytes,revoker);
const trust={identityKeys:new Map([['i',issuer.publicKey]]),revocationKey:revoker.publicKey,minimumEpoch:2};
const request={org:'demo',subject:'agent',permitId:'a'.repeat(64),generation:1};
const policy={audience:'worker',capability:'read'};
for(const [name,req,pass,rev,pol,now] of [
 ['valid',request,p,r,policy,120],
 ['missing passport',request,null,r,policy,120],
 ['rogue issuer',request,signed(pp,passportBytes,rogue),r,policy,120],
 ['subject substitution',{...request,subject:'other'},p,r,policy,120],
 ['organization substitution',{...request,org:'other'},p,r,policy,120],
 ['capability substitution',request,p,r,{...policy,capability:'write'},120],
 ['revoked',request,p,signed({...rp,revoked:['agent']},revocationBytes,revoker),policy,120],
 ['expired revocation',request,p,r,policy,151],
 ['rollback',request,p,signed({...rp,epoch:1},revocationBytes,revoker),policy,120]
])test(name,()=>{
 let calls=0;const gate={reserve(scope){calls++;assert.deepEqual(scope,request);return true;}};
 const expected=name==='valid';
 assert.equal(reserveWithPassport(gate,req,pass,rev,trust,pol,null,null,now),expected);
 assert.equal(calls,Number(expected));
});
