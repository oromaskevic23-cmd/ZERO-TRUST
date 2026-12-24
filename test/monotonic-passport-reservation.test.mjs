import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {passportBytes} from '../src/index.mjs';
import {revocationBytes} from '../src/revocation.mjs';
import {MonotonicPassportReservation} from '../src/passport-reservation.mjs';
test('newer revocation persists and older signed snapshot cannot restore access',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-monotonic-')),path=join(dir,'state.db');
 const issuer=generateKeyPairSync('ed25519'),revoker=generateKeyPairSync('ed25519');
 const signed=(payload,bytes,key)=>({payload,signature:sign(null,bytes(payload),key.privateKey).toString('hex')});
 const p=signed({v:1,kid:'i',sub:'agent',org:'demo',aud:'worker',cap:'read',iat:100,exp:200},passportBytes,issuer);
 const snapshot=(epoch,revoked)=>signed({v:1,org:'demo',epoch,iat:100,exp:150,revoked},revocationBytes,revoker);
 const old=snapshot(2,[]),next=snapshot(3,['agent']);
 const trust={identityKeys:new Map([['i',issuer.publicKey]]),revocationKey:revoker.publicKey,minimumEpoch:2};
 const request={org:'demo',subject:'agent',permitId:'a'.repeat(64),generation:1};
 let calls=0,g;const open=()=>new MonotonicPassportReservation(path,{reserve(){calls++;return true;}},trust,{audience:'worker',capability:'read'},()=>120);
 try{
 g=open();assert.equal(g.reserve(request,p,old),true);
 assert.equal(g.reserve(request,p,next),false);
 assert.equal(g.reserve(request,p,old),false);
 g.close();g=open();
 assert.equal(g.reserve(request,p,old),false);
 assert.equal(g.reserve(request,p,snapshot(3,[])),false);
 assert.equal(calls,1);
 }finally{g?.close();rmSync(dir,{recursive:true,force:true});}
});
