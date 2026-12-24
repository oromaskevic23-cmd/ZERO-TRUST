import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {passportBytes} from '../src/index.mjs';
import {revocationBytes} from '../src/revocation.mjs';
import {admitIdentity} from '../src/admission.mjs';

const issuer=generateKeyPairSync('ed25519');
const revoker=generateKeyPairSync('ed25519');
const rogue=generateKeyPairSync('ed25519');
const scope={sub:'agent',org:'demo',aud:'worker',cap:'read'};
const pp={v:1,kid:'i',...scope,iat:100,exp:200};
const rp={v:1,org:'demo',epoch:2,iat:100,exp:150,revoked:[]};
const envelope=(payload,bytes,key)=>({payload,signature:sign(null,bytes(payload),key.privateKey).toString('hex')});
const p=envelope(pp,passportBytes,issuer);
const r=envelope(rp,revocationBytes,revoker);
const trust={identityKeys:new Map([['i',issuer.publicKey]]),revocationKey:revoker.publicKey,minimumEpoch:2};
test('positive control',()=>assert.equal(admitIdentity(p,r,trust,scope,120)?.sub,'agent'));
const cases=[
 ['rogue issuer',envelope(pp,passportBytes,rogue),r,trust,scope,120],
 ['rogue revoker',p,envelope(rp,revocationBytes,rogue),trust,scope,120],
 ['tampered passport', {...p,payload:{...pp,exp:300}},r,trust,scope,120],
 ['tampered revocation',p,{...r,payload:{...rp,epoch:3}},trust,scope,120],
 ['foreign organization',p,r,trust,{...scope,org:'other'},120],
 ['wrong audience',p,r,trust,{...scope,aud:'other'},120],
 ['wrong subject',p,r,trust,{...scope,sub:'other'},120],
 ['expired revocation',p,r,trust,scope,151],
 ['expired passport',p,r,trust,scope,201],
 ['missing trust',p,r,null,scope,120],
 ['missing passport',null,r,trust,scope,120],
 ['missing revocation',p,null,trust,scope,120]
];
for(const [name,...args] of cases) test(name,()=>assert.equal(admitIdentity(...args),null));
