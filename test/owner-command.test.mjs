import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {ownerCommandBytes,applyOwnerCommand} from '../src/owner-command.mjs';
const {publicKey,privateKey}=generateKeyPairSync('ed25519');
const p={v:1,domain:'test-deployment',action:'RESUME',generation:0,iat:100,exp:150};
const envelope={payload:p,signature:sign(null,ownerCommandBytes(p),privateKey).toString('hex')};
test('signed owner command and replay',()=>{
 let generation=0;
 const fence={transition:(stopped,g)=>{if(g!==generation)return false;assert.equal(stopped,false);generation++;return true;}};
 assert.equal(applyOwnerCommand(envelope,publicKey,p.domain,120,fence),true);
 assert.equal(applyOwnerCommand(envelope,publicKey,p.domain,120,fence),false);
});
for(const [name,e,key,domain,now] of [
 ['wrong key',envelope,generateKeyPairSync('ed25519').publicKey,p.domain,120],
 ['wrong domain',envelope,publicKey,'other',120],
 ['expired',envelope,publicKey,p.domain,150],
 ['future',envelope,publicKey,p.domain,99],
 ['tampered action',{...envelope,payload:{...p,action:'STOP'}},publicKey,p.domain,120],
 ['missing signature',{payload:p},publicKey,p.domain,120]
]){
 test('deny '+name,()=>{let calls=0;assert.equal(applyOwnerCommand(e,key,domain,now,{transition:()=>{calls++;return true}}),false);assert.equal(calls,0);});
}
