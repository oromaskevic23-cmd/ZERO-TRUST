import {test} from 'node:test';
import assert from 'node:assert/strict';
import {reserveChecked} from '../src/reservation-gate.mjs';
const request={org:'demo',permitId:'a'.repeat(64)};
const good=()=>({ownerStopped:()=>false,identity:()=>true,skills:()=>true,guardian:()=>true,approval:()=>true,audit:()=>true});
for(const name of ['identity','skills','guardian','approval','audit','ownerStopped']){
 test('deny missing or unknown '+name,()=>{
  let calls=0;const c=good();c[name]=()=>undefined;
  assert.equal(reserveChecked(request,c,{reserve:()=>{calls++;return true}}),false);
  assert.equal(calls,0);
 });
}
test('STOP transition before reservation',()=>{
 let n=0;const c=good();c.ownerStopped=()=>++n>1;
 assert.equal(reserveChecked(request,c,{reserve:()=>{throw Error('unexpected')}}),false);
 assert.equal(n,2);
});
test('all checks pass before reservation',()=>{
 assert.equal(reserveChecked(request,good(),{reserve:(org,id)=>org===request.org&&id===request.permitId}),true);
});
test('async check is not accepted',()=>{
 const c=good();c.approval=async()=>true;
 assert.equal(reserveChecked(request,c,{reserve:()=>true}),false);
});
