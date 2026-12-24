import {test} from 'node:test';
import assert from 'node:assert/strict';
import {revocationBytes} from '../src/revocation.mjs';
const base={v:1,org:'demo',epoch:2,iat:100,exp:150};
for(const [name,revoked] of [['single hole',Array(1)],['mixed hole',['agent',,]],['undefined',[undefined]],['null',[null]],['duplicate',['agent','agent']]]) {
  test('reject '+name,()=>assert.throws(()=>revocationBytes({...base,revoked})));
}
test('canonical order',()=>assert.deepEqual(revocationBytes({...base,revoked:['a','b']}),revocationBytes({...base,revoked:['b','a']})));
