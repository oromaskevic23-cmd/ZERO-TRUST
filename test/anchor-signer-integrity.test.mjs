import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {generateKeyPairSync,verify} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {AnchorSigner} from '../src/anchor-signer.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';

const payload={domain:'test',generation:5,digest:'a'.repeat(64),challenge:'b'.repeat(64),iat:100,exp:150};
function fixture(fn){
 const dir=mkdtempSync(join(tmpdir(),'anchor-integrity-')),path=join(dir,'anchor.db');
 const keys=generateKeyPairSync('ed25519');
 let a,db;
 try{
   a=new AnchorSigner(path,keys.privateKey,'test',()=>120);
   assert.equal(verify(null,checkpointBytes(payload),keys.publicKey,Buffer.from(a.attest(payload),'hex')),true);
   db=new DatabaseSync(path);
   fn({path,keys,a,db});
 }finally{db?.close();a?.close();rmSync(dir,{recursive:true,force:true});}
}
for(const [name,sql] of [
 ['changed domain',"UPDATE anchor_floor SET domain='other'"],
 ['changed fingerprint',"UPDATE anchor_floor SET fingerprint='other'"],
 ['malformed digest',"UPDATE anchor_floor SET digest='bad'"],
 ['negative generation',"UPDATE anchor_floor SET generation=-2"],
 ['local rollback',"UPDATE anchor_floor SET generation=4"],
 ['same generation equivocation',"UPDATE anchor_floor SET digest=printf('%064d',0)"],
]) test('opened anchor rejects '+name,()=>fixture(({a,db})=>{
 db.exec(sql);
 assert.equal(a.attest({...payload,generation:6}),null);
}));
test('restart must not silently recreate missing durable floor',()=>fixture(({path,keys,db})=>{
 db.exec('DELETE FROM anchor_floor');
 let reopened;
 try{assert.throws(()=>{reopened=new AnchorSigner(path,keys.privateKey,'test',()=>120);});}
 finally{reopened?.close();}
}));
test('restart refuses invalid floor shape',()=>fixture(({path,keys,db})=>{
 db.exec("UPDATE anchor_floor SET generation=-2,digest='bad'");
 let reopened;
 try{assert.throws(()=>{reopened=new AnchorSigner(path,keys.privateKey,'test',()=>120);});}
 finally{reopened?.close();}
}));
test('clock checked again inside write transaction before signing',()=>{
 const dir=mkdtempSync(join(tmpdir(),'anchor-clock-')),path=join(dir,'anchor.db');
 let a,n=0;
 try{
   a=new AnchorSigner(path,generateKeyPairSync('ed25519').privateKey,'test',()=>++n===1?120:150);
   assert.equal(a.attest(payload),null);
 }finally{a?.close();rmSync(dir,{recursive:true,force:true});}
});
test('valid advancing checkpoints from another connection still accepted',()=>fixture(({path,keys,a})=>{
 const b=new AnchorSigner(path,keys.privateKey,'test',()=>120);
 try{
   assert.equal(typeof b.attest({...payload,generation:6}),'string');
   assert.equal(typeof a.attest({...payload,generation:7}),'string');
   assert.equal(b.attest({...payload,generation:6}),null);
 }finally{b.close();}
}));
