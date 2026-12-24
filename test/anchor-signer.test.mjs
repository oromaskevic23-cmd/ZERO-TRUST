import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,verify} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {AnchorSigner} from '../src/anchor-signer.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';
test('anchor rejects rollback and equivocation across connections and restart',()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-anchor-')),path=join(dir,'anchor.db');
 const {privateKey,publicKey}=generateKeyPairSync('ed25519');
 const p={domain:'test',generation:3,digest:'a'.repeat(64),challenge:'b'.repeat(64),iat:100,exp:150};
 let a,b;
 try{
 a=new AnchorSigner(path,privateKey,'test',()=>120);
 b=new AnchorSigner(path,privateKey,'test',()=>120);
 assert.equal(verify(null,checkpointBytes(p),publicKey,Buffer.from(a.attest(p),'hex')),true);
 assert.equal(b.attest({...p,digest:'c'.repeat(64)}),null);
 assert.equal(b.attest({...p,generation:2}),null);
 assert.equal(typeof b.attest({...p,challenge:'d'.repeat(64)}),'string');
 assert.equal(typeof b.attest({...p,generation:4}),'string');
 a.close();a=undefined;b.close();b=undefined;
 a=new AnchorSigner(path,privateKey,'test',()=>120);
 assert.equal(a.attest(p),null);
 assert.equal(a.attest({...p,generation:4,digest:'c'.repeat(64)}),null);
 assert.equal(a.attest({...p,generation:4,domain:'other'}),null);
 assert.throws(()=>new AnchorSigner(path,generateKeyPairSync('ed25519').privateKey,'test'));
 }finally{a?.close();b?.close();rmSync(dir,{recursive:true,force:true});}
});
