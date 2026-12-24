import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createPublicKey} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {EnterpriseReservation,reservationChallenge} from '../src/enterprise-reservation.mjs';
import {RevocationFloor} from '../src/revocation-floor.mjs';
import {AgentQuarantine} from '../src/agent-quarantine.mjs';
import {passportBytes} from '../src/index.mjs';
import {revocationBytes} from '../src/revocation.mjs';
import {checkpointBytes} from '../src/anchor-quorum.mjs';
import {ownerCommandBytes} from '../src/owner-command.mjs';
import {spawn} from 'node:child_process';
import {writeFileSync} from 'node:fs';
const url=new URL('../src/enterprise-reservation.mjs',import.meta.url).href;
const worker=`import {EnterpriseReservation} from ${JSON.stringify(url)};
import {readFileSync} from 'node:fs';import {createPublicKey} from 'node:crypto';
const [path,input]=process.argv.slice(1),d=JSON.parse(readFileSync(input,'utf8')),clock=()=>120;
const anchor={domain:'test',clock,keys:new Map(d.keys.map(([id,k])=>[id,createPublicKey(k)]))};
const root={clock,policy:{audience:'worker',capability:'read'},trust:{identityKeys:new Map([['i',createPublicKey(d.issuer)]]),revocationKey:createPublicKey(d.revoker),minimumEpoch:1}};
const checks=Object.fromEntries(['identity','skills','guardian','approval','isolation','boundary','audit'].map(n=>[n,()=>true]));
const gate=new EnterpriseReservation(path,createPublicKey(d.owner),'test',clock,anchor,checks,root);
let n=0;for(const x of d.items)if(gate.reserve(x.scope,x.proof,x.nonce,x.identity))n++;gate.close();console.log(n);`;
function run(path,input){return new Promise((resolve,reject)=>{const p=spawn(process.execPath,['--input-type=module','-e',worker,path,input]);let out='',err='';p.stdout.on('data',d=>out+=d);p.stderr.on('data',d=>err+=d);p.on('error',reject);p.on('close',code=>code===0?resolve(Number(out.trim())):reject(Error(err)));});}
for(const count of [10,100,1000])test('protected concurrent revocation '+count,{timeout:90000},async()=>{
 const dir=mkdtempSync(join(tmpdir(),'zt-protected-parallel-')),path=join(dir,'state.db');
 const owner=generateKeyPairSync('ed25519'),issuer=generateKeyPairSync('ed25519'),revoker=generateKeyPairSync('ed25519'),pairs=Array.from({length:4},()=>generateKeyPairSync('ed25519'));
 const clock=()=>120,anchor={domain:'test',clock,keys:new Map(pairs.map((p,i)=>[String(i),p.publicKey]))};
 const trust={identityKeys:new Map([['i',issuer.publicKey]]),revocationKey:revoker.publicKey,minimumEpoch:1},root={trust,policy:{audience:'worker',capability:'read'},clock};
 const checks=Object.fromEntries(['identity','skills','guardian','approval','isolation','boundary','audit'].map(n=>[n,()=>true]));
 const signed=(payload,bytes,key)=>({payload,signature:sign(null,bytes(payload),key.privateKey).toString('hex')});
 const snapshot=(epoch,revoked)=>signed({v:1,org:'demo',epoch,iat:100,exp:150,revoked},revocationBytes,revoker);
 const command=(action,generation)=>signed({v:1,domain:'test',action,generation,iat:100,exp:150},ownerCommandBytes,owner);
 let gate,floor,db;
 try{
 gate=new EnterpriseReservation(path,owner.publicKey,'test',clock,anchor,checks,root);floor=new RevocationFloor(path);db=new DatabaseSync(path);
 assert.equal(gate.command(command('RESUME',0)),true);
 const old=snapshot(1,[]),next=snapshot(2,['agent']);
 assert.equal(floor.observe(old,trust,'demo',120),true);
 const digest=db.prepare('SELECT digest FROM stop_audit WHERE generation=1').get().digest;
 const pem=k=>k.export({type:'spki',format:'pem'});
 const groups=Array.from({length:Math.min(8,count)},()=>[]);
 for(let i=0;i<count;i++){const scope={org:'demo',subject:'agent',permitId:(i+1).toString(16).padStart(64,'0'),generation:1},nonce='b'.repeat(64);
 const payload={domain:'test',generation:1,digest,challenge:reservationChallenge(scope,nonce),iat:100,exp:150};
 const proof={payload,signatures:pairs.slice(0,3).map((k,j)=>({id:String(j),signature:sign(null,checkpointBytes(payload),k.privateKey).toString('hex')}))};
 const passport=signed({v:1,kid:'i',sub:'agent',org:'demo',aud:'worker',cap:'read',iat:100,exp:200},passportBytes,issuer);
 groups[i%groups.length].push({scope,nonce,proof,identity:{passport,revocation:old}});}
 const inputs=groups.map((items,i)=>{const file=join(dir,i+'.json');writeFileSync(file,JSON.stringify({items,keys:[...anchor.keys].map(([id,k])=>[id,pem(k)]),owner:pem(owner.publicKey),issuer:pem(issuer.publicKey),revoker:pem(revoker.publicKey)}),{mode:0o600});return file;});
 // Commit revocation before dispatch: all requests have fresh unused permits.
 assert.equal(floor.observe(next,trust,'demo',120),true);
 assert.equal((await Promise.all(inputs.map(input=>run(path,input)))).reduce((a,b)=>a+b,0),0);
 assert.equal(db.prepare('SELECT count(*) AS n FROM fenced_reservation').get().n,0);
 assert.equal(gate.command(command('STOP',1)),true);
 }finally{db?.close();floor?.close();gate?.close();rmSync(dir,{recursive:true,force:true});}
});
