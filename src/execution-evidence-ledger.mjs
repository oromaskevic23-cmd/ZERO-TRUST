import {verifyAnchorQuorum} from './anchor-quorum.mjs';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {ensurePrivateDatabaseFile} from './secure-db.mjs';
import {evidenceBytes,verifyExecutionEvidence} from './execution-evidence.mjs';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const genesis='0'.repeat(64);
// Trusted host only. Local tamper evidence; not external immutability.
export class ExecutionEvidenceLedger {
 #db; #key; #domain; #clock; #fingerprint; #anchors=null; #anchorFingerprint=null;
 constructor(path,key,domain,clock,anchors=null){
  if(key?.type!=='public'||key.asymmetricKeyType!=='ed25519'||typeof domain!=='string'||!domain||domain.length>128||typeof clock!=='function')throw Error('invalid ledger root');
  this.#key=key;this.#domain=domain;this.#clock=clock;
  this.#fingerprint=hash(['IMPERIAL:evidence-root:v1',domain,key.export({type:'spki',format:'der'}).toString('hex')]);
  if(anchors!==null){
   if(!(anchors instanceof Map)||anchors.size!==4||domain.length>119)throw Error('invalid anchors');
   const entries=[...anchors].map(([id,k])=>{if(typeof id!=='string'||!id||k?.type!=='public'||k.asymmetricKeyType!=='ed25519')throw Error('invalid anchor');return [id,k.export({type:'spki',format:'der'}).toString('hex')];});
   if(new Set(entries.map(e=>e[1])).size!==4)throw Error('duplicate anchor');
   this.#anchors=new Map(anchors);this.#anchorFingerprint=hash(['IMPERIAL:evidence-anchor-root:v1',domain,entries.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]);
  }
  ensurePrivateDatabaseFile(path);this.#db=new DatabaseSync(path);
  try{
   this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS evidence_anchor_policy (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS evidence_anchor_challenge (challenge TEXT PRIMARY KEY) STRICT; CREATE TABLE IF NOT EXISTS evidence_root (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS execution_evidence (seq INTEGER PRIMARY KEY, org TEXT NOT NULL, permit_id TEXT NOT NULL, receipt TEXT NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL, UNIQUE(org,permit_id)) STRICT; BEGIN IMMEDIATE');
   this.#db.prepare('INSERT OR IGNORE INTO evidence_root VALUES(1,?)').run(this.#fingerprint);
   if(this.#anchors)this.#db.prepare('INSERT OR IGNORE INTO evidence_anchor_policy VALUES(1,?)').run(this.#anchorFingerprint);
   if(!this.verify())throw Error('ledger integrity');
   this.#db.exec('COMMIT');
  }catch(e){this.#db.close();throw e;}
 }
 #anchorMatches(){return (this.#db.prepare('SELECT fingerprint FROM evidence_anchor_policy WHERE id=1').get()?.fingerprint??null)===this.#anchorFingerprint;}
 verify(){
  try{
   if(!this.#anchorMatches())return false;
   if(this.#db.prepare('SELECT fingerprint FROM evidence_root WHERE id=1').get()?.fingerprint!==this.#fingerprint)return false;
   let seq=0,previous=genesis;
   for(const row of this.#db.prepare('SELECT * FROM execution_evidence ORDER BY seq').all()){
    const e=JSON.parse(row.receipt),p=e.payload;
    if(row.seq!==++seq||row.previous!==previous||row.org!==p.org||row.permit_id!==p.operationDigest||!verifyExecutionEvidence(e,this.#key,{...p,domain:this.#domain},this.#clock())||row.digest!==hash(['IMPERIAL:evidence-chain:v1',seq,previous,evidenceBytes(p).toString('hex'),e.signature]))return false;
    previous=row.digest;
   }
   return true;
  }catch{return false;}
 }
 append(envelope,proof=null,challenge=null){
  try{
   const e=structuredClone(envelope),p=e.payload;
   this.#db.exec('BEGIN IMMEDIATE');
   try{
    if(!this.verify()||!verifyExecutionEvidence(e,this.#key,{...p,domain:this.#domain},this.#clock()))throw Error('invalid receipt');
    if(this.#anchors){
     const head=this.#db.prepare('SELECT seq,digest FROM execution_evidence ORDER BY seq DESC LIMIT 1').get();
     if(!verifyAnchorQuorum(proof?.payload,proof?.signatures,this.#anchors,{domain:'evidence:'+this.#domain,generation:head?.seq??0,digest:head?.digest??genesis,challenge},this.#clock()))throw Error('anchor required');
     if(this.#db.prepare('INSERT INTO evidence_anchor_challenge VALUES(?) ON CONFLICT DO NOTHING').run(challenge).changes!==1)throw Error('replay');
    }
    const claim=this.#db.prepare('SELECT c.generation,o.subject FROM execution_claim c JOIN execution_outbox o ON c.org=o.org AND c.permit_id=o.permit_id AND c.generation=o.generation WHERE c.org=? AND c.permit_id=?').get(p.org,p.operationDigest);
    if(!claim||claim.generation!==p.generation||claim.subject!==p.subject)throw Error('unregistered claim');
    const head=this.#db.prepare('SELECT seq,digest FROM execution_evidence ORDER BY seq DESC LIMIT 1').get(),seq=(head?.seq??0)+1,previous=head?.digest??genesis;
    this.#db.prepare('INSERT INTO execution_evidence VALUES(?,?,?,?,?,?)').run(seq,p.org,p.operationDigest,JSON.stringify(e),previous,hash(['IMPERIAL:evidence-chain:v1',seq,previous,evidenceBytes(p).toString('hex'),e.signature]));
    this.#db.exec('COMMIT');return true;
   }catch{this.#db.exec('ROLLBACK');return false;}
  }catch{return false;}
 }
 // Caller supplies independently pinned keys and a fresh challenge.
 // Exact head comparison; no claim of independent anchor deployment.
 verifyAnchored(proof,keys,challenge){
  try{
   this.#db.exec('BEGIN');
   try{
    if(!this.verify())throw Error('integrity');
    const head=this.#db.prepare('SELECT seq,digest FROM execution_evidence ORDER BY seq DESC LIMIT 1').get();
    const domain='evidence:'+this.#domain;
    const result=verifyAnchorQuorum(proof?.payload,proof?.signatures,this.#anchors??keys,{domain,generation:head?.seq??0,digest:head?.digest??genesis,challenge},this.#clock());
    this.#db.exec('COMMIT');return result;
   }catch{this.#db.exec('ROLLBACK');return false;}
  }catch{return false;}
 }
 close(){this.#db.close();}
}
