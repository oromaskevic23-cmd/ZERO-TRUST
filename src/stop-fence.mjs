import {operationDigest as digestOperation,verifyExecutionApproval} from './execution-approval.mjs';
import {admitIdentity} from './admission.mjs';
import {verifyAnchorQuorum} from './anchor-quorum.mjs';
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {ensurePrivateDatabaseFile} from './secure-db.mjs';

// Trusted host only. Local reservation fence, not an external effect fence.
// Starts stopped; generation changes invalidate previously issued permits.
const digest=(generation,stopped,previous)=>createHash('sha256').update(JSON.stringify(['IMPERIAL:stop-audit:v1',generation,stopped,previous])).digest('hex');
export class StopFence {
 #db; #anchor; #identityRoot; #executionRoot; #lastDenial=null;

 constructor(path,anchor=null,requireSubject=false,identityRoot=null,executionRoot=null){
  if(executionRoot!==null){
   const {key,clock}=executionRoot;
   if(!identityRoot||key?.type!=='public'||key.asymmetricKeyType!=='ed25519'||typeof clock!=='function')throw Error('invalid execution root');
   this.#executionRoot={key,clock,fingerprint:createHash('sha256').update(JSON.stringify(['IMPERIAL:execution-root:v1',anchor?.domain,key.export({type:'spki',format:'der'}).toString('hex')])).digest('hex')};
  }
  if(identityRoot!==null){
   const {trust,policy,clock}=identityRoot;
   if(!anchor||!requireSubject||!(trust?.identityKeys instanceof Map)||!trust.identityKeys.size||typeof clock!=='function'||!Number.isSafeInteger(trust.minimumEpoch)||trust.minimumEpoch<0||!['audience','capability'].every(k=>typeof policy?.[k]==='string'&&policy[k].length>0&&policy[k].length<=128))throw Error('invalid identity root');
   const keyHex=k=>{if(k?.type!=='public'||k.asymmetricKeyType!=='ed25519')throw Error('invalid root key');return k.export({type:'spki',format:'der'}).toString('hex');};
   const entries=[...trust.identityKeys].map(([id,k])=>{if(typeof id!=='string'||!id)throw Error('invalid issuer');return [id,keyHex(k)];}).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
   const fingerprint=createHash('sha256').update(JSON.stringify(['IMPERIAL:identity-root:v1',anchor.domain,entries,keyHex(trust.revocationKey),trust.minimumEpoch,policy.audience,policy.capability])).digest('hex');
   this.#identityRoot={trust:{identityKeys:new Map(trust.identityKeys),revocationKey:trust.revocationKey,minimumEpoch:trust.minimumEpoch},policy:{audience:policy.audience,capability:policy.capability},clock,fingerprint};
  }
  if(typeof requireSubject!=='boolean'||(requireSubject&&!anchor))throw Error('invalid identity policy');
  if(anchor!==null){if(!(anchor.keys instanceof Map)||typeof anchor.domain!=='string'||typeof anchor.clock!=='function')throw Error('invalid anchor configuration');this.#anchor={keys:new Map(anchor.keys),domain:anchor.domain,clock:anchor.clock};}
  ensurePrivateDatabaseFile(path);
  this.#db=new DatabaseSync(path);
  this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS stop_fence (id INTEGER PRIMARY KEY CHECK(id=1), stopped INTEGER NOT NULL CHECK(stopped IN (0,1)), generation INTEGER NOT NULL CHECK(generation>=0)) STRICT; INSERT OR IGNORE INTO stop_fence VALUES(1,1,0); CREATE TABLE IF NOT EXISTS execution_root (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS execution_claim (org TEXT NOT NULL, permit_id TEXT NOT NULL, generation INTEGER NOT NULL, PRIMARY KEY(org,permit_id)) STRICT; CREATE TABLE IF NOT EXISTS execution_outbox (org TEXT NOT NULL, permit_id TEXT NOT NULL, subject TEXT NOT NULL, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, operation_digest TEXT NOT NULL, PRIMARY KEY(org,permit_id)) STRICT; CREATE TABLE IF NOT EXISTS local_effect (org TEXT NOT NULL, permit_id TEXT NOT NULL, subject TEXT NOT NULL, generation INTEGER NOT NULL, result_digest TEXT NOT NULL, PRIMARY KEY(org,permit_id)) STRICT; CREATE TABLE IF NOT EXISTS fenced_reservation (org TEXT NOT NULL, permit_id TEXT NOT NULL, PRIMARY KEY(org,permit_id)) STRICT; CREATE TABLE IF NOT EXISTS revocation_floor (org TEXT PRIMARY KEY, issuer TEXT NOT NULL, epoch INTEGER NOT NULL, issued_at INTEGER NOT NULL, revoked_hash TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS identity_root (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS identity_policy (id INTEGER PRIMARY KEY CHECK(id=1)) STRICT; CREATE TABLE IF NOT EXISTS agent_quarantine (org TEXT NOT NULL, subject TEXT NOT NULL, PRIMARY KEY(org,subject)) STRICT; CREATE TABLE IF NOT EXISTS anchor_policy (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL) STRICT; CREATE TABLE IF NOT EXISTS used_anchor_challenge (challenge TEXT PRIMARY KEY) STRICT; CREATE TABLE IF NOT EXISTS stop_audit (generation INTEGER PRIMARY KEY, stopped INTEGER NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL) STRICT;');
  try{
   this.#db.exec('BEGIN IMMEDIATE');
   if(this.#anchor){
    const entries=[...this.#anchor.keys].map(([id,key])=>[id,key.export({type:'spki',format:'der'}).toString('hex')]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
    if(entries.length!==4||entries.some(([id])=>typeof id!=='string'||!id)||new Set(entries.map(e=>e[1])).size!==4||[...this.#anchor.keys.values()].some(k=>k.type!=='public'||k.asymmetricKeyType!=='ed25519')||!this.#anchor.domain||this.#anchor.domain.length>128)throw Error('invalid anchor policy');
    this.#anchor.fingerprint=createHash('sha256').update(JSON.stringify([this.#anchor.domain,entries])).digest('hex');
    this.#db.prepare('INSERT OR IGNORE INTO anchor_policy VALUES(1,?)').run(this.#anchor.fingerprint);
   }
   if(!this.#policyMatches())throw Error('anchor policy mismatch');
   if(this.#identityRoot)this.#db.prepare('INSERT OR IGNORE INTO identity_root VALUES(1,?)').run(this.#identityRoot.fingerprint);
   if(!this.#rootMatches())throw Error('identity root mismatch');
   if(this.#executionRoot)this.#db.prepare('INSERT OR IGNORE INTO execution_root VALUES(1,?)').run(this.#executionRoot.fingerprint);
   if(!this.#executionMatches())throw Error('execution root mismatch');
   if(requireSubject)this.#db.exec('INSERT OR IGNORE INTO identity_policy VALUES(1)');
   this.#db.exec('COMMIT');
  }catch(e){this.#db.close();throw e;}
 }
 #executionMatches(){const row=this.#db.prepare('SELECT fingerprint FROM execution_root WHERE id=1').get();return this.#executionRoot?row?.fingerprint===this.#executionRoot.fingerprint:!row;}
 #rootMatches(){
  const row=this.#db.prepare('SELECT fingerprint FROM identity_root WHERE id=1').get();
  return this.#identityRoot?row?.fingerprint===this.#identityRoot.fingerprint:!row;
 }
 #policyMatches(){
  const row=this.#db.prepare('SELECT fingerprint FROM anchor_policy WHERE id=1').get();
  return this.#anchor?row?.fingerprint===this.#anchor.fingerprint:!row;
 }
 state(){try{return this.#db.prepare('SELECT stopped,generation FROM stop_fence WHERE id=1').get()??null;}catch{return null;}}
 // Caller must authenticate Owner authority independently.
 transition(stopped,expectedGeneration){
  try{
   if(typeof stopped!=='boolean'||!Number.isSafeInteger(expectedGeneration)||expectedGeneration<0||expectedGeneration>=Number.MAX_SAFE_INTEGER)return false;
   this.#db.exec('BEGIN IMMEDIATE');
   try{
    if(!this.verifyAudit())throw Error('audit integrity');
    const old=this.#db.prepare('SELECT digest FROM stop_audit ORDER BY generation DESC LIMIT 1').get();
    if(this.#db.prepare('UPDATE stop_fence SET stopped=?, generation=generation+1 WHERE id=1 AND generation=?').run(Number(stopped),expectedGeneration).changes!==1)throw Error('stale generation');
    const generation=expectedGeneration+1, previous=old?.digest??'0'.repeat(64);
    this.#db.prepare('INSERT INTO stop_audit VALUES(?,?,?,?)').run(generation,Number(stopped),previous,digest(generation,Number(stopped),previous));
    this.#db.exec('COMMIT');return true;
   }catch{this.#db.exec('ROLLBACK');return false;}
  }catch{return false;}
 }
 // Trusted host diagnostics only; never expose to untrusted callers.
 lastDenial(){return this.#lastDenial;}
 reserve(org,id,generation,proof=null,challenge=null,subject=null,revocationEpoch=null,identity=null,resultDigest=null,operationDigest=null,execution=null){
  this.#lastDenial='INVALID_REQUEST';
  let stage='INVALID_REQUEST';
  try{
   if(typeof org!=='string'||!org||org.length>128||typeof id!=='string'||!/^[a-f0-9]{64}$/.test(id)||!Number.isSafeInteger(generation)||generation<0)return false;
   stage='BEGIN';this.#db.exec('BEGIN IMMEDIATE');
   try{
    stage='AUDIT';if(!this.verifyAudit())throw Error('audit integrity');
    stage='POLICY';if(!this.#policyMatches()||!this.#rootMatches()||!this.#executionMatches())throw Error('anchor policy mismatch');
    if(this.#anchor){
     stage='QUORUM';const state=this.state(),head=this.#db.prepare('SELECT digest FROM stop_audit ORDER BY generation DESC LIMIT 1').get();
     if(!state||state.stopped!==0||state.generation!==generation||!head||typeof challenge!=='string'||!verifyAnchorQuorum(proof?.payload,proof?.signatures,this.#anchor.keys,{domain:this.#anchor.domain,generation,digest:head.digest,challenge},this.#anchor.clock()))throw Error('anchor quorum');
     stage='CHALLENGE';if(this.#db.prepare('INSERT INTO used_anchor_challenge VALUES(?) ON CONFLICT DO NOTHING').run(challenge).changes!==1)throw Error('replayed proof');
    }
    stage='IDENTITY';if(subject===null&&this.#db.prepare('SELECT 1 FROM identity_policy WHERE id=1').get())throw Error('subject required');
    stage='REVOCATION';const floor=this.#db.prepare('SELECT epoch FROM revocation_floor WHERE org=?').get(org);
    if(floor&&(!Number.isSafeInteger(revocationEpoch)||revocationEpoch!==floor.epoch))throw Error('revocation epoch mismatch');
    if(revocationEpoch!==null&&!floor)throw Error('revocation floor missing');
    if(this.#identityRoot&&identity===null)throw Error('signed identity required');
    if(identity!==null){
     const {passport,revocation}=identity;
     const {trust,policy}=this.#identityRoot??identity;
     const now=this.#identityRoot?this.#identityRoot.clock():identity.now;
     const claim=admitIdentity(passport,revocation,trust,{org,sub:subject,aud:policy.audience,cap:policy.capability},now);
     const saved=this.#db.prepare('SELECT * FROM revocation_floor WHERE org=?').get(org);
     if(!claim||!saved||claim.epoch!==revocationEpoch||saved.issued_at!==revocation.payload.iat||saved.issuer!==createHash('sha256').update(trust.revocationKey.export({type:'spki',format:'der'})).digest('hex')||saved.revoked_hash!==createHash('sha256').update(JSON.stringify([...revocation.payload.revoked].sort())).digest('hex'))throw Error('identity evidence mismatch');
    }
    stage='QUARANTINE';if(subject!==null&&(typeof subject!=='string'||!subject||subject.length>128||this.#db.prepare('SELECT 1 FROM agent_quarantine WHERE org=? AND subject=?').get(org,subject)))throw Error('agent quarantined');
    if(this.#executionRoot){
     stage='EXECUTION_APPROVAL';const op=execution?.operation;
     if(!op||op.org!==org||op.subject!==subject||operationDigest!==id||digestOperation(op)!==id||!verifyExecutionApproval(op,execution.approval,this.#executionRoot.key,this.#anchor.domain,generation,this.#executionRoot.clock()))throw Error('execution approval required');
    }
    stage='RESERVATION';const reserved=this.#db.prepare('INSERT INTO fenced_reservation(org,permit_id) SELECT ?,? FROM stop_fence WHERE id=1 AND stopped=0 AND generation=? ON CONFLICT(org,permit_id) DO NOTHING').run(org,id,generation).changes===1;
    if(!reserved)throw Error('reservation denied');
    if(resultDigest!==null){
     stage='LOCAL_EFFECT';if(!this.#identityRoot||typeof resultDigest!=='string'||!/^[a-f0-9]{64}$/.test(resultDigest))throw Error('invalid local effect');
     this.#db.prepare('INSERT INTO local_effect VALUES(?,?,?,?,?)').run(org,id,subject,generation,resultDigest);
    }
    if(operationDigest!==null){
     stage='OUTBOX';if(!this.#identityRoot||resultDigest!==null||typeof operationDigest!=='string'||!/^[a-f0-9]{64}$/.test(operationDigest)||id!==operationDigest)throw Error('invalid operation binding');
     this.#db.prepare('INSERT INTO execution_outbox VALUES(?,?,?,?,?,?)').run(org,id,subject,generation,revocationEpoch,operationDigest);
    }
    stage='COMMIT';this.#db.exec('COMMIT');this.#lastDenial=null;return true;
   }catch{this.#lastDenial=stage;this.#db.exec('ROLLBACK');return false;}
  }catch{this.#lastDenial=stage;return false;}
 }
 // Single-use local claim, not permission to perform an external effect.
 claimQueued(operation,approval,identity){
  try{
   if(!this.#executionRoot||!this.#identityRoot)return false;
   const op=structuredClone(operation),a=structuredClone(approval),credentials=structuredClone(identity),id=digestOperation(op);
   this.#db.exec('BEGIN IMMEDIATE');
   try{
    if(!this.verifyAudit()||!this.#policyMatches()||!this.#rootMatches()||!this.#executionMatches())throw Error('policy');
    const state=this.state(),row=this.#db.prepare('SELECT * FROM execution_outbox WHERE org=? AND permit_id=?').get(op.org,id);
    if(!row||!state||state.stopped!==0||state.generation!==row.generation||row.subject!==op.subject||row.operation_digest!==id)throw Error('stale operation');
    if(!verifyExecutionApproval(op,a,this.#executionRoot.key,this.#anchor.domain,state.generation,this.#executionRoot.clock()))throw Error('approval');
    const {trust,policy,clock}=this.#identityRoot,{passport,revocation}=credentials;
    const claim=admitIdentity(passport,revocation,trust,{org:op.org,sub:op.subject,aud:policy.audience,cap:policy.capability},clock());
    const saved=this.#db.prepare('SELECT * FROM revocation_floor WHERE org=?').get(op.org);
    if(!claim||!saved||claim.epoch!==saved.epoch||row.epoch!==saved.epoch||saved.issued_at!==revocation.payload.iat||saved.issuer!==createHash('sha256').update(trust.revocationKey.export({type:'spki',format:'der'})).digest('hex')||saved.revoked_hash!==createHash('sha256').update(JSON.stringify([...revocation.payload.revoked].sort())).digest('hex'))throw Error('revocation');
    if(this.#db.prepare('SELECT 1 FROM agent_quarantine WHERE org=? AND subject=?').get(op.org,op.subject))throw Error('quarantine');
    if(this.#db.prepare('INSERT INTO execution_claim VALUES(?,?,?) ON CONFLICT DO NOTHING').run(op.org,id,state.generation).changes!==1)throw Error('duplicate claim');
    this.#db.exec('COMMIT');return true;
   }catch{this.#db.exec('ROLLBACK');return false;}
  }catch{return false;}
 }
 // Recovery classification only. Never dispatch or retry an uncertain effect.
 recoveryState(org,id){
  try{
   if(!this.#executionRoot||!this.#identityRoot||typeof org!=='string'||!org||typeof id!=='string'||!/^[a-f0-9]{64}$/.test(id))return 'UNKNOWN';
   this.#db.exec('BEGIN');
   try{
    if(!this.verifyAudit()||!this.#policyMatches()||!this.#rootMatches()||!this.#executionMatches())throw Error('integrity');
    const row=this.#db.prepare('SELECT * FROM execution_outbox WHERE org=? AND permit_id=?').get(org,id);
    const claim=this.#db.prepare('SELECT generation FROM execution_claim WHERE org=? AND permit_id=?').get(org,id);
    const state=this.state();
    let result='UNKNOWN';
    if(row&&state&&row.operation_digest===id&&this.#db.prepare('SELECT 1 FROM fenced_reservation WHERE org=? AND permit_id=?').get(org,id)){
     if(claim)result=claim.generation===row.generation?'RECONCILIATION_REQUIRED':'UNKNOWN';
     else if(state.stopped!==0||state.generation!==row.generation||this.#db.prepare('SELECT epoch FROM revocation_floor WHERE org=?').get(org)?.epoch!==row.epoch||this.#db.prepare('SELECT 1 FROM agent_quarantine WHERE org=? AND subject=?').get(org,row.subject))result='BLOCKED';
     else result='REVALIDATION_REQUIRED';
    }
    this.#db.exec('COMMIT');return result;
   }catch{this.#db.exec('ROLLBACK');return 'UNKNOWN';}
  }catch{return 'UNKNOWN';}
 }
 verifyAudit(){
  try{
   const state=this.state();if(!state)return false;
   let generation=0,previous='0'.repeat(64),stopped=1;
   for(const row of this.#db.prepare('SELECT * FROM stop_audit ORDER BY generation').all()){
    if(row.generation!==++generation||![0,1].includes(row.stopped)||row.previous!==previous||row.digest!==digest(generation,row.stopped,previous))return false;
    previous=row.digest;stopped=row.stopped;
   }
   return generation===state.generation&&stopped===state.stopped;
  }catch{return false;}
 }
 close(){this.#db.close();}
}
