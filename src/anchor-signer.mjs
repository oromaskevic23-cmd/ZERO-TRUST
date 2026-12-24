import {DatabaseSync} from 'node:sqlite';
import {sign,createPublicKey,createHash} from 'node:crypto';
import {ensurePrivateDatabaseFile} from './secure-db.mjs';
import {checkpointBytes} from './anchor-quorum.mjs';

// Trusted host only. Initial enrollment and storage rollback protection are external.
export class AnchorSigner {
 #db; #key; #domain; #clock;
 constructor(path,key,domain,clock=()=>Math.floor(Date.now()/1000)){
  if(key?.type!=='private'||key.asymmetricKeyType!=='ed25519'||typeof domain!=='string'||!domain||domain.length>128||typeof clock!=='function')throw Error('invalid anchor configuration');
  ensurePrivateDatabaseFile(path);
  this.#key=key;this.#domain=domain;this.#clock=clock;
  const fingerprint=createHash('sha256').update(createPublicKey(key).export({type:'spki',format:'der'})).digest('hex');
  this.#db=new DatabaseSync(path);
  try{
   this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS anchor_floor (id INTEGER PRIMARY KEY CHECK(id=1), domain TEXT NOT NULL, fingerprint TEXT NOT NULL, generation INTEGER NOT NULL, digest TEXT NOT NULL) STRICT;');
   this.#db.prepare('INSERT OR IGNORE INTO anchor_floor VALUES(1,?,?,-1,?)').run(domain,fingerprint,'');
   const row=this.#db.prepare('SELECT * FROM anchor_floor WHERE id=1').get();
   if(row.domain!==domain||row.fingerprint!==fingerprint)throw Error('anchor identity mismatch');
  }catch(e){this.#db.close();throw e;}
 }
 // Caller must independently authorize the checkpoint before requesting a signature.
 attest(payload){
  try{
   const p=structuredClone(payload),bytes=checkpointBytes(p),now=this.#clock();
   if(p.domain!==this.#domain||!Number.isSafeInteger(now)||now<p.iat||now>=p.exp)return null;
   this.#db.exec('BEGIN IMMEDIATE');
   try{
    const row=this.#db.prepare('SELECT generation,digest FROM anchor_floor WHERE id=1').get();
    if(!row||p.generation<row.generation||(p.generation===row.generation&&p.digest!==row.digest))throw Error('conflicting checkpoint');
    const signature=sign(null,bytes,this.#key).toString('hex');
    if(this.#db.prepare('UPDATE anchor_floor SET generation=?,digest=? WHERE id=1').run(p.generation,p.digest).changes!==1)throw Error('missing floor');
    this.#db.exec('COMMIT');return signature;
   }catch{this.#db.exec('ROLLBACK');return null;}
  }catch{return null;}
 }
 close(){this.#db.close();}
}
