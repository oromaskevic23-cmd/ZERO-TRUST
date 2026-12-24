import {DatabaseSync} from 'node:sqlite';
import {ensurePrivateDatabaseFile} from './secure-db.mjs';
const valid=s=>typeof s==='string'&&s.length>0&&s.length<=128;
// Trusted host only. Quarantine is a denial control, never an authorization.
// No release API: recovery requires a separately governed protocol.
export class AgentQuarantine {
 #db;
 constructor(path){
  ensurePrivateDatabaseFile(path);this.#db=new DatabaseSync(path);
  this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS agent_quarantine (org TEXT NOT NULL, subject TEXT NOT NULL, PRIMARY KEY(org,subject)) STRICT;');
 }
 quarantine(org,subject){
  try{
   if(!valid(org)||!valid(subject))return false;
   this.#db.prepare('INSERT INTO agent_quarantine VALUES(?,?) ON CONFLICT DO NOTHING').run(org,subject);
   return true;
  }catch{return false;}
 }
 permitsCheck(org,subject){
  try{
   if(!valid(org)||!valid(subject))return false;
   return !this.#db.prepare('SELECT 1 FROM agent_quarantine WHERE org=? AND subject=?').get(org,subject);
  }catch{return false;}
 }
 close(){this.#db.close();}
}
