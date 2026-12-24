import {DatabaseSync} from 'node:sqlite';
import {ensurePrivateDatabaseFile} from './secure-db.mjs';

// Trusted host only. Local reservation fence, not an external effect fence.
// Starts stopped; generation changes invalidate previously issued permits.
export class StopFence {
 #db;
 constructor(path){
  ensurePrivateDatabaseFile(path);
  this.#db=new DatabaseSync(path);
  this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS stop_fence (id INTEGER PRIMARY KEY CHECK(id=1), stopped INTEGER NOT NULL CHECK(stopped IN (0,1)), generation INTEGER NOT NULL CHECK(generation>=0)) STRICT; INSERT OR IGNORE INTO stop_fence VALUES(1,1,0); CREATE TABLE IF NOT EXISTS fenced_reservation (org TEXT NOT NULL, permit_id TEXT NOT NULL, PRIMARY KEY(org,permit_id)) STRICT;');
 }
 state(){try{return this.#db.prepare('SELECT stopped,generation FROM stop_fence WHERE id=1').get()??null;}catch{return null;}}
 // Caller must authenticate Owner authority independently.
 transition(stopped,expectedGeneration){
  try{
   if(typeof stopped!=='boolean'||!Number.isSafeInteger(expectedGeneration)||expectedGeneration<0||expectedGeneration>=Number.MAX_SAFE_INTEGER)return false;
   return this.#db.prepare('UPDATE stop_fence SET stopped=?, generation=generation+1 WHERE id=1 AND generation=?').run(Number(stopped),expectedGeneration).changes===1;
  }catch{return false;}
 }
 reserve(org,id,generation){
  try{
   if(typeof org!=='string'||!org||org.length>128||typeof id!=='string'||!/^[a-f0-9]{64}$/.test(id)||!Number.isSafeInteger(generation)||generation<0)return false;
   return this.#db.prepare('INSERT INTO fenced_reservation(org,permit_id) SELECT ?,? FROM stop_fence WHERE id=1 AND stopped=0 AND generation=? ON CONFLICT(org,permit_id) DO NOTHING').run(org,id,generation).changes===1;
  }catch{return false;}
 }
 close(){this.#db.close();}
}
