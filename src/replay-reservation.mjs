import {DatabaseSync} from 'node:sqlite';
import {ensurePrivateDatabaseFile} from './secure-db.mjs';

// Local replay reservation only. Caller must verify permit and STOP first.
// A reservation is not authorization and does not execute an external effect.
export class ReplayReservation {
  #db;
  constructor(path) {
    ensurePrivateDatabaseFile(path);
    this.#db=new DatabaseSync(path);
    this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS replay_reservation (org TEXT NOT NULL, permit_id TEXT NOT NULL, PRIMARY KEY(org,permit_id)) STRICT;');
  }
  reserve(org,id) {
    try {
      if(typeof org!=='string'||!org||org.length>128||typeof id!=='string'||!/^[a-f0-9]{64}$/.test(id))return false;
      return this.#db.prepare('INSERT INTO replay_reservation(org,permit_id) VALUES(?,?) ON CONFLICT(org,permit_id) DO NOTHING').run(org,id).changes===1;
    }catch{return false;}
  }
  close(){this.#db.close();}
}
