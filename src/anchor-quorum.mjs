import {verify} from 'node:crypto';
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
export function checkpointBytes(p){
 if(!p||Object.keys(p).length!==6||!['domain','generation','digest','challenge','iat','exp'].every(k=>Object.hasOwn(p,k))||typeof p.domain!=='string'||!p.domain||p.domain.length>128||!Number.isSafeInteger(p.generation)||p.generation<0||!hex(p.digest)||!hex(p.challenge)||!Number.isSafeInteger(p.iat)||!Number.isSafeInteger(p.exp)||p.exp<=p.iat||p.exp-p.iat>60)throw Error('invalid checkpoint');
 return Buffer.from(JSON.stringify(['IMPERIAL:anchor:v1',p.domain,p.generation,p.digest,p.challenge,p.iat,p.exp]));
}
// Expected state, fresh challenge and pinned keys must originate from trusted host.
// This verifier is not consensus, durable non-equivocation or a network service.
export function verifyAnchorQuorum(payload,signatures,keys,expected,now){
 try{
  const p=structuredClone(payload),bytes=checkpointBytes(p);
  if(!(keys instanceof Map)||keys.size!==4||!Array.isArray(signatures)||signatures.length<3||signatures.length>4||!Number.isSafeInteger(now)||now<p.iat||now>=p.exp)return false;
  const fingerprints=new Set();
  for(const [id,key] of keys){
   if(typeof id!=='string'||!id||key.type!=='public'||key.asymmetricKeyType!=='ed25519')return false;
   fingerprints.add(key.export({type:'spki',format:'der'}).toString('hex'));
  }
  if(fingerprints.size!==4||p.domain!==expected.domain||p.generation!==expected.generation||p.digest!==expected.digest||p.challenge!==expected.challenge)return false;
  const seen=new Set();
  for(const s of signatures){
   if(seen.has(s.id)||!keys.has(s.id)||typeof s.signature!=='string'||!/^[a-f0-9]{128}$/.test(s.signature)||!verify(null,bytes,keys.get(s.id),Buffer.from(s.signature,'hex')))return false;
   seen.add(s.id);
  }
  return seen.size>=3;
 }catch{return false;}
}
