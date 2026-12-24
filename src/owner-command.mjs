import {verify} from 'node:crypto';
const fields=['v','domain','action','generation','iat','exp'];
export function ownerCommandBytes(p){
 if(!p||Object.keys(p).length!==fields.length||fields.some(k=>!Object.hasOwn(p,k))||p.v!==1||typeof p.domain!=='string'||!p.domain||p.domain.length>128||!['STOP','RESUME'].includes(p.action)||![p.generation,p.iat,p.exp].every(Number.isSafeInteger)||p.generation<0||p.exp<=p.iat||p.exp-p.iat>60)throw Error('owner command');
 return Buffer.from('IMPERIAL:owner-command:v1\n'+JSON.stringify(fields.map(k=>p[k])));
}
// Trusted host pins the public key and unique deployment domain.
// Raw fence access must remain private to that host.
export function applyOwnerCommand(envelope,key,domain,now,fence){
 try{
  const p=structuredClone(envelope.payload),s=envelope.signature;
  const bytes=ownerCommandBytes(p);
  if(p.domain!==domain||!Number.isSafeInteger(now)||now<p.iat||now>=p.exp||key.type!=='public'||key.asymmetricKeyType!=='ed25519'||typeof s!=='string'||!/^[a-f0-9]{128}$/.test(s)||!verify(null,bytes,key,Buffer.from(s,'hex')))return false;
  return fence.transition(p.action==='STOP',p.generation)===true;
 }catch{return false;}
}
