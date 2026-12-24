import {verify} from 'node:crypto';
// A receipt authenticates a report, not the truth of an external effect.
export function evidenceBytes(p){
 const fields=['v','domain','org','subject','operationDigest','generation','resultDigest','outcome','iat'];
 if(!p||Object.keys(p).length!==fields.length||!fields.every(k=>Object.hasOwn(p,k))||p.v!==1||!['domain','org','subject'].every(k=>typeof p[k]==='string'&&p[k].length>0&&p[k].length<=128)||!['operationDigest','resultDigest'].every(k=>typeof p[k]==='string'&&/^[a-f0-9]{64}$/.test(p[k]))||!['generation','iat'].every(k=>Number.isSafeInteger(p[k])&&p[k]>=0)||!['SUCCEEDED','FAILED','UNKNOWN'].includes(p.outcome))throw Error('invalid evidence');
 return Buffer.from(JSON.stringify(['IMPERIAL:execution-evidence:v1',...fields.map(k=>p[k])]));
}
export function verifyExecutionEvidence(envelope,key,expected,now){
 try{
 const p=envelope.payload,bytes=evidenceBytes(p);
 return key?.type==='public'&&key.asymmetricKeyType==='ed25519'&&Number.isSafeInteger(now)&&p.iat<=now&&['domain','org','subject','operationDigest','generation'].every(k=>p[k]===expected[k])&&typeof envelope.signature==='string'&&/^[a-f0-9]{128}$/.test(envelope.signature)&&verify(null,bytes,key,Buffer.from(envelope.signature,'hex'));
 }catch{return false;}
}
