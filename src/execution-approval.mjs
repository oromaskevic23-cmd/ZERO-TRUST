import {createHash,verify} from 'node:crypto';
// Trusted host supplies pinned approval key and clock. No execution authority.
export function operationDigest(p){
 const fields=['v','org','subject','resource','action','payloadDigest','nonce'];
 if(!p||Object.keys(p).length!==fields.length||!fields.every(k=>Object.hasOwn(p,k))||p.v!==1||!['org','subject','resource','action'].every(k=>typeof p[k]==='string'&&p[k].length>0&&p[k].length<=128)||!['payloadDigest','nonce'].every(k=>typeof p[k]==='string'&&/^[a-f0-9]{64}$/.test(p[k])))throw Error('invalid operation');
 return createHash('sha256').update(JSON.stringify(['IMPERIAL:operation:v1',...fields.map(k=>p[k])])).digest('hex');
}
export function approvalBytes(p){
 const fields=['v','domain','operationDigest','generation','iat','exp'];
 if(!p||Object.keys(p).length!==fields.length||!fields.every(k=>Object.hasOwn(p,k))||p.v!==1||typeof p.domain!=='string'||!p.domain||p.domain.length>128||typeof p.operationDigest!=='string'||!/^[a-f0-9]{64}$/.test(p.operationDigest)||!['generation','iat','exp'].every(k=>Number.isSafeInteger(p[k])&&p[k]>=0)||p.exp<=p.iat||p.exp-p.iat>60)throw Error('invalid approval');
 return Buffer.from(JSON.stringify(['IMPERIAL:execution-approval:v1',...fields.map(k=>p[k])]));
}
export function verifyExecutionApproval(operation,envelope,key,domain,generation,now){
 try{
 const p=envelope.payload,bytes=approvalBytes(p);
 return key?.type==='public'&&key.asymmetricKeyType==='ed25519'&&Number.isSafeInteger(now)&&p.domain===domain&&p.generation===generation&&p.iat<=now&&now<p.exp&&p.operationDigest===operationDigest(operation)&&typeof envelope.signature==='string'&&/^[a-f0-9]{128}$/.test(envelope.signature)&&verify(null,bytes,key,Buffer.from(envelope.signature,'hex'));
 }catch{return false;}
}
