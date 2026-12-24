import {OwnerAuthority} from './owner-authority.mjs';
import {createHash} from 'node:crypto';
const checksRequired=['identity','skills','guardian','approval','isolation','boundary','audit'];
export function reservationChallenge(scope,nonce){
 if(typeof nonce!=='string'||!/^[a-f0-9]{64}$/.test(nonce))throw Error('invalid nonce');
 return createHash('sha256').update(JSON.stringify(['IMPERIAL:reservation:v2',scope.org,scope.subject,scope.permitId,scope.generation,nonce])).digest('hex');
}
// Trusted host reference composition; no external effect or process isolation.
export class EnterpriseReservation {
 #owner; #checks; #protected;
 constructor(path,key,domain,clock,anchor,checks,identityRoot=null){
  if(!anchor||anchor.domain!==domain||checksRequired.some(n=>typeof checks?.[n]!=='function'))throw Error('mandatory security configuration');
  this.#checks=Object.freeze(Object.fromEntries(checksRequired.map(n=>[n,checks[n]])));
  this.#protected=identityRoot!==null;
  this.#owner=new OwnerAuthority(path,key,domain,clock,anchor,true,identityRoot);
 }
 command(envelope){return this.#owner.command(envelope);}
 reserve(request,proof,nonce,identity=null){
  try{
   const {org,subject,permitId,generation}=structuredClone(request);
   if(typeof subject!=='string'||!subject||subject.length>128||typeof org!=='string'||!org||org.length>128||typeof permitId!=='string'||!/^[a-f0-9]{64}$/.test(permitId)||!Number.isSafeInteger(generation)||generation<0)return false;
   if(this.#protected&&identity===null)return false;
   const credentials=identity===null?null:structuredClone({passport:identity.passport,revocation:identity.revocation});
   const scope=Object.freeze({org,subject,permitId,generation}),evidence=structuredClone(proof);
   const state=this.#owner.state();
   if(!state||state.stopped!==0||state.generation!==generation)return false;
   for(const n of checksRequired)if(this.#checks[n](scope)!==true)return false;
   return this.#owner.reserve(org,permitId,generation,evidence,reservationChallenge(scope,nonce),subject,credentials?.revocation?.payload?.epoch??null,credentials);
  }catch{return false;}
 }
 close(){this.#owner.close();}
}
