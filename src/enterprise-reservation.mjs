import {operationDigest} from './execution-approval.mjs';
import {OwnerAuthority} from './owner-authority.mjs';
import {createHash} from 'node:crypto';
const checksRequired=['identity','skills','guardian','approval','isolation','boundary','audit'];
export function reservationChallenge(scope,nonce){
 if(typeof nonce!=='string'||!/^[a-f0-9]{64}$/.test(nonce))throw Error('invalid nonce');
 return createHash('sha256').update(JSON.stringify(['IMPERIAL:reservation:v2',scope.org,scope.subject,scope.permitId,scope.generation,nonce])).digest('hex');
}
// Trusted host reference composition; no external effect or process isolation.
export class EnterpriseReservation {
 #owner; #checks; #protected; #executionRequired;
 constructor(path,key,domain,clock,anchor,checks,identityRoot=null,executionRoot=null){
  if(!anchor||anchor.domain!==domain||checksRequired.some(n=>typeof checks?.[n]!=='function'))throw Error('mandatory security configuration');
  this.#checks=Object.freeze(Object.fromEntries(checksRequired.map(n=>[n,checks[n]])));
  this.#protected=identityRoot!==null;
  this.#executionRequired=executionRoot!==null;
  this.#owner=new OwnerAuthority(path,key,domain,clock,anchor,true,identityRoot,executionRoot);
 }
 command(envelope){return this.#owner.command(envelope);}
 reserve(request,proof,nonce,identity=null,execution=null){
  try{
   const {org,subject,permitId,generation}=structuredClone(request);
   if(typeof subject!=='string'||!subject||subject.length>128||typeof org!=='string'||!org||org.length>128||typeof permitId!=='string'||!/^[a-f0-9]{64}$/.test(permitId)||!Number.isSafeInteger(generation)||generation<0)return false;
   if(this.#protected&&identity===null)return false;
   const credentials=identity===null?null:structuredClone({passport:identity.passport,revocation:identity.revocation});
   const authorization=execution===null?null:structuredClone(execution);
   if(this.#executionRequired&&authorization===null)return false;
   if(authorization!==null&&(!this.#executionRequired||authorization.operation.org!==org||authorization.operation.subject!==subject||operationDigest(authorization.operation)!==permitId))return false;
   const scope=Object.freeze({org,subject,permitId,generation,...(authorization?{resource:authorization.operation.resource,action:authorization.operation.action,payloadDigest:authorization.operation.payloadDigest}: {})}),evidence=structuredClone(proof);
   const state=this.#owner.state();
   if(!state||state.stopped!==0||state.generation!==generation)return false;
   for(const n of checksRequired)if(this.#checks[n](scope)!==true)return false;
   return this.#owner.reserve(org,permitId,generation,evidence,reservationChallenge(scope,nonce),subject,credentials?.revocation?.payload?.epoch??null,credentials,authorization?permitId:null,authorization);
  }catch{return false;}
 }
 close(){this.#owner.close();}
}
