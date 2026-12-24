import {admitIdentity} from './admission.mjs';
// Trusted host supplies the enterprise gate, trust roots and expected audience/capability.
// This adapter does not replace resource-side enforcement or monotonic revocation storage.
export function reserveWithPassport(gate,request,passport,revocation,trust,policy,proof,nonce,now){
 try{
  const scope=structuredClone(request);
  const expected={sub:scope.subject,org:scope.org,aud:policy.audience,cap:policy.capability};
  if(!admitIdentity(structuredClone(passport),structuredClone(revocation),trust,expected,now))return false;
  return gate.reserve(scope,proof,nonce)===true;
 }catch{return false;}
}

import {RevocationFloor} from './revocation-floor.mjs';
// Trusted host owns gate and trust configuration. Separate transactions:
// a newer revocation may arrive between admission and reservation.
export class MonotonicPassportReservation {
 #floor; #gate; #trust; #policy; #clock;
 constructor(path,gate,trust,policy,clock){
  if(typeof gate?.reserve!=='function'||!(trust?.identityKeys instanceof Map)||trust.revocationKey?.type!=='public'||!Number.isSafeInteger(trust.minimumEpoch)||trust.minimumEpoch<0||typeof clock!=='function'||!policy?.audience||!policy?.capability)throw Error('invalid trust configuration');
  this.#gate=gate;this.#trust={...trust,identityKeys:new Map(trust.identityKeys)};
  this.#policy=Object.freeze({...policy});this.#clock=clock;this.#floor=new RevocationFloor(path);
 }
 reserve(request,passport,revocation,proof,nonce){
  try{
   const scope=structuredClone(request);
   const expected={sub:scope.subject,org:scope.org,aud:this.#policy.audience,cap:this.#policy.capability};
   if(!this.#floor.admit(passport,revocation,this.#trust,expected,this.#clock()))return false;
   return this.#gate.reserve(scope,proof,nonce)===true;
  }catch{return false;}
 }
 close(){this.#floor.close();}
}
