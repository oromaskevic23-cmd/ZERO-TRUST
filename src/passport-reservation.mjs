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
