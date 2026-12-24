import {randomBytes} from 'node:crypto';
import {verifyAnchorQuorum,checkpointBytes} from './anchor-quorum.mjs';

// Local synchronous reference collector. Trusted host supplies independently
// authorized checkpoint state, pinned keys and signer interfaces.
export function collectAnchorProof(state,signers,keys,now){
 try{
  if(!(signers instanceof Map)||!Number.isSafeInteger(now))return null;
  const payload=Object.freeze({domain:state.domain,generation:state.generation,digest:state.digest,challenge:randomBytes(32).toString('hex'),iat:now,exp:now+30});
  checkpointBytes(payload);
  const signatures=[];
  for(const id of keys.keys()){
   try{
    const signature=signers.get(id)?.attest(payload);
    const candidate={id,signature};
    // Validate each response independently by collecting only well-formed signatures.
    if(typeof signature==='string'&&/^[a-f0-9]{128}$/.test(signature))signatures.push(candidate);
   }catch{}
  }
  // Try all three-member subsets so one invalid response cannot deny a valid quorum.
  for(let i=0;i<signatures.length;i++)for(let j=i+1;j<signatures.length;j++)for(let k=j+1;k<signatures.length;k++){
   const subset=[signatures[i],signatures[j],signatures[k]];
   if(verifyAnchorQuorum(payload,subset,keys,payload,now))return {payload,signatures:subset};
  }
  return null;
 }catch{return null;}
}
