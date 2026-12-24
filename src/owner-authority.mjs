import {StopFence} from './stop-fence.mjs';
import {applyOwnerCommand} from './owner-command.mjs';

// Trusted host constructs this facade. Not an OS/process isolation boundary.
export class OwnerAuthority {
 #fence; #key; #domain; #clock;
 constructor(path,key,domain,clock=()=>Math.floor(Date.now()/1000),anchor=null,requireSubject=false,identityRoot=null,executionRoot=null){
  if(key?.type!=='public'||key.asymmetricKeyType!=='ed25519'||typeof domain!=='string'||!domain||domain.length>128||typeof clock!=='function')throw Error('invalid trust configuration');
  this.#key=key;this.#domain=domain;this.#clock=clock;
  this.#fence=new StopFence(path,anchor,requireSubject,identityRoot,executionRoot);
 }
 command(envelope){
  try{return applyOwnerCommand(envelope,this.#key,this.#domain,this.#clock(),this.#fence);}catch{return false;}
 }
 state(){return this.#fence.state();}
 reserve(org,id,generation,proof,challenge,subject=null,epoch=null,identity=null,operationDigest=null,execution=null){return this.#fence.reserve(org,id,generation,proof,challenge,subject,epoch,identity,null,operationDigest,execution);}
 close(){this.#fence.close();}
}
