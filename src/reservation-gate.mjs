// Reference composition only. Trusted host supplies synchronous checks.
// Not an execution permit, distributed STOP fence or atomic audit/effect transaction.
export function reserveChecked(request, checks, reservation) {
  try {
    const scope=Object.freeze(structuredClone(request));
    if(typeof scope.org!=='string'||!scope.org||scope.org.length>128||typeof scope.permitId!=='string'||!/^[a-f0-9]{64}$/.test(scope.permitId))return false;
    if(checks.ownerStopped(scope)!==false)return false;
    for(const name of ['identity','skills','guardian','approval','audit']) {
      if(checks[name](scope)!==true)return false;
    }
    if(checks.ownerStopped(scope)!==false)return false;
    return reservation.reserve(scope.org,scope.permitId)===true;
  }catch{return false;}
}
