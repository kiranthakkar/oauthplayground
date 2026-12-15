// RPST parameters and state are independent of UPST, including keys and API results.
import {$} from './dom.js';
import {decodeJwt} from './components/tokens.js';
import {createOciExchange} from './oci-exchange.js';
const validType=value=>typeof value==='string'&&Boolean(value)&&value.length<=255&&!/[\s\x00-\x1f\x7f]/.test(value);
export function rpstParameters(subjectToken){
  const resType=$('#rpstResType').value.trim(),rpstExp=$('#rpstExpiry').value.trim();
  if(resType&&!validType(resType))throw Error('res_type must be one resource subtype of at most 255 characters.');
  if(!resType){let claim;try{claim=decodeJwt(subjectToken).payload.res_type;}catch{}if(!validType(claim))throw Error('Enter res_type when the source JWT does not contain a resource subtype.');}
  if(rpstExp&&(!/^[0-9]+$/.test(rpstExp)||Number(rpstExp)<20||Number(rpstExp)>720))throw Error('rpst_exp must be a whole number from 20 to 720 minutes, or blank for the provider default.');
  return {...(resType?{resType}:{}),...(rpstExp?{rpstExp:Number(rpstExp)}:{})};
}
const exchange=createOciExchange({flow:'rpst',label:'RPST',name:'Rpst',parameters:rpstParameters});
export const bindRpst=exchange.bind,forgetRpstKeys=exchange.forgetKeys,generateRpstKey=exchange.generateKey;
export const downloadRpstPrivateKey=exchange.downloadKey,renderRpstJwt=exchange.renderJwt;
export const getRpstJwtViaPlayground=exchange.getJwtViaPlayground,usePlaygroundTokenForRpst=exchange.usePlaygroundToken;
export const exchangeRpst=exchange.exchange,renderRpstDestination=exchange.renderDestination;
export const canSignRpstApi=exchange.canSign,signRpstApiRequest=exchange.sign;
