// UPST owns a separate instance; common key/signing behavior is shared with RPST.
import {createOciExchange,normalizeOciPublicKey} from './oci-exchange.js';
const exchange=createOciExchange({flow:'upst',label:'UPST',name:'Upst'});
export const bindUpst=exchange.bind,forgetUpstKeys=exchange.forgetKeys,generateUpstKey=exchange.generateKey;
export const renderUpstKeys=exchange.renderKeys,downloadUpstPrivateKey=exchange.downloadKey,renderUpstJwt=exchange.renderJwt;
export const getUpstJwtViaPlayground=exchange.getJwtViaPlayground,usePlaygroundTokenForUpst=exchange.usePlaygroundToken;
export const exchangeUpst=exchange.exchange,renderUpstDestination=exchange.renderDestination;
export const canSignUpstApi=exchange.canSign,signUpstApiRequest=exchange.sign;
export const normalizeUpstPublicKey=normalizeOciPublicKey;
