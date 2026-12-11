import {bindOciApiTester,clearOciApiTest} from './components/oci-api-tester.js';
// OCI exchange orchestration. The private CryptoKey is deliberately module-local.
import {$,setStatus} from './dom.js';
import {state} from './state.js';
import {preparePlaygroundFromSource,prepareSourceConnection,switchConnectionContext,connectionError,reportError,connectionFields,contextConnection} from './connections.js';
import {selectFlow} from './playground/flows.js';
import {renderAuthorizationOptions} from './playground/authorization-options.js';
import {requestToken} from './playground/requests.js';
import {tokenDisplay,tokenResultsByFlow,showTokenResult,renderTokenResult,upstHandoffResult,bindUpstHandoff} from './components/tokens.js';
let pair=null,version=0,pending=false,generating=false,issuedResult=null,issuedPair=null,issuedToken=null;
const algorithm={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
const base64=buffer=>btoa(String.fromCharCode(...new Uint8Array(buffer)));
const pem=(buffer,kind)=>'-----BEGIN '+kind+'-----\n'+base64(buffer).match(/.{1,64}/g).join('\n')+'\n-----END '+kind+'-----';
function discardResult(){clearOciApiTest();issuedResult=null;issuedPair=null;issuedToken=null;delete tokenResultsByFlow.upst;if(state.flow==='upst')renderTokenResult();}
function error(message){$('#upstInputStatus').textContent=message;setStatus('Check UPST inputs');}
export function renderUpstKeys(){
  const generated=$('#upstKeyMode').value!=='paste';
  $('#upstGeneratedActions').hidden=!generated;
  $('#upstPublicKey').readOnly=generated;
  $('#downloadUpstPrivateKey').disabled=!pair||pending||generating;
  $('#generateUpstKey').disabled=pending||generating;
  $('#upstKeyMode').disabled=pending||generating;
  $('#clearUpstKey').disabled=pending;
  $('#upstPublicKey').disabled=pending||generating;
  $('#exchangeUpst').disabled=pending||generating;
}
export function forgetUpstKeys(){
  version++;pair=null;issuedResult=null;issuedPair=null;issuedToken=null;clearOciApiTest();$('#upstPublicKey').value='';$('#upstKeyStatus').textContent='Signing key forgotten. Previously downloaded files are unaffected.';renderUpstKeys();
}
export async function generateUpstKey(){
  if(pending||generating)return;
  if((pair||tokenResultsByFlow.upst)&&!confirm('Replace the workload key and clear the previous UPST result? Download the old private key first if needed.'))return;
  discardResult();pair=null;$('#upstPublicKey').value='';const revision=++version;generating=true;renderUpstKeys();$('#upstKeyStatus').textContent='Generating RSA 2048 key pair in this browser…';
  try{
    const created=await crypto.subtle.generateKey({...algorithm,modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},true,['sign','verify']);
    const publicPem=pem(await crypto.subtle.exportKey('spki',created.publicKey),'PUBLIC KEY');
    if(revision!==version)return;
    pair=created;$('#upstPublicKey').value=publicPem;$('#upstKeyStatus').textContent='RSA 2048 key ready. Only the public key is sent. Reload or Clear tokens forgets the private key; download it explicitly if needed.';
  }catch{if(revision===version)$('#upstKeyStatus').textContent='Browser key generation failed. Use a supported browser on the local loopback origin or paste an existing public key.';}
  finally{generating=false;renderUpstKeys();}
}
export async function normalizeUpstPublicKey(value){
  if(typeof value!=='string'||value.length>5000||/PRIVATE/i.test(value))throw Error('Paste only a public RSA key, never a private key.');
  let encoded=value.trim();
  if(encoded.startsWith('-----BEGIN PUBLIC KEY-----')&&encoded.endsWith('-----END PUBLIC KEY-----'))encoded=encoded.slice(26,-24);
  try{
    const data=Uint8Array.from(atob(encoded.replace(/\s/g,'')),char=>char.charCodeAt(0));
    const key=await crypto.subtle.importKey('spki',data,algorithm,true,['verify']);
    if(key.algorithm.modulusLength<2048||key.algorithm.modulusLength>4096)throw Error();
    return pem(await crypto.subtle.exportKey('spki',key),'PUBLIC KEY');
  }catch{throw Error('Provide an RSA 2048–4096-bit public key in PUBLIC KEY PEM or base64 SPKI format.');}
}
export async function downloadUpstPrivateKey(){
  const current=pair;if(!current||pending)return;
  const encoded=pem(await crypto.subtle.exportKey('pkcs8',current.privateKey),'PRIVATE KEY');
  const url=URL.createObjectURL(new Blob([encoded],{type:'application/x-pem-file'}));
  const link=document.createElement('a');link.href=url;link.download='oauth-playground-upst-private-key.pem';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  setStatus('Private key downloaded explicitly. Keep it with the matching UPST.');
}
export function renderUpstJwt(){
  const token=$('#upstSubjectToken').value.trim(),decode=$('#decodeUpstJwt').checked;
  $('#clearUpstJwt').disabled=!token;$('#upstJwtDecoded').hidden=!decode;
  $('#upstJwtDecoded').textContent=decode?(token?tokenDisplay(token,'decoded'):'Paste a signed JWT to decode locally.') : '';
}
export function getUpstJwtViaPlayground(){
  if(!preparePlaygroundFromSource())return;
  const flow=$('#upstSourceGrant').value==='twoleg'?'twoleg':'authcode';
  if(flow==='authcode'){$('#authorizationProtocol').value='oidc';renderAuthorizationOptions(true);}
  selectFlow(flow);setStatus('Source connection ready. Review the grant and scopes, obtain a JWT, then Use token → JWT → UPST. No request was sent.');
}
export function usePlaygroundTokenForUpst(kind){
  const result=upstHandoffResult(kind);if(!result||!prepareSourceConnection(result.connection))return;
  $('#upstSubjectToken').value=result.body[kind];renderUpstJwt();selectFlow('upst');setStatus('JWT and issuing Source connection copied. Target and workload key are unchanged. Review before exchanging.');
}
export async function exchangeUpst(){
  if(pending||generating)return;
  $('#upstInputStatus').textContent='';
  const subjectToken=$('#upstSubjectToken').value.trim();
  if(!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(subjectToken))return error('Provide an encoded signed JWT from the source provider.');
  switchConnectionContext('target');const problem=connectionError();if(problem)return reportError(problem);
  const config={...connectionFields(),flow:'upst'},keyText=$('#upstPublicKey').value,revision=version;
  if(!keyText.trim()||($('#upstKeyMode').value!=='paste'&&!pair))return error('Generate a workload key pair or paste an existing public key.');
  pending=true;renderUpstKeys();
  try{
    const publicKey=await normalizeUpstPublicKey(keyText);
    if(revision!==version)return;
    const response=await requestToken(config,{},'/api/jwt-to-upst',{subjectToken,publicKey},{publish:false});
    if(revision!==version)return;
    clearOciApiTest();issuedResult=null;issuedPair=null;issuedToken=null;
    showTokenResult(response.status,response.body,'upst',response.context);
    if(response.ok&&typeof response.body.token==='string'&&response.body.token&&pair){issuedResult=tokenResultsByFlow.upst;issuedPair=pair;issuedToken=response.body.token;renderTokenResult();}
    if(response.ok&&!response.body.token)error('The target response did not contain a UPST token. Inspect the response and trace.');
  }catch(cause){error(cause.message);}
  finally{pending=false;renderUpstKeys();}
}
export function renderUpstDestination(){const target=contextConnection('target');$('#upstDestination').textContent='Sending to Target: '+(target.tokenEndpoint||'Token endpoint not set')+'. Source settings are used only when obtaining the JWT via Playground.';}
export function canSignUpstApi(result){return Boolean(result&&result===issuedResult&&pair&&pair===issuedPair&&result.body.token===issuedToken);}
export async function signUpstApiRequest(result,value){
  if(!canSignUpstApi(result))throw Error('The matching browser-generated private key is unavailable.');
  let url;
  try{
    if(typeof value!=='string'||value.length>12000||/[\s\x00-\x1f\x7f]/.test(value))throw Error();
    url=new URL(value);
    if(url.protocol!=='https:'||url.username||url.password||value.includes('#'))throw Error();
  }catch{throw Error('Enter an HTTPS OCI API URL without credentials or a fragment.');}
  if(!url.search)url.search='';
  const date=new Date().toUTCString(),signing='date: '+date+'\n(request-target): get '+url.pathname+url.search+'\nhost: '+url.host;
  const key=pair,signature=base64(await crypto.subtle.sign(algorithm,key.privateKey,new TextEncoder().encode(signing)));
  if(!canSignUpstApi(result)||pair!==key)throw Error('The UPST or workload key changed before signing completed.');
  return {url:url.href,date,authorization:'Signature version="1",keyId="ST$'+result.body.token+'",algorithm="rsa-sha256",headers="date (request-target) host",signature="'+signature+'"'};
}
export function bindUpst(){
  bindOciApiTester({result:()=>tokenResultsByFlow.upst,canSign:canSignUpstApi,sign:signUpstApiRequest});
  bindUpstHandoff(usePlaygroundTokenForUpst);
  $('#getUpstJwt').onclick=getUpstJwtViaPlayground;
  $('#upstSubjectToken').oninput=()=>{$('#upstInputStatus').textContent='';renderUpstJwt();};$('#decodeUpstJwt').onchange=renderUpstJwt;
  $('#clearUpstJwt').onclick=()=>{$('#upstSubjectToken').value='';$('#decodeUpstJwt').checked=false;renderUpstJwt();};
  $('#generateUpstKey').onclick=generateUpstKey;$('#downloadUpstPrivateKey').onclick=downloadUpstPrivateKey;
  let mode=$('#upstKeyMode').value;
  $('#upstKeyMode').onchange=()=>{
    if((pair||tokenResultsByFlow.upst)&&!confirm('Change public key source and clear the current key and UPST result? Download the old private key first if needed.')){$('#upstKeyMode').value=mode;return;}
    mode=$('#upstKeyMode').value;discardResult();forgetUpstKeys();renderUpstKeys();
  };
  $('#clearUpstKey').onclick=()=>{if((pair||tokenResultsByFlow.upst)&&!confirm('Forget this workload key and clear its UPST result?'))return;discardResult();forgetUpstKeys();};
  $('#upstPublicKey').oninput=()=>{if($('#upstKeyMode').value==='paste'){version++;discardResult();}};
  $('#exchangeUpst').onclick=exchangeUpst;renderUpstKeys();renderUpstJwt();
}
