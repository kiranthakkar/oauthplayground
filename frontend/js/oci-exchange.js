// Shared behavior, independent closure per OCI exchange. Private CryptoKeys stay here.
import {bindOciApiTester,clearOciApiTest} from './components/oci-api-tester.js';
import {$,setStatus} from './dom.js';
import {state} from './state.js';
import {preparePlaygroundFromSource,prepareSourceConnection,switchConnectionContext,connectionError,reportError,connectionFields,contextConnection} from './connections.js';
import {selectFlow} from './playground/flows.js';
import {renderAuthorizationOptions} from './playground/authorization-options.js';
import {requestToken} from './playground/requests.js';
import {tokenDisplay,tokenResultsByFlow,showTokenResult,renderTokenResult,ociHandoffResult,bindOciHandoff} from './components/tokens.js';
const algorithm={name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'};
const base64=buffer=>btoa(String.fromCharCode(...new Uint8Array(buffer)));
const pem=(buffer,kind)=>'-----BEGIN '+kind+'-----\n'+base64(buffer).match(/.{1,64}/g).join('\n')+'\n-----END '+kind+'-----';
export async function normalizeOciPublicKey(value){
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
export function createOciExchange({flow,label,name,parameters=()=>({})}){
  let pair=null,version=0,pending=false,generating=false,issuedResult=null,issuedPair=null,issuedToken=null;
  const input=suffix=>$('#'+flow+suffix),button=action=>$('#'+action+name+(action==='get'?'Jwt':action==='exchange'?'':action==='download'?'PrivateKey':'Key'));
  function discardResult(){clearOciApiTest(flow);issuedResult=null;issuedPair=null;issuedToken=null;delete tokenResultsByFlow[flow];if(state.flow===flow)renderTokenResult();}
  function error(message){input('InputStatus').textContent=message;setStatus('Check '+label+' inputs');}
  function renderKeys(){
    const generated=input('KeyMode').value!=='paste';
    input('GeneratedActions').hidden=!generated;input('PublicKey').readOnly=generated;
    button('download').disabled=!pair||pending||generating;button('generate').disabled=pending||generating;
    input('KeyMode').disabled=pending||generating;button('clear').disabled=pending;
    input('PublicKey').disabled=pending||generating;button('exchange').disabled=pending||generating;
  }
  function forgetKeys(){
    version++;pair=null;issuedResult=null;issuedPair=null;issuedToken=null;clearOciApiTest(flow);
    input('PublicKey').value='';input('KeyStatus').textContent='Signing key forgotten. Previously downloaded files are unaffected.';renderKeys();
  }
  async function generateKey(){
    if(pending||generating)return;
    if((pair||tokenResultsByFlow[flow])&&!confirm('Replace the workload key and clear the previous '+label+' result? Download the old private key first if needed.'))return;
    discardResult();pair=null;input('PublicKey').value='';const revision=++version;generating=true;renderKeys();input('KeyStatus').textContent='Generating RSA 2048 key pair in this browser…';
    try{
      const created=await crypto.subtle.generateKey({...algorithm,modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},true,['sign','verify']);
      const publicPem=pem(await crypto.subtle.exportKey('spki',created.publicKey),'PUBLIC KEY');
      if(revision!==version)return;
      pair=created;input('PublicKey').value=publicPem;input('KeyStatus').textContent='RSA 2048 key ready. Only the public key is sent. Reload or Clear tokens forgets the private key; download it explicitly if needed.';
    }catch{if(revision===version)input('KeyStatus').textContent='Browser key generation failed. Use a supported browser on the local loopback origin or paste an existing public key.';}
    finally{generating=false;renderKeys();}
  }
  async function downloadKey(){
    const current=pair;if(!current||pending)return;
    const encoded=pem(await crypto.subtle.exportKey('pkcs8',current.privateKey),'PRIVATE KEY');
    const url=URL.createObjectURL(new Blob([encoded],{type:'application/x-pem-file'}));
    const link=document.createElement('a');link.href=url;link.download='oauth-playground-'+flow+'-private-key.pem';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
    setStatus('Private key downloaded explicitly. Keep it with the matching '+label+'.');
  }
  function renderJwt(){
    const token=input('SubjectToken').value.trim(),decode=$('#decode'+name+'Jwt').checked;
    $('#clear'+name+'Jwt').disabled=!token;input('JwtDecoded').hidden=!decode;
    input('JwtDecoded').textContent=decode?(token?tokenDisplay(token,'decoded'):'Paste a signed JWT to decode locally.') : '';
  }
  function getJwtViaPlayground(){
    if(!preparePlaygroundFromSource())return;
    const grant=input('SourceGrant').value==='twoleg'?'twoleg':'authcode';
    if(grant==='authcode'){$('#authorizationProtocol').value='oidc';renderAuthorizationOptions(true);}
    selectFlow(grant);setStatus('Source connection ready. Review the grant and scopes, obtain a JWT, then Use token → JWT → '+label+'. No request was sent.');
  }
  function usePlaygroundToken(kind){
    const result=ociHandoffResult(kind);if(!result||!prepareSourceConnection(result.connection))return;
    input('SubjectToken').value=result.body[kind];renderJwt();selectFlow(flow);setStatus('JWT and issuing Source connection copied. Target and workload key are unchanged. Review before exchanging.');
  }
  async function exchange(){
    if(pending||generating)return;
    input('InputStatus').textContent='';const subjectToken=input('SubjectToken').value.trim();
    if(!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(subjectToken))return error('Provide an encoded signed JWT from the source provider.');
    let extras;try{extras=parameters(subjectToken);}catch(cause){return error(cause.message);}
    switchConnectionContext('target');const problem=connectionError();if(problem)return reportError(problem);
    const config={...connectionFields(),flow},keyText=input('PublicKey').value,revision=version;
    if(!keyText.trim()||(input('KeyMode').value!=='paste'&&!pair))return error('Generate a workload key pair or paste an existing public key.');
    pending=true;renderKeys();
    try{
      const publicKey=await normalizeOciPublicKey(keyText);if(revision!==version)return;
      const response=await requestToken(config,{},'/api/jwt-to-'+flow,{subjectToken,publicKey,...extras},{publish:false});
      if(revision!==version||response.cancelled)return;
      clearOciApiTest(flow);issuedResult=null;issuedPair=null;issuedToken=null;
      showTokenResult(response.status,response.body,flow,response.context);
      if(response.ok&&typeof response.body.token==='string'&&response.body.token&&pair){issuedResult=tokenResultsByFlow[flow];issuedPair=pair;issuedToken=response.body.token;renderTokenResult();}
      if(response.ok&&!response.body.token)error('The target response did not contain a '+label+' token. Inspect the response and trace.');
    }catch(cause){error(cause.message);}
    finally{pending=false;renderKeys();}
  }
  function renderDestination(){const target=contextConnection('target');input('Destination').textContent='Sending to Target: '+(target.tokenEndpoint||'Token endpoint not set')+'. Source settings are used only when obtaining the JWT via Playground.';}
  function canSign(result){return Boolean(result&&result.flow===flow&&result===issuedResult&&pair&&pair===issuedPair&&result.body.token===issuedToken);}
  async function sign(result,value){
    if(!canSign(result))throw Error('The matching browser-generated private key is unavailable.');
    let url;
    try{
      if(typeof value!=='string'||value.length>12000||/[\s\x00-\x1f\x7f]/.test(value))throw Error();
      url=new URL(value);if(url.protocol!=='https:'||url.username||url.password||value.includes('#'))throw Error();
    }catch{throw Error('Enter an HTTPS OCI API URL without credentials or a fragment.');}
    if(!url.search)url.search='';
    const date=new Date().toUTCString(),signing='date: '+date+'\n(request-target): get '+url.pathname+url.search+'\nhost: '+url.host;
    const key=pair,signature=base64(await crypto.subtle.sign(algorithm,key.privateKey,new TextEncoder().encode(signing)));
    if(!canSign(result)||pair!==key)throw Error('The '+label+' or workload key changed before signing completed.');
    return {url:url.href,date,authorization:'Signature version="1",keyId="ST$'+result.body.token+'",algorithm="rsa-sha256",headers="date (request-target) host",signature="'+signature+'"'};
  }
  function bind(){
    bindOciApiTester(flow,{result:()=>tokenResultsByFlow[flow],canSign,sign});bindOciHandoff(flow,usePlaygroundToken);
    button('get').onclick=getJwtViaPlayground;
    input('SubjectToken').oninput=()=>{input('InputStatus').textContent='';renderJwt();};$('#decode'+name+'Jwt').onchange=renderJwt;
    $('#clear'+name+'Jwt').onclick=()=>{input('SubjectToken').value='';$('#decode'+name+'Jwt').checked=false;renderJwt();};
    button('generate').onclick=generateKey;button('download').onclick=downloadKey;
    let mode=input('KeyMode').value;
    input('KeyMode').onchange=()=>{
      if((pair||tokenResultsByFlow[flow])&&!confirm('Change public key source and clear the current key and '+label+' result? Download the old private key first if needed.')){input('KeyMode').value=mode;return;}
      mode=input('KeyMode').value;discardResult();forgetKeys();renderKeys();
    };
    button('clear').onclick=()=>{if((pair||tokenResultsByFlow[flow])&&!confirm('Forget this workload key and clear its '+label+' result?'))return;discardResult();forgetKeys();};
    input('PublicKey').oninput=()=>{if(input('KeyMode').value==='paste'){version++;discardResult();}};
    button('exchange').onclick=exchange;renderKeys();renderJwt();
  }
  return {bind,renderKeys,forgetKeys,generateKey,downloadKey,renderJwt,getJwtViaPlayground,usePlaygroundToken,exchange,renderDestination,canSign,sign};
}
