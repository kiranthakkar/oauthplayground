// JWT-to-bearer access-token exchange. Credentials come only from Target.
import {$,setStatus} from './dom.js';
import {state} from './state.js';
import {preparePlaygroundFromSource,prepareSourceConnection,switchConnectionContext,connectionError,reportError,connectionFields,contextConnection} from './connections.js';
import {selectFlow} from './playground/flows.js';
import {renderAuthorizationOptions} from './playground/authorization-options.js';
import {requestToken} from './playground/requests.js';
import {tokenDisplay,showTokenResult,ociHandoffResult,bindOciHandoff} from './components/tokens.js';
import {clearApiTest} from './components/api-tester.js';
const flow='jwtoauth';
let pending=false,version=0;
const input=suffix=>$('#jwtOauth'+suffix);
export function clearJwtOauthPending(){version++;}
export function renderJwtOauthJwt(){
  const token=input('SubjectToken').value.trim(),decode=$('#decodeJwtOauthJwt').checked;
  $('#clearJwtOauthJwt').disabled=!token;input('JwtDecoded').hidden=!decode;
  input('JwtDecoded').textContent=decode?(token?tokenDisplay(token,'decoded'):'Paste a signed JWT to decode locally.'):'';
}
export function renderJwtOauthDestination(){
  input('Destination').textContent='Sending to Target: '+(contextConnection('target').tokenEndpoint||'Token endpoint not set')+'. Source is only used to obtain the JWT via Playground.';
}
export function getJwtOauthViaPlayground(){
  if(!preparePlaygroundFromSource())return;
  const grant=input('SourceGrant').value==='twoleg'?'twoleg':'authcode';
  if(grant==='authcode'){$('#authorizationProtocol').value='oidc';renderAuthorizationOptions(true);}
  selectFlow(grant);setStatus('Source connection ready. Obtain a JWT, then Use token → JWT → OAuth access token. No request was sent.');
}
export function usePlaygroundTokenForJwtOauth(kind){
  const result=ociHandoffResult(kind);
  if(!result||!prepareSourceConnection(result.connection))return;
  input('SubjectToken').value=result.body[kind];renderJwtOauthJwt();selectFlow(flow);
  setStatus('JWT and issuing Source connection copied. Review Target and scopes before exchanging.');
}
function error(message){input('InputStatus').textContent=message;setStatus('Check JWT exchange inputs');}
export async function exchangeJwtOauth(){
  if(pending)return;
  input('InputStatus').textContent='';
  const subjectToken=input('SubjectToken').value.trim(),scope=input('Scope').value.trim(),subjectTokenType=input('SubjectType').value||'jwt';
  if(subjectToken.length>100000||!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(subjectToken))return error('Provide an encoded signed JWT from the source provider.');
  if(!['jwt','urn:ietf:params:oauth:token-type:jwt'].includes(subjectTokenType))return error('Select a supported JWT subject token type.');
  if(scope.length>16000||/[^\x20-\x21\x23-\x5b\x5d-\x7e]/.test(scope))return error('Scope must contain space-separated OAuth scope identifiers.');
  switchConnectionContext('target');const problem=connectionError();if(problem)return reportError(problem);
  const config={...connectionFields(),flow},revision=version;
  pending=true;$('#exchangeJwtOauth').disabled=true;
  try{
    const response=await requestToken(config,{},'/api/jwt-to-oauth',{subjectToken,subjectTokenType,...(scope?{scope}:{})},{publish:false});
    if(revision!==version||response.cancelled)return;
    clearApiTest(flow);showTokenResult(response.status,response.body,flow,response.context);
    if(response.ok&&!(typeof response.body.access_token==='string'&&response.body.access_token))error('The target response did not contain an access token. Inspect the response and trace.');
  }finally{pending=false;$('#exchangeJwtOauth').disabled=false;}
}
export function bindJwtOauth(){
  bindOciHandoff(flow,usePlaygroundTokenForJwtOauth);
  $('#getJwtOauthJwt').onclick=getJwtOauthViaPlayground;
  input('SubjectToken').oninput=()=>{input('InputStatus').textContent='';renderJwtOauthJwt();};
  $('#decodeJwtOauthJwt').onchange=renderJwtOauthJwt;
  $('#clearJwtOauthJwt').onclick=()=>{input('SubjectToken').value='';$('#decodeJwtOauthJwt').checked=false;renderJwtOauthJwt();};
  $('#exchangeJwtOauth').onclick=exchangeJwtOauth;renderJwtOauthJwt();
}
