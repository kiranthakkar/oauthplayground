import {$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {postJson} from '../api.js';
import {beginExchangeTrace, finishExchangeTrace} from '../components/trace.js';
import {connectionKeys} from '../connections.js';
import {showTokenResult,tokenResultGeneration,setTokenPending} from '../components/tokens.js';

function includeReturnedTokens(provider, body) {
  const safeBody = provider?.response?.body;
  if (!safeBody || typeof safeBody !== 'object' || !body || typeof body !== 'object') return provider;
  const transient = {};
  for (const key of ['token','access_token','id_token','refresh_token','token_type','issued_token_type','device_code','user_code']) {
    if (Object.hasOwn(safeBody,key) && typeof body[key] === 'string') transient[key] = body[key];
  }
  // Only OAuth token fields already returned to this page may be revealed.
  // Keep all other server-sanitized detail (especially echoed credentials).
  return {...provider,response:{...provider.response,body:{...safeBody,...transient}}};
}

const pendingRequests=new Map();
const submitButtons={authcode:'#exchange',twoleg:'#requestClientCredentials',idjag:'#exchangeIdJag',jagaccess:'#exchangeJagAccess',jwtoauth:'#exchangeJwtOauth',upst:'#exchangeUpst',rpst:'#exchangeRpst'};
export const tokenRequestPending=flow=>pendingRequests.has(flow);
export function requestToken(config,params,relayPath='/api/token',endpointPayload={},options={}){
  const flow=config.flow||state.flow;
  if(pendingRequests.has(flow))return pendingRequests.get(flow);
  const generation=tokenResultGeneration(flow);
  const promise=runTokenRequest(config,params,relayPath,endpointPayload,options,generation).finally(()=>{if(pendingRequests.get(flow)===promise){pendingRequests.delete(flow);setTokenPending(flow,false);}});
  pendingRequests.set(flow,promise);setTokenPending(flow,true);return promise;
}
async function runTokenRequest(config, params, relayPath = '/api/token', endpointPayload = {}, {publish = true, quiet = false, operation} = {}, generation) {
  const requestFlow = config.flow || state.flow;
  if (params.grant_type === 'authorization_code' && !params.code) {
    showTokenResult(400, {error:'No authorization code was available to exchange.'}, requestFlow, config);
    return;
  }
  const id = crypto.randomUUID(), started = performance.now();
  const context = {...config,traceFlowId:config.traceFlowId || id,
    connection:{...Object.fromEntries([...connectionKeys,'profileId'].map(key => [key,config[key] || ''])),...(config.authorizationContextId?{authorizationContextId:config.authorizationContextId,authorizationState:config.authorizationState}:{})}};
  const button = $(submitButtons[requestFlow]||'#exchange');
  const current=()=>tokenResultGeneration(requestFlow)===generation;
  const visible=()=>current()&&state.flow===requestFlow&&state.workspace!=='configure';
  if (!quiet) { if(button)button.disabled = true; if(visible())setStatus('Requesting token'); }
  const payload = {...config,...endpointPayload,params};
  context.traceFlowId = beginExchangeTrace({id,flow:requestFlow,endpoint:relayPath === '/api/device-authorization' ? config.deviceAuthorizationEndpoint : config.tokenEndpoint,url:relayPath,body:payload,parentId:config.traceFlowId,protocol:config.protocol,pkce:config.pkce,operation});
  let relayStatus = 0;
  try {
    const response = await postJson(relayPath, payload, {'X-Playground-Trace':'1','X-Playground-Execution':id});
    relayStatus = response.status;
    const text = await response.text();
    let body, provider;
    try { body = JSON.parse(text); } catch { body = {raw:text}; }
    if (body?.playgroundTrace?.version === 1 && body.result) {
      if (body.playgroundTrace.id !== id || body.result.status !== response.status) throw new Error('The relay trace did not match this request.');
      provider = includeReturnedTokens(body.playgroundTrace.provider,body.result.body);
      body = body.result.body;
    }
    // Older relays remain usable, but no IdP hop is inferred from their response.
    if (!body || typeof body !== 'object') body = {raw:body};
    finishExchangeTrace(id,{status:response.status,body,provider,durationMs:performance.now()-started});
    const cancelled=!current();
    if (!quiet&&visible()) setStatus(response.ok&&!body.error ? 'Token received' : 'Token request failed',body.error?'error':response.status);
    if (publish&&!cancelled) showTokenResult(response.status,body,requestFlow,context);
    if (!cancelled && response.ok && params.grant_type === 'authorization_code') {
      $('#callback').hidden = true;
      sessionStorage.removeItem('oauth-playground-pending');
      history.replaceState({},'',location.pathname);
    }
    return {status:response.status,body,ok:response.ok,context,provider,traceFlowId:context.traceFlowId,cancelled};
  } catch (error) {
    if (!quiet&&visible()) setStatus('Token request failed','error');
    finishExchangeTrace(id,{status:relayStatus,error:error.message,durationMs:performance.now()-started});
    const body = {error:error.message};
    if (publish&&current()) showTokenResult(0,body,requestFlow,context);
    return {status:0,body,ok:false,context,traceFlowId:context.traceFlowId,cancelled:!current()};
  } finally { if (!quiet&&button) button.disabled = false; }
}
