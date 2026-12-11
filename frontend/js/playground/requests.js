import {$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {postJson} from '../api.js';
import {beginExchangeTrace, finishExchangeTrace} from '../components/trace.js';
import {connectionKeys} from '../connections.js';
import {showTokenResult} from '../components/tokens.js';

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

export async function requestToken(config, params, relayPath = '/api/token', endpointPayload = {}, {publish = true, quiet = false, operation} = {}) {
  const requestFlow = config.flow || state.flow;
  if (params.grant_type === 'authorization_code' && !params.code) {
    showTokenResult(400, {error:'No authorization code was available to exchange.'}, requestFlow, config);
    return;
  }
  const id = crypto.randomUUID(), started = performance.now();
  const context = {...config,traceFlowId:config.traceFlowId || id,
    connection:Object.fromEntries([...connectionKeys,'profileId'].map(key => [key,config[key] || '']))};
  const button = $('#exchange');
  if (!quiet) { button.disabled = true; setStatus('Requesting token'); }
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
    if (!quiet) setStatus(response.ok ? 'Token received' : 'Token request failed');
    if (publish) showTokenResult(response.status,body,requestFlow,context);
    if (response.ok && params.grant_type === 'authorization_code') {
      $('#callback').hidden = true;
      sessionStorage.removeItem('oauth-playground-pending');
      history.replaceState({},'',location.pathname);
    }
    return {status:response.status,body,ok:response.ok,context,provider,traceFlowId:context.traceFlowId};
  } catch (error) {
    if (!quiet) setStatus('Token request failed');
    finishExchangeTrace(id,{status:relayStatus,error:error.message,durationMs:performance.now()-started});
    const body = {error:error.message};
    if (publish) showTokenResult(0,body,requestFlow,context);
    return {status:0,body,ok:false,context,traceFlowId:context.traceFlowId};
  } finally { if (!quiet) button.disabled = false; }
}
