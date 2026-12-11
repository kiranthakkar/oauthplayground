import {$, setStatus, setTone} from '../dom.js';
import {state} from '../state.js';
import {postJson} from '../api.js';
import {readSession} from '../session.js';
import {random, challenge} from '../security/pkce.js';
import {connectionFields, connectionError, reportError, restorePendingConnection, renderConnectionMode, switchConnectionContext, exchangeProfileSelections, restoreExchangeProfileSelections} from '../connections.js';
import {fields, selectFlow, renderFlowGuide} from './flows.js';
import {normalizePendingAuthorization, restoreAuthorizationOptions} from './authorization-options.js';
import {requestToken} from './requests.js';
import {addTrace, beginAuthorizationTrace, recordAuthorizationCallback} from '../components/trace.js';

let authorizationStarting=false;
function authorizationError(message) {
  $('#authorizationError').textContent = message;
  $('#authorizationError').hidden = false;
  setStatus('Check authorization options','error');
  addTrace('Authorization request blocked',{error:message});
}

export async function startAuthorization() {
  if(authorizationStarting)return;
  $('#authorizationError').hidden = true;
  $('#authorizationError').textContent = '';
  const error = connectionError(true);
  if (error) return reportError(error);
  const config = fields();
  if (config.flow !== 'authcode') return;
  if (config.protocol === 'oauth' && config.scopes.split(/\s+/).includes('openid')) {
    return authorizationError('Choose OpenID Connect to use the openid scope.');
  }
  const oauthState = random();
  const verifier = config.pkce ? random() : undefined;
  const nonce = config.protocol === 'oidc' ? config.nonce || random() : undefined;
  authorizationStarting=true;$('#startAuthorization').disabled=true;
  try {
    const url = new URL(config.authorizationEndpoint);
    if (url.protocol !== 'https:') throw new Error('An HTTPS authorization endpoint is required.');
    for (const key of ['code_challenge','code_challenge_method','code_verifier','nonce','prompt']) url.searchParams.delete(key);
    const parameters = {response_type:'code',client_id:config.clientId,redirect_uri:config.redirectUri,scope:config.scopes,state:oauthState};
    if (config.pkce) {
      parameters.code_challenge = await challenge(verifier);
      parameters.code_challenge_method = 'S256';
    }
    if (config.protocol === 'oidc') parameters.nonce = nonce;
    if (config.prompt) parameters.prompt = config.prompt;
    const protectedKeys = new Set(['response_type','client_id','redirect_uri','scope','state','nonce','code_challenge','code_challenge_method','code_verifier']);
    for (const line of config.extra.split(/\n+/).filter(Boolean)) {
      const [key,...parts] = line.split('=');
      if (!key.trim() || !parts.length) throw new Error('Additional parameters must use key=value.');
      if (protectedKeys.has(key.trim())) throw new Error('Additional parameters cannot replace ' + key.trim() + '.');
      parameters[key.trim()] = parts.join('=').trim();
    }
    for (const [key,value] of Object.entries(parameters)) url.searchParams.set(key,value);
    const traceFlowId = beginAuthorizationTrace(config.flow,config.tokenEndpoint,{method:'GET',url:url.href,parameters},{protocol:config.protocol,pkce:config.pkce});
    const pending = {...config,state:oauthState,traceFlowId,exchangeProfileIds:exchangeProfileSelections()};
    delete pending.clientSecret;
    if(config.clientSecret||config.authorizationContextId){
      const response=await postJson('/api/authorization-context',{...config,state:oauthState});
      const retained=await response.json();
      if(!response.ok||typeof retained.authorizationContextId!=='string')throw Error(retained.error||'Could not retain authorization credentials. Try again.');
      pending.authorizationContextId=retained.authorizationContextId;pending.authorizationState=oauthState;
    }
    if (config.pkce) pending.verifier = verifier;
    if (config.protocol === 'oidc') pending.nonce = nonce;
    sessionStorage.setItem('oauth-playground-pending', JSON.stringify(pending));
    setStatus('Redirecting');
    location.assign(url.href);
  } catch (error) { authorizationError(error.message); }
  finally{authorizationStarting=false;$('#startAuthorization').disabled=false;}
}
export function handleCallback() {
  const query = new URLSearchParams(location.search);
  const pending = normalizePendingAuthorization(readSession('oauth-playground-pending',null));
  if (query.has('code') || query.has('error')) {
    $('#callback').hidden = false;
    const valid = Boolean(pending && query.get('state') === pending.state);
    if(valid)restoreExchangeProfileSelections(pending.exchangeProfileIds);
    if (pending) {
      switchConnectionContext('playground');
      restorePendingConnection(pending);
      restoreAuthorizationOptions(pending);
      selectFlow('authcode');
      renderConnectionMode();
      renderFlowGuide();
    }
    const verifierAvailable = pending && (!pending.pkce || typeof pending.verifier === 'string' && Boolean(pending.verifier));
    const exchangeable = valid && Boolean(query.get('code')) && !query.has('error') && verifierAvailable;
    $('#exchange').hidden = !exchangeable;
    setTone($('#callback'),exchangeable?'success':valid&&!query.has('error')?'warning':'error');
    $('#callbackText').textContent = query.has('error') ? 'Provider returned ' + query.get('error') + ': ' + (query.get('error_description') || '') : exchangeable ? 'Authorization code received. State validated.' : valid && !verifierAvailable ? 'PKCE verifier is missing. Restart authorization.' : 'State mismatch or no pending authorization. Exchange blocked.';
    const traceFlowId = recordAuthorizationCallback(pending?.traceFlowId,pending?.flow || state.flow,{parameters:Object.fromEntries(query),stateValid:valid});
    if (pending) {
      pending.traceFlowId = traceFlowId;
      sessionStorage.setItem('oauth-playground-pending',JSON.stringify(pending));
    }
    $('#exchange').onclick = () => {
      if (!exchangeable) return;
      const params = {grant_type:'authorization_code',code:query.get('code'),redirect_uri:pending.redirectUri};
      if (pending.pkce) params.code_verifier = pending.verifier;
      if(pending.secretReentryRequired){const secret=connectionFields().clientSecret;if(!secret)return reportError('Re-enter the client secret in Edit connection, then exchange the code.');return requestToken({...pending,clientSecret:secret},params);}
      return requestToken(pending,params);
    };
  }
  $('#dismiss').onclick = () => {
    $('#callback').hidden = true;
    history.replaceState({},'',location.pathname);
    sessionStorage.removeItem('oauth-playground-pending');
  };
}
