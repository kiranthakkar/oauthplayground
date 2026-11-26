import {$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {readSession} from '../session.js';
import {random, challenge} from '../security/pkce.js';
import {connectionError, reportError, restorePendingConnection, renderConnectionMode} from '../connections.js';
import {fields, selectFlow, steps} from './flows.js';
import {requestToken} from './requests.js';
import {beginAuthorizationTrace, recordAuthorizationCallback} from '../components/trace.js';

export async function startAuthorization() {
  const error = connectionError(true);
  if (error) return reportError(error);
  const config = fields(), verifier = random(), state = random(), nonce = config.nonce || random();
  try {
    const url = new URL(config.authorizationEndpoint);
    if (url.protocol !== 'https:') throw new Error('An HTTPS authorization endpoint is required.');
    const parameters = {response_type:'code',client_id:config.clientId,redirect_uri:config.redirectUri,scope:config.scopes,state,code_challenge:await challenge(verifier),code_challenge_method:'S256'};
    if (config.flow === 'oidc') parameters.nonce = nonce;
    if (config.prompt) parameters.prompt = config.prompt;
    const protectedKeys = new Set(['response_type','client_id','redirect_uri','state','nonce','code_challenge','code_challenge_method']);
    for (const line of config.extra.split(/\n+/).filter(Boolean)) {
      const [key,...parts] = line.split('=');
      if (!key.trim() || !parts.length) throw new Error('Additional parameters must use key=value.');
      if (protectedKeys.has(key.trim())) throw new Error('Additional parameters cannot replace ' + key.trim() + '.');
      parameters[key.trim()] = parts.join('=').trim();
    }
    for (const [key,value] of Object.entries(parameters)) url.searchParams.set(key,value);
    const traceFlowId = beginAuthorizationTrace(config.flow,config.tokenEndpoint,{method:'GET',url:url.href,parameters});
    sessionStorage.setItem('oauth-playground-pending', JSON.stringify({...config,verifier,state,nonce,traceFlowId}));
    setStatus('Redirecting');
    location.assign(url.href);
  } catch (error) { reportError(error.message); }
}

export function handleCallback() {
  const query = new URLSearchParams(location.search);
  const pending = readSession('oauth-playground-pending',null);
  if (query.has('code') || query.has('error')) {
    $('#callback').hidden = false;
    const valid = Boolean(pending && query.get('state') === pending.state);
    if (pending) {
      restorePendingConnection(pending);
      if (steps[pending.flow]) selectFlow(pending.flow);
      const scopeInput = $('#' + state.flow + ' [data-key="' + (state.flow === 'oidc' ? 'oidcScopes' : 'customScopes') + '"]');
      if (scopeInput) scopeInput.value = pending.scopes || '';
      renderConnectionMode();
    }
    const exchangeable = valid && Boolean(query.get('code')) && !query.has('error');
    $('#exchange').hidden = !exchangeable;
    $('#callbackText').textContent = query.has('error') ? 'Provider returned ' + query.get('error') + ': ' + (query.get('error_description') || '') : exchangeable ? 'Authorization code received. State validated.' : 'State mismatch or no pending authorization. Exchange blocked.';
    const traceFlowId = recordAuthorizationCallback(pending?.traceFlowId,pending?.flow || state.flow,{parameters:Object.fromEntries(query),stateValid:valid});
    if (pending) {
      pending.traceFlowId = traceFlowId;
      sessionStorage.setItem('oauth-playground-pending',JSON.stringify(pending));
    }
    $('#exchange').onclick = () => {
      if (!exchangeable) return;
      requestToken(pending,{grant_type:'authorization_code',code:query.get('code'),redirect_uri:pending.redirectUri,code_verifier:pending.verifier});
    };
  }
  $('#dismiss').onclick = () => {
    $('#callback').hidden = true;
    history.replaceState({},'',location.pathname);
    sessionStorage.removeItem('oauth-playground-pending');
  };
}
