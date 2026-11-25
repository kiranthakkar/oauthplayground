import {$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {postJson} from '../api.js';
import {addTrace} from '../components/trace.js';
import {showTokenResult} from '../components/tokens.js';

export async function requestToken(config, params, relayPath = '/api/token', endpointPayload = {}) {
  const requestFlow = config.flow || state.flow;
  if (params.grant_type === 'authorization_code' && !params.code) {
    showTokenResult(400, {error:'No authorization code was available to exchange.'}, requestFlow);
    return;
  }
  const button = $('#exchange');
  button.disabled = true;
  setStatus('Requesting token');
  const payload = {...config,...endpointPayload,params};
  addTrace('Token request to local relay', {method:'POST',url:relayPath,body:payload});
  try {
    const response = await postJson(relayPath, payload);
    const text = await response.text();
    let body;
    try { body = JSON.parse(text); } catch { body = {raw:text}; }
    if (!body || typeof body !== 'object') body = {raw:body};
    setStatus(response.ok ? 'Token received' : 'Token request failed');
    addTrace('Token response', {status:response.status,body});
    showTokenResult(response.status,body,requestFlow);
    if (response.ok && params.grant_type === 'authorization_code') {
      $('#callback').hidden = true;
      sessionStorage.removeItem('oauth-playground-pending');
      history.replaceState({},'',location.pathname);
    }
  } catch (error) {
    setStatus('Token request failed');
    addTrace('Token request failure', {error:error.message});
    showTokenResult(0,{error:error.message},requestFlow);
  } finally { button.disabled = false; }
}
