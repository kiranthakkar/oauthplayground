// Standard refresh_token grant; issuance policy remains provider-specific.
import {setStatus} from '../dom.js';
import {state} from '../state.js';
import {tokenResultsByFlow, renderTokenResult} from '../components/tokens.js';
import {requestToken,tokenRequestPending} from './requests.js';

export async function refreshAccessToken() {
  if(['upst','rpst'].includes(state.flow)||tokenRequestPending(state.flow))return;
  const result = state.workspace === 'configure' ? null : tokenResultsByFlow[state.flow];
  if (!result?.connection || result.refreshPending || result.refreshInvalid) return;
  const token = result.body.refresh_token;
  if (typeof token !== 'string' || !token) return;
  const flow = result.flow;
  result.refreshPending = true;
  result.refreshError = null;
  renderTokenResult();
  try {
    // Use the issuing snapshot, never the currently selected profile/endpoint.
    const config = {...result.connection,flow,protocol:result.protocol,pkce:result.pkce,traceFlowId:result.traceFlowId};
    const response = await requestToken(config,{grant_type:'refresh_token',refresh_token:token},'/api/token',{}, {publish:false});
    // Clear tokens or a newer grant response must not be undone by a late refresh.
    if (tokenResultsByFlow[flow] !== result) return;
    if (response.ok && typeof response.body.access_token === 'string' && response.body.access_token) {
      const replacement = response.body.refresh_token;
      result.refreshRetained = !(typeof replacement === 'string' && replacement);
      result.body = {...response.body,refresh_token:result.refreshRetained ? token : replacement};
      result.status = response.status;
      result.traceFlowId = response.traceFlowId;
      result.refreshed = true;
      setStatus('Access token refreshed','success');
    } else {
      result.refreshError = {status:response.status,...response.body};
      result.refreshInvalid = response.body.error === 'invalid_grant';
      if (response.ok) {
        result.refreshError = {error:'The refresh response did not contain an access token. Restart authorization before retrying; the provider may have rotated the refresh token.'};
        result.refreshInvalid = true;
      }
      setStatus('Refresh failed','error');
    }
  } finally {
    result.refreshPending = false;
    renderTokenResult();
  }
}
