// Per-flow resource calls. Token state is supplied by application wiring.
import {$, setStatus, setTone} from '../dom.js';
import {state} from '../state.js';
import {postJson} from '../api.js';
import {beginExchangeTrace, finishExchangeTrace} from './trace.js';

export const apiTestsByFlow = {};
let getTokenResult = () => null;
export function bindApiTester(getResult) { getTokenResult = getResult; }
function apiState(flow,result) {
  let current=apiTestsByFlow[flow] ||= {url:'',open:false,pending:false};
  if(result&&(current.owner!==result||current.token!==result.body.access_token)){current={url:current.url,open:current.open,pending:false,owner:result,token:result.body.access_token};apiTestsByFlow[flow]=current;}
  return current;
}
function usableAccessToken(result) {
  return Boolean(result && !['upst','rpst'].includes(result.flow) && typeof result.body.access_token === 'string' && result.body.access_token
    && (result.flow !== 'idjag' || result.refreshed)
    && !['urn:ietf:params:oauth:token-type:id-jag','urn:ietf:params:oauth:token-type:id_token'].includes(result.body.issued_token_type)
    && (!result.body.token_type || typeof result.body.token_type === 'string' && result.body.token_type.toLowerCase() === 'bearer'));
}
function apiPanel() {
  let panel = $('#apiTester');
  if (panel) return panel;
  panel = document.createElement('section');
  panel.id = 'apiTester';
  panel.className = 'api-tester';
  panel.setAttribute('aria-label','Test an API');
  panel.innerHTML = `<details id="apiTestDrawer">
    <summary>Test an API <span class="hint">GET · Bearer access token</span></summary>
    <div class="api-test-body">
      <p class="hint">Sends this flow’s latest access token to the HTTPS URL you enter. Requests use the local relay; redirects are not followed.</p>
      <label>API URL<input id="apiTestUrl" type="url" placeholder="https://api.example.com/resource"></label>
      <div class="row"><button type="button" class="primary" id="sendApiTest">Send GET request</button></div>
      <p id="apiTestStatus" class="hint" role="status"></p>
      <pre class="token-value" id="apiTestError" role="alert" hidden></pre>
      <section id="apiTestResponse" hidden>
        <h3>API response</h3>
        <p class="hint" id="apiTestResponseStatus"></p>
        <p class="hint" id="apiTestResponseUrl"></p>
        <details class="api-response-headers"><summary>Response headers</summary><pre class="token-value" id="apiTestHeaders"></pre></details>
        <pre class="token-value" id="apiTestBody"></pre>
        <p class="hint">Sensitive values are redacted. Large bodies and trace details are bounded for local inspection.</p>
      </section>
    </div>
  </details>`;
  $('#tokenResult').after(panel);
  panel.querySelector('#apiTestDrawer').ontoggle = event => { apiState(state.flow).open = event.target.open; };
  panel.querySelector('#apiTestUrl').oninput = event => { apiState(state.flow).url = event.target.value; };
  panel.querySelector('#sendApiTest').onclick = sendApiTest;
  return panel;
}
export function clearApiTest(flow) {
  delete apiTestsByFlow[flow];
  const panel = $('#apiTester');
  if (!panel||state.flow!==flow) return;
  for (const id of ['apiTestUrl','apiTestStatus','apiTestError','apiTestResponseStatus','apiTestResponseUrl','apiTestHeaders','apiTestBody']) {
    panel.querySelector('#' + id).textContent = '';
    if (id === 'apiTestUrl') panel.querySelector('#' + id).value = '';
  }
}
export function renderApiTester(result) {
  let panel = $('#apiTester');
  if (state.workspace === 'configure' || !usableAccessToken(result)) {
    if (panel) panel.hidden = true;
    return;
  }
  panel = apiPanel();
  panel.hidden = false;
  const current = apiState(result.flow,result);
  panel.querySelector('#apiTestDrawer').open = current.open;
  panel.querySelector('#apiTestUrl').value = current.url;
  const button = panel.querySelector('#sendApiTest');
  button.disabled = current.pending;
  button.textContent = current.pending ? 'Sending…' : 'Send GET request';
  panel.querySelector('#apiTestStatus').textContent = current.pending ? 'Calling API…' : 'Uses the latest access token from this flow.';
  panel.querySelector('#apiTestError').hidden = !current.error;
  panel.querySelector('#apiTestError').textContent = current.error || '';
  panel.querySelector('#apiTestResponse').hidden = !current.response;
  if (current.response) {
    const response = current.response;
    panel.querySelector('#apiTestResponseStatus').textContent = 'HTTP ' + response.status + ' · ' + response.durationMs + ' ms' + (response.truncated ? ' · Response truncated' : '');
    setTone(panel.querySelector('#apiTestResponseStatus'),response.status);
    panel.querySelector('#apiTestResponseUrl').textContent = 'GET ' + current.responseUrl;
    panel.querySelector('#apiTestHeaders').textContent = JSON.stringify(response.headers,null,2);
    panel.querySelector('#apiTestBody').textContent = response.bodyFormat === 'json' ? JSON.stringify(response.body,null,2) : String(response.body ?? '');
  }
}
export async function sendApiTest() {
  const flow = state.flow, result = getTokenResult(flow), current = apiState(flow,result);
  if (state.workspace === 'configure' || !usableAccessToken(result) || current.pending) return;
  const url = current.url.trim();
  current.error = '';
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash || /[\s\x00-\x1f\x7f]/.test(url)) throw Error();
  } catch {
    current.error = 'Enter an HTTPS API URL without credentials or a fragment.';
    renderApiTester(result);
    return;
  }
  current.pending = true;
  current.response = null;
  renderApiTester(result);
  const id = crypto.randomUUID(), started = performance.now();
  const payload = {url,accessToken:result.body.access_token};
  const ownsResult=()=>apiTestsByFlow[flow]===current&&getTokenResult(flow)===result&&result.body.access_token===payload.accessToken;
  const groupId = beginExchangeTrace({id,flow,operation:'api',endpoint:url,url:'/api/test-api',body:payload,parentId:result.traceFlowId,protocol:result.protocol,pkce:result.pkce});
  result.traceFlowId = groupId;
  setStatus('Calling API');
  let relayStatus = 0;
  try {
    const response = await postJson('/api/test-api',payload,{'X-Playground-Trace':'1','X-Playground-Execution':id});
    relayStatus = response.status;
    const envelope = await response.json();
    if (envelope?.playgroundTrace?.version !== 1 || envelope.playgroundTrace.id !== id || envelope.result?.status !== response.status) throw Error('The relay API trace did not match this request.');
    const body = envelope.result.body;
    finishExchangeTrace(id,{status:response.status,body,provider:envelope.playgroundTrace.provider,durationMs:performance.now()-started});
    if (!ownsResult()) return;
    if (!response.ok) current.error = body.error || 'The local relay could not complete the API request.';
    else {
      current.response = body;
      // The returned request URL has already had sensitive query values redacted.
      current.responseUrl = envelope.playgroundTrace.provider?.request?.url || 'API request';
    }
    if(state.flow===flow&&state.workspace!=='configure')setStatus(response.ok ? 'API response received' : 'API request failed',response.ok?body.status:'error');
  } catch (error) {
    finishExchangeTrace(id,{status:relayStatus,error:error.message,durationMs:performance.now()-started});
    if (ownsResult()) current.error = error.message;
    if(ownsResult()&&state.flow===flow)setStatus('API request failed','error');
  } finally {
    current.pending = false;
    renderApiTester(state.workspace === 'configure' ? null : getTokenResult(state.flow));
  }
}
