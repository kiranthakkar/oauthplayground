import {$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {authorizationProtocol, authorizationPkce} from '../playground/authorization-options.js';
import {renderApiTester, clearApiTest} from './api-tester.js';
import {redact} from '../security/redaction.js';

export let latestTokenResult = null;
export const tokenResultsByFlow = {};
let onRefresh = () => {}, onClearTokens = () => {}, onIdJagHandoff = () => {}, onIdTokenHandoff = () => {};
export function bindIdTokenHandoff(action) { onIdTokenHandoff = action; }
export function idTokenHandoffResult() {
  const result = latestTokenResult;
  return result && ['authcode','device'].includes(result.flow) && (result.flow !== 'authcode' || result.protocol === 'oidc') && result.status >= 200 && result.status < 300 && !result.body.error && typeof result.body.id_token === 'string' && result.body.id_token.trim() && result.connection?.tokenEndpoint && result.connection?.clientId ? result : null;
}
export function bindIdJagHandoff(action) { onIdJagHandoff = action; }
export function bindTokenLifecycle(onClear) { onClearTokens = onClear; }
export function bindRefreshAction(action) { onRefresh = action; }
const tokenView = {idToken: 'encoded', accessToken: 'encoded'};
const tokenResponseLayout = {
  authcode: {showIdToken: false, tokenLabel: 'Access token'},
  device: {showIdToken: false, tokenLabel: 'Access token'},
  twoleg: {showIdToken: false, tokenLabel: 'Access token'},
  idjag: {showIdToken: false, tokenLabel: 'ID-JAG token'},
  jagaccess: {showIdToken: false, tokenLabel: 'Access token'},
};
export function tokenResultPanel() {
  let panel = document.querySelector('#tokenResult');
  if (panel) return panel;
  panel = document.createElement('section');
  panel.id = 'tokenResult';
  panel.className = 'token-result';
  panel.setAttribute('aria-label', 'Token exchange response');
  panel.innerHTML = `<div class="section-heading"><h2>Token exchange response</h2><button type="button" class="secondary" id="clearTokens" title="Clear this flow’s displayed response. Does not revoke tokens or clear the request trace.">Clear tokens</button></div>
    <p class="sub" id="tokenResultStatus"></p><div class="row" id="idJagHandoff" hidden><button type="button" class="secondary" id="useInNextExchange">Use in next exchange →</button></div>
    <div class="fields token-cards">
      <section class="token-card" id="idTokenCard">
        <div class="section-heading"><h3>ID token</h3><button type="button" class="secondary" id="copyIdToken">Copy encoded token</button></div>
        <label class="check-label"><input type="checkbox" id="decodeIdToken"> Show decoded token</label>
        <pre class="token-value" id="idTokenValue"></pre>
        <div class="row" id="idTokenHandoff" hidden><button type="button" class="secondary" id="useForIdJag">Use for ID-JAG exchange →</button></div>
      </section>
      <section class="token-card">
        <div class="section-heading"><h3 id="accessTokenLabel">Access token</h3><button type="button" class="secondary" id="copyAccessToken">Copy encoded token</button></div>
        <label class="check-label"><input type="checkbox" id="decodeAccessToken"> Show decoded token</label>
        <pre class="token-value" id="accessTokenValue"></pre>
      </section>
    </div>
    <section class="token-card refresh-card" id="refreshTokenCard" hidden>
      <div class="section-heading"><h3>Refresh token</h3><button type="button" class="secondary" id="copyRefreshToken">Copy encoded token</button></div>
      <label class="check-label"><input type="checkbox" id="revealRefreshToken"> Reveal refresh token</label>
      <pre class="token-value" id="refreshTokenValue"></pre>
      <p class="hint" id="refreshConnectionHint"></p>
      <div class="row"><button type="button" class="primary" id="refreshAccessToken">Refresh access token</button></div>
      <p class="hint" id="refreshTokenStatus" role="status"></p>
      <pre class="token-value" id="refreshTokenError" role="alert" hidden></pre>
    </section>
    <pre class="token-value" id="tokenResultError" hidden></pre>`;
  document.querySelector('#flowForms').after(panel);
  panel.querySelector('#decodeIdToken').onchange = event => { tokenView.idToken = event.target.checked ? 'decoded' : 'encoded'; renderTokenResult(); };
  panel.querySelector('#decodeAccessToken').onchange = event => { tokenView.accessToken = event.target.checked ? 'decoded' : 'encoded'; renderTokenResult(); };
  panel.querySelector('#copyIdToken').onclick = () => copyEncodedToken('id_token');
  panel.querySelector('#copyAccessToken').onclick = () => copyEncodedToken('access_token');
  panel.querySelector('#copyRefreshToken').onclick = () => copyEncodedToken('refresh_token');
  panel.querySelector('#revealRefreshToken').onchange = event => {
    if (latestTokenResult) latestTokenResult.revealRefresh = event.target.checked;
    renderTokenResult();
  };
  panel.querySelector('#refreshAccessToken').onclick = () => onRefresh();
  panel.querySelector('#useForIdJag').onclick = () => onIdTokenHandoff();
  panel.querySelector('#useInNextExchange').onclick = () => onIdJagHandoff();
  panel.querySelector('#clearTokens').onclick = clearTokenResult;
  return panel;
}
export function clearTokenResult() {
  onClearTokens(state.flow);
  delete tokenResultsByFlow[state.flow];
  clearApiTest(state.flow);
  const panel = document.querySelector('#tokenResult');
  if (panel) {
    for (const selector of ['#idTokenValue', '#accessTokenValue', '#refreshTokenValue', '#refreshConnectionHint', '#refreshTokenStatus', '#refreshTokenError', '#tokenResultError', '#tokenResultStatus']) {
      panel.querySelector(selector).textContent = '';
    }
  }
  renderTokenResult();
  setStatus('Token response cleared');
}
export function decodeJwt(token) {
  const pieces = token.split('.');
  if (pieces.length !== 3) throw new Error('This token is opaque or is not a JWT.');
  const decodePart = part => { const normalized = part.replace(/-/g, '+').replace(/_/g, '/'); return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(normalized + '='.repeat((4 - normalized.length % 4) % 4)), c => c.charCodeAt(0)))); };
  return {header: decodePart(pieces[0]), payload: decodePart(pieces[1]), note: 'Decoded locally; signature not verified.'};
}
export function tokenDisplay(token, view) {
  if (!token) return 'Not returned by the token endpoint.';
  if (view === 'encoded') return token;
  try { return JSON.stringify(decodeJwt(token), null, 2); } catch (error) { return error.message; }
}
export function copyEncodedToken(key) {
  const token = latestTokenResult?.body?.[key];
  const label = {id_token:'ID',access_token:'Access',refresh_token:'Refresh'}[key];
  if (!token) return setStatus(`No ${label} token to copy`);
  navigator.clipboard.writeText(token).then(() => setStatus(`${label} token copied`));
}
export function renderTokenResult() {
  latestTokenResult = state.workspace === 'configure' ? null : tokenResultsByFlow[state.flow] || null;
  const existingPanel = document.querySelector('#tokenResult');
  if (!latestTokenResult) {
    if (existingPanel) existingPanel.hidden = true;
    renderApiTester(null);
    return;
  }
  const {status, body} = latestTokenResult, panel = tokenResultPanel();
  panel.hidden = false;
  panel.querySelector('#idTokenHandoff').hidden = !idTokenHandoffResult();
  panel.querySelector('#idJagHandoff').hidden = !(state.flow === 'idjag' && status >= 200 && status < 300 && !body.error && !latestTokenResult.refreshed && typeof body.access_token === 'string' && body.access_token && (!body.issued_token_type || body.issued_token_type === 'urn:ietf:params:oauth:token-type:id-jag'));
  const layout = {...tokenResponseLayout[state.flow]};
  if (state.flow === 'authcode') layout.showIdToken = latestTokenResult.protocol === 'oidc';
  panel.querySelector('#tokenResultStatus').textContent = `HTTP ${status}` + (state.flow === 'authcode' ? (latestTokenResult.refreshed ? ' · Refresh response · Original authorization: ' : ' · Last request: ') + (latestTokenResult.protocol === 'oidc' ? 'OpenID Connect' : 'OAuth 2.0') + ' · PKCE ' + (latestTokenResult.pkce ? 'on (S256)' : 'off') : '');
  if (state.flow === 'device') layout.showIdToken = Boolean(body.id_token);
  if (latestTokenResult.refreshed) layout.tokenLabel = 'Access token';
  renderRefreshToken(panel, latestTokenResult);
  renderApiTester(latestTokenResult);
  panel.querySelector('#idTokenCard').hidden = !layout.showIdToken;
  panel.querySelector('.fields').style.gridTemplateColumns = layout.showIdToken ? '' : '1fr';
  panel.querySelector('#accessTokenLabel').textContent = layout.tokenLabel;
  panel.querySelector('#idTokenValue').textContent = tokenDisplay(body.id_token, tokenView.idToken);
  panel.querySelector('#accessTokenValue').textContent = tokenDisplay(body.access_token, tokenView.accessToken);
  panel.querySelector('#decodeIdToken').checked = tokenView.idToken === 'decoded';
  panel.querySelector('#decodeAccessToken').checked = tokenView.accessToken === 'decoded';
  const error = panel.querySelector('#tokenResultError');
  const hasTokens = body.id_token || body.access_token;
  error.hidden = Boolean(hasTokens);
  if (!hasTokens) error.textContent = JSON.stringify(redact(body), null, 2);
}
export function showTokenResult(status, body, resultFlow = state.flow, context = {}) {
  tokenResultsByFlow[resultFlow] = {status,body,flow:resultFlow,connection:context.connection,traceFlowId:context.traceFlowId,...(resultFlow === 'authcode' ? {protocol:context.protocol || authorizationProtocol(),pkce:typeof context.pkce === 'boolean' ? context.pkce : authorizationPkce()} : {})};
  if (resultFlow === state.flow) renderTokenResult();
}


// Refresh credentials and connection snapshots live only in this flow's page memory.
function renderRefreshToken(panel, result) {
  const token = result.body.refresh_token;
  const available = typeof token === 'string' && Boolean(token);
  panel.querySelector('#refreshTokenCard').hidden = !available;
  panel.querySelector('#refreshTokenValue').textContent = available ? (result.revealRefresh ? token : 'Hidden — use Reveal refresh token or Copy encoded token.') : '';
  panel.querySelector('#revealRefreshToken').checked = Boolean(result.revealRefresh);
  const connection = result.connection;
  panel.querySelector('#refreshConnectionHint').textContent = connection
    ? 'Refresh uses the original connection: ' + connection.clientId + ' · ' + connection.tokenEndpoint + '. Changing the connection editor does not change this token’s destination.'
    : 'Start a new token request to associate this refresh token with its issuing connection.';
  const button = panel.querySelector('#refreshAccessToken');
  button.disabled = Boolean(!available || !connection || result.refreshPending || result.refreshInvalid);
  button.textContent = result.refreshPending ? 'Refreshing…' : 'Refresh access token';
  panel.querySelector('#refreshTokenStatus').textContent = result.refreshPending ? 'Request in progress.'
    : result.refreshInvalid ? 'Refresh token rejected. Start a new authorization to obtain another.'
    : result.refreshed ? (result.refreshRetained ? 'Access token refreshed. The provider returned no replacement refresh token; the existing one is retained.' : 'Access token refreshed. The replacement refresh token is now used.')
    : 'Manual refresh only. Tokens are kept in page memory and removed by Clear tokens or a page reload.';
  const error = panel.querySelector('#refreshTokenError');
  error.hidden = !result.refreshError;
  error.textContent = result.refreshError ? JSON.stringify(redact(result.refreshError),null,2) : '';
}
