import {$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {redact} from '../security/redaction.js';

export let latestTokenResult = null;
export const tokenResultsByFlow = {};
const tokenView = {idToken: 'encoded', accessToken: 'encoded'};
const tokenResponseLayout = {
  oidc: {showIdToken: true, tokenLabel: 'Access token'},
  twoleg: {showIdToken: false, tokenLabel: 'Access token'},
  threeleg: {showIdToken: false, tokenLabel: 'Access token'},
  idjag: {showIdToken: false, tokenLabel: 'ID-JAG token'},
  jagaccess: {showIdToken: false, tokenLabel: 'Access token'},
};
export function tokenResultPanel() {
  let panel = document.querySelector('#tokenResult');
  if (panel) return panel;
  panel = document.createElement('section');
  panel.id = 'tokenResult';
  panel.className = 'card';
  panel.style.marginTop = '18px';
  panel.innerHTML = `<div class="row" style="margin-top:0;justify-content:space-between"><h2 style="margin:0">Token exchange response</h2><button class="secondary" id="clearTokens" title="Clear this flow’s displayed response. Does not revoke tokens or clear the request trace.">Clear tokens</button></div><p class="sub" id="tokenResultStatus"></p>
    <div class="fields" style="margin-top:16px">
      <section class="card" id="idTokenCard" style="padding:14px"><div class="row" style="margin-top:0;justify-content:space-between"><h3 style="margin:0">ID token</h3><button class="secondary" id="copyIdToken">Copy encoded token</button></div><label class="hint"><input type="checkbox" id="decodeIdToken"> Show decoded token</label><pre id="idTokenValue" style="max-height:260px;overflow:auto;background:#07111e;padding:12px;border-radius:8px;white-space:pre-wrap;word-break:break-word"></pre></section>
      <section class="card" style="padding:14px"><div class="row" style="margin-top:0;justify-content:space-between"><h3 id="accessTokenLabel" style="margin:0">Access token</h3><button class="secondary" id="copyAccessToken">Copy encoded token</button></div><label class="hint"><input type="checkbox" id="decodeAccessToken"> Show decoded token</label><pre id="accessTokenValue" style="max-height:260px;overflow:auto;background:#07111e;padding:12px;border-radius:8px;white-space:pre-wrap;word-break:break-word"></pre></section>
    </div><pre id="tokenResultError" hidden style="margin-top:14px;max-height:180px;overflow:auto;background:#07111e;padding:12px;border-radius:8px;white-space:pre-wrap;word-break:break-word"></pre>`;
  document.querySelector('#callback').after(panel);
  panel.querySelector('#decodeIdToken').onchange = event => { tokenView.idToken = event.target.checked ? 'decoded' : 'encoded'; renderTokenResult(); };
  panel.querySelector('#decodeAccessToken').onchange = event => { tokenView.accessToken = event.target.checked ? 'decoded' : 'encoded'; renderTokenResult(); };
  panel.querySelector('#copyIdToken').onclick = () => copyEncodedToken('id_token');
  panel.querySelector('#copyAccessToken').onclick = () => copyEncodedToken('access_token');
  panel.querySelector('#clearTokens').onclick = clearTokenResult;
  return panel;
}
export function clearTokenResult() {
  delete tokenResultsByFlow[state.flow];
  const panel = document.querySelector('#tokenResult');
  if (panel) {
    for (const selector of ['#idTokenValue', '#accessTokenValue', '#tokenResultError', '#tokenResultStatus']) {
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
  if (!token) return setStatus(`No ${key === 'id_token' ? 'ID' : 'access'} token to copy`);
  navigator.clipboard.writeText(token).then(() => setStatus(`${key === 'id_token' ? 'ID' : 'Access'} token copied`));
}
export function renderTokenResult() {
  latestTokenResult = tokenResultsByFlow[state.flow] || null;
  const existingPanel = document.querySelector('#tokenResult');
  if (!latestTokenResult) {
    if (existingPanel) existingPanel.hidden = true;
    return;
  }
  const {status, body} = latestTokenResult, panel = tokenResultPanel();
  panel.hidden = false;
  const layout = tokenResponseLayout[state.flow] || tokenResponseLayout.oidc;
  panel.querySelector('#tokenResultStatus').textContent = `HTTP ${status}`;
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
export function showTokenResult(status, body, resultFlow = state.flow) {
  tokenResultsByFlow[resultFlow] = {status, body};
  if (resultFlow === state.flow) renderTokenResult();
}
