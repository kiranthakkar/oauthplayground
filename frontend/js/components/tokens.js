import {renderOciApiTester,clearOciApiTest} from './oci-api-tester.js';
import {$, setStatus, setTone} from '../dom.js';
import {OCI_CAPABILITIES} from '../providers/trust-capabilities.js';
import {state} from '../state.js';
import {authorizationProtocol, authorizationPkce} from '../playground/authorization-options.js';
import {renderApiTester, clearApiTest} from './api-tester.js';
import {redact} from '../security/redaction.js';

export let latestTokenResult = null;
export const tokenResultsByFlow = {};
const resultGenerations=new Map(),pendingTokenFlows=new Set();
export function setTokenPending(flow,pending){if(pending)pendingTokenFlows.add(flow);else pendingTokenFlows.delete(flow);if(state.flow===flow)renderTokenResult();}
export const tokenResultGeneration=flow=>resultGenerations.get(flow)||0;
const advanceGeneration=flow=>resultGenerations.set(flow,tokenResultGeneration(flow)+1);
let onTrustSetupHandoff = () => {};
export function bindTrustSetupHandoff(action) { onTrustSetupHandoff=action; }
export function clientCredentialsHandoffResult() {
  const result=latestTokenResult;
  return result?.flow==='twoleg' && result.status>=200 && result.status<300 && !result.body.error &&
    typeof result.body.access_token==='string' && result.body.access_token.trim() &&
    (!result.body.token_type || String(result.body.token_type).toLowerCase()==='bearer') &&
    result.connection?.tokenEndpoint ? result : null;
}
const ociHandoffs=new Map();
export function bindOciHandoff(flow,action){ociHandoffs.set(flow,action);}
export function bindUpstHandoff(action){bindOciHandoff('upst',action);}
export const upstHandoffResult=kind=>ociHandoffResult(kind);
export function ociHandoffResult(kind){
  const result=latestTokenResult;
  if(!['id_token','access_token'].includes(kind)||!result||!['authcode','device','twoleg'].includes(result.flow)||result.status<200||result.status>=300||result.body.error||!result.connection?.tokenEndpoint)return null;
  if(kind==='id_token'&&!idTokenHandoffResult())return null;
  const token=result.body[kind];if(typeof token!=='string'||!token.trim())return null;
  try{decodeJwt(token);return result;}catch{return null;}
}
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
  upst: {showIdToken:false,tokenLabel:'UPST'},
  rpst: {showIdToken:false,tokenLabel:'RPST'},
  jwtoauth: {showIdToken:false,tokenLabel:'Access token'},
};
export function tokenResultPanel() {
  let panel = document.querySelector('#tokenResult');
  if (panel) return panel;
  panel = document.createElement('section');
  panel.id = 'tokenResult';
  panel.className = 'token-result';
  panel.setAttribute('aria-label', 'Token exchange response');
  panel.innerHTML = `<div class="section-heading"><h2>Token exchange response</h2><button type="button" class="secondary" id="clearTokens" title="Clear this flow’s displayed response. Does not revoke tokens or clear the request trace.">Clear tokens</button></div>
    <p class="sub" id="tokenResultStatus"></p>
    <div class="fields token-cards">
      <section class="token-card" id="idTokenCard">
        <div class="section-heading"><h3>ID token</h3><button type="button" class="secondary" id="copyIdToken">Copy encoded token</button></div>
        <label class="check-label"><input type="checkbox" id="decodeIdToken"> Show decoded token</label>
        <pre class="token-value" id="idTokenValue"></pre>
        <details class="token-use" id="idTokenHandoff" name="token-use" hidden><summary aria-label="Use ID token">Use token <span aria-hidden="true">▾</span></summary><div class="token-use-options"><section class="token-use-group" role="group" aria-labelledby="idTokenExchangeHeading"><h4 id="idTokenExchangeHeading">Token exchange</h4><button type="button" id="useForIdJag">ID token → ID-JAG exchange</button><button type="button" id="useIdTokenForJwtOauth" hidden>JWT → OAuth access token</button><button type="button" id="useIdTokenForUpst" hidden>JWT → UPST</button><button type="button" id="useIdTokenForRpst" hidden>JWT → RPST</button></section><p class="hint">Fills the destination form. Review before sending.</p></div></details>
      </section>
      <section class="token-card">
        <div class="section-heading"><h3 id="accessTokenLabel">Access token</h3><button type="button" class="secondary" id="copyAccessToken">Copy encoded token</button></div>
        <label class="check-label"><input type="checkbox" id="decodeAccessToken"> Show decoded token</label>
        <pre class="token-value" id="accessTokenValue"></pre>
        <details class="token-use" id="accessTokenHandoff" name="token-use" hidden><summary id="accessTokenUseSummary" aria-label="Use access token">Use token <span aria-hidden="true">▾</span></summary><div class="token-use-options">
          <section id="tokenExchangeHandoff" class="token-use-group" role="group" aria-labelledby="accessTokenExchangeHeading" hidden>
            <h4 id="accessTokenExchangeHeading">Token exchange</h4>
            <div id="upstJwtHandoff" hidden><button type="button" id="useAccessTokenForJwtOauth">JWT → OAuth access token</button><button type="button" id="useAccessTokenForUpst">JWT → UPST</button><button type="button" id="useAccessTokenForRpst">JWT → RPST</button></div>
            <div id="idJagHandoff" hidden><button type="button" id="useInNextExchange">ID-JAG → Access token exchange</button></div>
          </section>
          <section id="trustSetupHandoff" class="token-use-group" role="group" aria-labelledby="trustSetupHeading" hidden><h4 id="trustSetupHeading">Trust configuration<span class="token-use-provider">OCI IAM Domains</span></h4>${OCI_CAPABILITIES.map((capability,index)=>`<button type="button" id="${index===0?'useForTrustSetup':'useForTrust_'+capability.id}">${capability.label}</button>`).join('')}</section>
          <section id="serviceUsersHandoff" class="token-use-group" role="group" aria-labelledby="serviceUsersHeading" hidden><h4 id="serviceUsersHeading">Service users</h4><button type="button" id="useForServiceUsers">Service-user management</button></section>
          <p class="hint">Fills the destination form. Review before sending.</p>
        </div></details>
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
  panel.querySelector('#decodeAccessToken').onchange = event => { if(['upst','rpst'].includes(latestTokenResult?.flow))latestTokenResult.ociDecoded=event.target.checked;else tokenView.accessToken = event.target.checked ? 'decoded' : 'encoded'; renderTokenResult(); };
  panel.querySelector('#copyIdToken').onclick = () => copyEncodedToken('id_token');
  panel.querySelector('#copyAccessToken').onclick = () => copyEncodedToken('access_token');
  panel.querySelector('#copyRefreshToken').onclick = () => copyEncodedToken('refresh_token');
  panel.querySelector('#revealRefreshToken').onchange = event => {
    if (latestTokenResult) latestTokenResult.revealRefresh = event.target.checked;
    renderTokenResult();
  };
  panel.querySelector('#refreshAccessToken').onclick = () => onRefresh();
  const useToken = action => () => { closeTokenUseMenus(panel); return action(); };
  OCI_CAPABILITIES.forEach((capability,index)=>{
    panel.querySelector(index===0?'#useForTrustSetup':'#useForTrust_'+capability.id).onclick=useToken(()=>onTrustSetupHandoff(capability.id));
  });
  for(const [flow,name] of [['jwtoauth','JwtOauth'],['upst','Upst'],['rpst','Rpst']]){
    panel.querySelector('#useIdTokenFor'+name).onclick=useToken(()=>ociHandoffs.get(flow)?.('id_token'));
    panel.querySelector('#useAccessTokenFor'+name).onclick=useToken(()=>ociHandoffs.get(flow)?.('access_token'));
  }
  panel.querySelector('#useForServiceUsers').onclick=useToken(()=>onTrustSetupHandoff('service-users'));
  panel.querySelector('#useForIdJag').onclick = useToken(() => onIdTokenHandoff());
  panel.querySelector('#useInNextExchange').onclick = useToken(() => onIdJagHandoff());
  for (const id of ['idTokenHandoff','accessTokenHandoff']) {
    const menu=panel.querySelector('#'+id);
    menu.onkeydown = event => {
      if (event.key==='Escape' && menu.open) {
        menu.open=false;menu.querySelector('summary').focus();event.preventDefault();
      }
    };
  }
  panel.querySelector('#clearTokens').onclick = clearTokenResult;
  return panel;
}
function closeTokenUseMenus(panel) {
  for (const id of ['idTokenHandoff','accessTokenHandoff']) panel.querySelector('#'+id).open=false;
}
export function clearTokenResult() {
  advanceGeneration(state.flow);
  onClearTokens(state.flow);
  delete tokenResultsByFlow[state.flow];
  clearApiTest(state.flow);
  if(['upst','rpst'].includes(state.flow))clearOciApiTest(state.flow);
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
  if(['upst','rpst'].includes(latestTokenResult?.flow)&&key==='access_token')key='token';
  const token = latestTokenResult?.body?.[key];
  const label = {token:latestTokenResult?.flow==='rpst'?'RPST':'UPST',id_token:'ID',access_token:'Access',refresh_token:'Refresh'}[key];
  if (!token) return setStatus(`No ${label} token to copy`);
  navigator.clipboard.writeText(token).then(() => setStatus(`${label} token copied`));
}
export function renderTokenResult() {
  latestTokenResult = state.workspace === 'configure' ? null : tokenResultsByFlow[state.flow] || null;
  const existingPanel = document.querySelector('#tokenResult');
  if (existingPanel) closeTokenUseMenus(existingPanel);
  if (!latestTokenResult) {
    if (existingPanel) existingPanel.hidden = true;
    renderApiTester(null);renderOciApiTester(null);
    return;
  }
  const {status, body} = latestTokenResult, panel = tokenResultPanel();
  panel.hidden = false;
  const adminHandoff=Boolean(clientCredentialsHandoffResult());
  panel.querySelector('#trustSetupHandoff').hidden = !adminHandoff;
  panel.querySelector('#serviceUsersHandoff').hidden = !adminHandoff;
  panel.querySelector('#useIdTokenForJwtOauth').hidden=!ociHandoffResult('id_token');
  panel.querySelector('#useIdTokenForUpst').hidden=!ociHandoffResult('id_token');
  panel.querySelector('#useIdTokenForRpst').hidden=!ociHandoffResult('id_token');
  panel.querySelector('#upstJwtHandoff').hidden=!upstHandoffResult('access_token');
  panel.querySelector('#idTokenHandoff').hidden = !idTokenHandoffResult();
  panel.querySelector('#idJagHandoff').hidden = !(state.flow === 'idjag' && status >= 200 && status < 300 && !body.error && !latestTokenResult.refreshed && typeof body.access_token === 'string' && body.access_token && (!body.issued_token_type || body.issued_token_type === 'urn:ietf:params:oauth:token-type:id-jag'));
  panel.querySelector('#tokenExchangeHandoff').hidden=panel.querySelector('#idJagHandoff').hidden&&panel.querySelector('#upstJwtHandoff').hidden;
  panel.querySelector('#accessTokenHandoff').hidden=panel.querySelector('#tokenExchangeHandoff').hidden&&panel.querySelector('#trustSetupHandoff').hidden&&panel.querySelector('#serviceUsersHandoff').hidden;
  panel.querySelector('#accessTokenUseSummary').setAttribute('aria-label',state.flow==='idjag'?'Use ID-JAG token':'Use access token');
  const layout = {...tokenResponseLayout[state.flow]};
  if (state.flow === 'authcode') layout.showIdToken = latestTokenResult.protocol === 'oidc';
  panel.querySelector('#tokenResultStatus').textContent = `HTTP ${status}` + (state.flow === 'authcode' ? (latestTokenResult.refreshed ? ' · Refresh response · Original authorization: ' : ' · Last request: ') + (latestTokenResult.protocol === 'oidc' ? 'OpenID Connect' : 'OAuth 2.0') + ' · PKCE ' + (latestTokenResult.pkce ? 'on (S256)' : 'off') : '');
  setTone(panel.querySelector('#tokenResultStatus'),body.error?'error':status);
  if (state.flow === 'device') layout.showIdToken = Boolean(body.id_token);
  if (latestTokenResult.refreshed) layout.tokenLabel = 'Access token';
  renderRefreshToken(panel, latestTokenResult);
  renderApiTester(latestTokenResult);renderOciApiTester(latestTokenResult);
  panel.querySelector('#idTokenCard').hidden = !layout.showIdToken;
  panel.querySelector('.fields').style.gridTemplateColumns = layout.showIdToken ? '' : '1fr';
  panel.querySelector('#accessTokenLabel').textContent = layout.tokenLabel;
  panel.querySelector('#idTokenValue').textContent = tokenDisplay(body.id_token, tokenView.idToken);
  const resultToken=['upst','rpst'].includes(state.flow)?body.token:body.access_token;
  const accessView=['upst','rpst'].includes(state.flow)?(latestTokenResult.ociDecoded?'decoded':'encoded'):tokenView.accessToken;
  panel.querySelector('#accessTokenValue').textContent=tokenDisplay(resultToken,accessView);
  panel.querySelector('#decodeIdToken').checked = tokenView.idToken === 'decoded';
  panel.querySelector('#decodeAccessToken').checked = accessView === 'decoded';
  const error = panel.querySelector('#tokenResultError');
  const hasTokens = ['upst','rpst'].includes(state.flow)?body.token:body.id_token || body.access_token;
  error.hidden = Boolean(hasTokens);
  if (!hasTokens) error.textContent = JSON.stringify(redact(body), null, 2);
}
export function showTokenResult(status, body, resultFlow = state.flow, context = {}) {
  advanceGeneration(resultFlow);
  tokenResultsByFlow[resultFlow] = {status,body,flow:resultFlow,connection:context.connection,traceFlowId:context.traceFlowId,...(resultFlow === 'authcode' ? {protocol:context.protocol || authorizationProtocol(),pkce:typeof context.pkce === 'boolean' ? context.pkce : authorizationPkce()} : {})};
  if (resultFlow === state.flow) renderTokenResult();
}


// Refresh credentials and connection snapshots live only in this flow's page memory.
function renderRefreshToken(panel, result) {
  const token = result.body.refresh_token;
  const available = !['upst','rpst'].includes(result.flow) && typeof token === 'string' && Boolean(token);
  panel.querySelector('#refreshTokenCard').hidden = !available;
  panel.querySelector('#refreshTokenValue').textContent = available ? (result.revealRefresh ? token : 'Hidden — use Reveal refresh token or Copy encoded token.') : '';
  panel.querySelector('#revealRefreshToken').checked = Boolean(result.revealRefresh);
  const connection = result.connection;
  panel.querySelector('#refreshConnectionHint').textContent = connection
    ? 'Refresh uses the original connection: ' + connection.clientId + ' · ' + connection.tokenEndpoint + '. Changing the connection editor does not change this token’s destination.'
    : 'Start a new token request to associate this refresh token with its issuing connection.';
  const button = panel.querySelector('#refreshAccessToken');
  button.disabled = Boolean(!available || !connection || pendingTokenFlows.has(result.flow) || result.refreshPending || result.refreshInvalid);
  button.textContent = result.refreshPending ? 'Refreshing…' : 'Refresh access token';
  panel.querySelector('#refreshTokenStatus').textContent = result.refreshPending ? 'Request in progress.'
    : result.refreshInvalid ? 'Refresh token rejected. Start a new authorization to obtain another.'
    : result.refreshed ? (result.refreshRetained ? 'Access token refreshed. The provider returned no replacement refresh token; the existing one is retained.' : 'Access token refreshed. The replacement refresh token is now used.')
    : 'Manual refresh only. Tokens are kept in page memory and removed by Clear tokens or a page reload.';
  setTone(panel.querySelector('#refreshTokenStatus'),result.refreshError?'error':result.refreshed?'success':'neutral');
  const error = panel.querySelector('#refreshTokenError');
  error.hidden = !result.refreshError;
  error.textContent = result.refreshError ? JSON.stringify(redact(result.refreshError),null,2) : '';
}
