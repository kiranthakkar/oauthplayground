// Application wiring only; modules own connection, flow and response behavior.
import {$, $$, setStatus} from './dom.js';
import {state} from './state.js';
import {bindConnections, resetConnection, loadProfiles, connectionError, reportError} from './connections.js';
import {fields, value, selectFlow, selectWorkspace, renderFlowGuide} from './playground/flows.js';
import {bindAuthorizationOptions, renderAuthorizationOptions, renderAuthorizationWarning} from './playground/authorization-options.js';
import {startAuthorization, handleCallback} from './playground/authorization.js';
import {requestToken} from './playground/requests.js';
import {bindApiTester} from './components/api-tester.js';
import {bindDeviceAuthorization, clearDeviceAuthorization} from './playground/device.js';
import {refreshAccessToken} from './playground/refresh.js';
import {bindRefreshAction, bindTokenLifecycle, renderTokenResult, tokenResultsByFlow} from './components/tokens.js';
import {addTrace, renderTrace, copyTrace, clearTrace} from './components/trace.js';

export function bindControls() {
  bindConnections(renderAuthorizationWarning);
  bindRefreshAction(refreshAccessToken);
  bindTokenLifecycle(flow => { if (flow === 'device') clearDeviceAuthorization(); });
  bindDeviceAuthorization();
  bindApiTester(flow => tokenResultsByFlow[flow]);
  bindAuthorizationOptions(() => { renderFlowGuide(); renderTokenResult(); });
  $$('[data-workspace]').forEach(button => button.onclick = () => selectWorkspace(button.dataset.workspace));
  $('#backToPlayground').onclick = () => selectWorkspace('playground');
  $$('[data-flow]').forEach(button => button.onclick = () => {
    selectFlow(button.dataset.flow);
    setStatus('Ready');
    addTrace('Flow selected',{flow:state.flow});
  });
  $$('.authorize').forEach(button => button.onclick = startAuthorization);
  $('.token').onclick = () => {
    const error = connectionError();
    if (error) return reportError(error);
    const config = fields();
    requestToken(config,{grant_type:'client_credentials',scope:config.scopes});
  };
  $('#exchangeIdJag').onclick = () => {
    const error = connectionError();
    if (error) return reportError(error);
    const idToken = value('idToken');
    if (!idToken) return reportError('An ID token is required.');
    const config = fields();
    requestToken(config,{},'/api/id-token-to-id-jag',{idToken,scope:config.scopes,resource:value('resource')});
  };
  $('#exchangeJagAccess').onclick = () => {
    const error = connectionError();
    if (error) return reportError(error);
    const idJagToken = value('idJagToken');
    if (!idJagToken) return reportError('An ID-JAG token is required.');
    const config = fields();
    requestToken(config,{},'/api/id-jag-to-access-token',{idJagToken,scope:config.scopes});
  };
  $('#showBrowserRelay').onchange = () => renderTrace();
  $('#showSecrets').onchange = () => { renderTrace(); renderTokenResult(); };
  $('#copyTrace').onclick = () => copyTrace().then(() => setStatus('Trace copied'));
  $('#clearTrace').onclick = clearTrace;
}

export function initialize() {
  bindControls();
  resetConnection();
  renderAuthorizationOptions();
  selectFlow('authcode');
  renderTrace();
  handleCallback();
  loadProfiles().catch(error => addTrace('Profile loading failed',{error:error.message}));
  fetch('/api/secrets-status').then(response => response.json()).then(status => {
    if (status.ready) return;
    const banner = document.createElement('section');
    banner.className = 'card storage-banner';
    banner.textContent = 'Saved profiles unavailable: ' + status.error + ' Unsaved connections and metadata discovery remain available.';
    $('header').after(banner);
    addTrace('Encrypted profile storage unavailable',{code:status.code,error:status.error});
  }).catch(error => addTrace('Encrypted profile storage check failed',{error:error.message}));
}
