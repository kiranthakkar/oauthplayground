import {$, $$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {flowWorkspaces, renderWorkspace} from '../workspace.js';
import {connectionFields, renderConnectionApplicability, switchConnectionContext} from '../connections.js';
import {renderTokenResult} from '../components/tokens.js';
import {authorizationOptions} from './authorization-options.js';

export const steps = {
  jwtoauth: [['Prepare', 'Obtain or paste a source JWT and select target scopes.'], ['Exchange', 'Request an OAuth access token using Target client authentication.'], ['Inspect', 'Review the access token and test an HTTPS API with Bearer authentication.']],
  rpst: [['Prepare', 'Provide a source JWT, resource subtype and workload public key.'], ['Exchange', 'Request an RPST at the target OCI domain.'], ['Inspect', 'Review the RPST and test a signed OCI GET.']],
  upst: [['Prepare', 'Obtain or paste a source JWT and prepare a workload public key.'], ['Exchange', 'Send to the target OCI domain using its client authentication.'], ['Inspect', 'Review the UPST. Its matching private key signs OCI requests.']],
  authcode: [['Prepare', 'Choose OAuth or OIDC and PKCE settings.'], ['Redirect', 'Sign in with the selected provider.'], ['Callback', 'Validate state and capture the code.'], ['Exchange', 'Relay the code to the token endpoint.']],
  device: [['Request code', 'Request a device code from the selected provider.'], ['Verify', 'Open the verification page and enter the user code.'], ['Poll', 'Wait for approval while respecting the provider interval.'], ['Inspect', 'Review returned tokens, refresh or test an API.']],
  twoleg: [['Prepare', 'Use the shared client connection and these scopes.'], ['Exchange', 'Relay the Client Credentials request.'], ['Inspect', 'Review the access token.']],
  idjag: [['Prepare', 'Provide an ID token and exchange parameters.'], ['Exchange', 'Use the source connection for token exchange.'], ['Inspect', 'Review the ID-JAG token.']],
  jagaccess: [['Prepare', 'Select the target connection and provide an ID-JAG token.'], ['Exchange', 'Relay the JWT bearer request.'], ['Inspect', 'Review the access token.']]
};
export function value(key) { return $('#' + state.flow + ' [data-key="' + key + '"]')?.value.trim() || ''; }
export function fields() {
  return {...connectionFields(),flow:state.flow,...(state.flow === 'authcode'
    ? authorizationOptions() : {scopes:value('customScopes'),nonce:'',prompt:'',extra:''})};
}
export function renderFlowGuide() {
  const guide = steps[state.flow].map(step => [...step]);
  if (state.flow === 'authcode') {
    const options = authorizationOptions();
    guide[0] = ['Prepare', 'Generate state' + (options.pkce ? ' and PKCE values' : '') + (options.protocol === 'oidc' ? ', plus an OIDC nonce.' : '.')];
    guide[3][1] = options.pkce ? 'Exchange the code with its PKCE verifier.' : 'Exchange the code without a PKCE verifier.';
  }
  $('#steps').innerHTML = guide.map(([title,description]) => '<li><strong>' + title + '</strong> ' + description + '</li>').join('');
}
export function selectFlow(key) {
  if (!Object.hasOwn(flowWorkspaces, key)) return;
  state.flow = key;
  state.workspace = flowWorkspaces[key];
  state.flowByWorkspace[state.workspace] = key;
  switchConnectionContext(key === 'idjag' ? 'source' : ['jagaccess','upst','rpst','jwtoauth'].includes(key) ? 'target' : 'playground');
  renderWorkspace();
  $('#sourceRoleHint').textContent=key==='idjag'?'Issues the input ID token and receives this ID-JAG issuance request.':'Optional when pasting a JWT. Used to obtain the source token via Playground.';
  $('#targetRoleHint').textContent=key==='idjag'?'Used later to redeem the ID-JAG. Not contacted by this issuance request.':'Receives this exchange and supplies its client authentication.';
  renderConnectionApplicability();
  $$('[data-flow]').forEach(button => {
    const active = button.dataset.flow === state.flow;
    button.classList.toggle('active', active);
    button.setAttribute('aria-current', active ? 'page' : 'false');
  });
  $$('.flow').forEach(panel => panel.classList.toggle('active', panel.id === state.flow));
  renderFlowGuide();
  renderTokenResult();
}
export function selectWorkspace(workspace) {
  if (workspace === 'configure') {
    state.workspace = workspace;
    renderWorkspace();
    renderTokenResult();
    setStatus('Ready');
  } else if (Object.hasOwn(state.flowByWorkspace, workspace)) {
    selectFlow(state.flowByWorkspace[workspace]);
    setStatus('Ready');
  }
}
