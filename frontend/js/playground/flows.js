import {$, $$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {flowWorkspaces, renderWorkspace} from '../workspace.js';
import {connectionFields, renderConnectionApplicability} from '../connections.js';
import {renderTokenResult} from '../components/tokens.js';

export const steps = {
  oidc: [['Generate PKCE', 'Create verifier, challenge, state and nonce locally.'], ['Redirect', 'Sign in with the selected provider.'], ['Callback', 'Validate state and capture the code.'], ['Exchange', 'Relay the code and verifier to the token endpoint.']],
  twoleg: [['Prepare', 'Use the shared client connection and these scopes.'], ['Exchange', 'Relay the Client Credentials request.'], ['Inspect', 'Review the access token.']],
  threeleg: [['Generate PKCE', 'Create verifier, challenge and state locally.'], ['Consent', 'Redirect with custom scopes.'], ['Callback', 'Validate state and capture the code.'], ['Exchange', 'Request delegated tokens.']],
  idjag: [['Prepare', 'Provide an ID token and exchange parameters.'], ['Exchange', 'Use the shared connection for token exchange.'], ['Inspect', 'Review the ID-JAG token.']],
  jagaccess: [['Prepare', 'Select the target connection and provide an ID-JAG token.'], ['Exchange', 'Relay the JWT bearer request.'], ['Inspect', 'Review the access token.']]
};
export function value(key) { return $('#' + state.flow + ' [data-key="' + key + '"]')?.value.trim() || ''; }
export function fields() {
  return {...connectionFields(), flow:state.flow, scopes: value(state.flow === 'oidc' ? 'oidcScopes' : 'customScopes'), nonce: value('nonce'), prompt: value('prompt'), extra: value('extra')};
}
export function selectFlow(key) {
  if (!Object.hasOwn(flowWorkspaces, key)) return;
  state.flow = key;
  state.workspace = flowWorkspaces[key];
  state.flowByWorkspace[state.workspace] = key;
  renderWorkspace();
  renderConnectionApplicability();
  $$('[data-flow]').forEach(button => {
    const active = button.dataset.flow === state.flow;
    button.classList.toggle('active', active);
    button.setAttribute('aria-current', active ? 'page' : 'false');
  });
  $$('.flow').forEach(panel => panel.classList.toggle('active', panel.id === state.flow));
  $('#steps').innerHTML = steps[state.flow].map(([title,description]) => '<li><strong>' + title + '</strong> ' + description + '</li>').join('');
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
