// Workspace rendering is independent of request execution and provider adapters.
import {$, $$} from './dom.js';
import {renderConnectionContexts} from './connections.js';
import {state} from './state.js';

export const flowWorkspaces = {
  authcode: 'playground',
  twoleg: 'playground',
  device: 'playground',
  idjag: 'exchanges',
  jagaccess: 'exchanges',
  upst: 'exchanges',
  rpst: 'exchanges',
  jwtoauth: 'exchanges',
};

const workspaceLabels = {
  playground: ['Grant flows', 'Standard protocol flows. Your choice of identity provider.'],
  exchanges: ['Token exchange', 'Choose independent source and target connections. Providers must support the requested exchange.'],
  configure: ['Trust configuration', 'Provider-specific trusts. One shared record can support multiple capabilities.'],
};

export function renderWorkspace() {
  const workspace = state.workspace;
  renderConnectionContexts();
  $$('[data-workspace]').forEach(button => {
    const active = button.dataset.workspace === workspace;
    button.classList.toggle('active', active);
    button.setAttribute('aria-pressed', String(active));
  });
  $('#grantNav').hidden = workspace !== 'playground';
  $('#exchangeNav').hidden = workspace !== 'exchanges';
  $('#configurationNav').hidden = workspace !== 'configure';
  $('#protocolWorkspace').hidden = workspace === 'configure';
  $('#providerWorkspace').hidden = workspace !== 'configure';
  $('#tracePanel').hidden = workspace === 'configure';
  $('#sidebarHeading').textContent = workspaceLabels[workspace][0];
  $('#sidebarNote').textContent = workspaceLabels[workspace][1];
}
