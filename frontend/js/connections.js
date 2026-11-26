import {$, $$, setStatus} from './dom.js';
import {state} from './state.js';
import {postJson} from './api.js';
import {addTrace} from './components/trace.js';

export const connectionKeys = ['connectionMode', 'metadataUrl', 'issuer', 'authorizationEndpoint', 'tokenEndpoint', 'deviceAuthorizationEndpoint', 'clientId', 'clientSecret', 'clientAuth', 'redirectUri', 'discoveryLoadedAt'];
export let profiles = [], activeProfile = '', loadedMetadataUrl = '', metadataCandidate = null;
let discoveryRequest = 0, discoveryLoadedAt = '';
let onConnectionChange = () => {};

export function connectionValue(key) { return $('[data-connection="' + key + '"]')?.value.trim() || ''; }
export function setConnectionValue(key, value) { const input = $('[data-connection="' + key + '"]'); if (input) input.value = value || ''; }
export function connectionFields() {
  return {...Object.fromEntries(connectionKeys.map(key => [key, connectionValue(key)])), discoveryLoadedAt, profileId: activeProfile};
}
export function setConnectionEditorOpen(open) {
  $('#connection').hidden = !open;
  $('#editConnection').setAttribute('aria-expanded', String(open));
}

export function renderConnectionSummary() {
  const clientId = connectionValue('clientId');
  let provider = '';
  try { provider = new URL(connectionValue('tokenEndpoint')).host; } catch {}
  $('#connectionSummary').textContent = !clientId && !provider
    ? 'Choose a saved connection or edit connection settings to get started.'
    : (provider || 'Provider not set') + ' · ' + (clientId || 'Client ID not set') + ' · ' +
      (connectionValue('connectionMode') === 'manual' ? 'Manual endpoints' : 'Discovery');
  onConnectionChange();
}

export function connectionError(needsAuthorization = false) {
  if (connectionValue('connectionMode') === 'discovery' && (!loadedMetadataUrl || loadedMetadataUrl !== connectionValue('metadataUrl')))
    return 'Load the current OpenID configuration URL before saving or running a flow.';
  if (!connectionValue('tokenEndpoint')) return 'A token endpoint is required.';
  if (needsAuthorization && !connectionValue('authorizationEndpoint')) return 'An authorization endpoint is required for this flow.';
  if (!connectionValue('clientId')) return 'A client ID is required.';
  if (needsAuthorization && !connectionValue('redirectUri')) return 'A redirect URI is required.';
  return '';
}
export function reportError(message) {
  setConnectionEditorOpen(true);
  $('#connectionStatus').textContent = message;
  setStatus('Check connection');
  addTrace('Connection error', {error: message});
}
export function renderConnectionApplicability() {
  const needsBrowserRedirect = state.flow === 'authcode';
  for (const key of ['authorizationEndpoint', 'redirectUri']) {
    const input = $('[data-connection="' + key + '"]');
    input.disabled = !needsBrowserRedirect;
    input.closest('label').classList.toggle('inactive-field', !needsBrowserRedirect);
    input.title = needsBrowserRedirect ? '' : 'Not used by this flow. The value is retained in the connection.';
  }
  const deviceInput = $('[data-connection="deviceAuthorizationEndpoint"]');
  deviceInput.disabled = state.flow !== 'device';
  deviceInput.closest('label').classList.toggle('inactive-field', state.flow !== 'device');
  deviceInput.title = state.flow === 'device' ? '' : 'Not used by this flow. The value is retained in the connection.';
  $('#flowConnectionHint').textContent = needsBrowserRedirect
    ? 'This flow uses the authorization endpoint, token endpoint and redirect URI.'
    : state.flow === 'device' ? 'This flow uses the device authorization and token endpoints. No redirect URI or PKCE is used. The device endpoint can be entered manually here even when the other endpoints use discovery.'
    : 'This flow uses the token endpoint. Authorization endpoint and redirect URI are inactive; their values are retained.';
}
export function renderConnectionMode() {
  const manual = connectionValue('connectionMode') === 'manual';
  $('#discoveryControls').hidden = manual;
  $('#endpointFields').hidden = !manual && !connectionValue('tokenEndpoint');
  for (const key of ['authorizationEndpoint','tokenEndpoint']) $('[data-connection="' + key + '"]').readOnly = !manual;
  $('[data-connection="deviceAuthorizationEndpoint"]').readOnly = false;
  $('[data-connection="issuer"]').closest('label').hidden = manual;
  $('#loadMetadata').textContent = loadedMetadataUrl ? 'Refresh provider configuration' : 'Load configuration';
  renderConnectionApplicability();
  renderConnectionSummary();
}
export function invalidateDiscovery() {
  discoveryRequest++;
  metadataCandidate = null;
  $('#metadataReview').hidden = true;
  $('#loadMetadata').disabled = false;
}
export function resetConnection() {
  invalidateDiscovery();
  activeProfile = '';
  loadedMetadataUrl = '';
  discoveryLoadedAt = '';
  for (const key of connectionKeys) setConnectionValue(key, '');
  setConnectionValue('connectionMode', 'discovery');
  setConnectionValue('clientAuth', 'basic');
  setConnectionValue('redirectUri', location.origin + '/');
  $('#profileName').value = '';
  $('#profile').value = '';
  $('#deleteProfile').disabled = true;
  $('[data-connection="clientSecret"]').placeholder = 'Optional for public clients';
  $('#connectionStatus').textContent = 'Unsaved connection. Flow settings below are not saved in profiles.';
  $('#discoveryStatus').textContent = 'Paste the full HTTPS metadata URL, then load the provider configuration.';
  renderConnectionMode();
}
export function applyProfile(profile) {
  resetConnection();
  activeProfile = profile.id;
  for (const key of connectionKeys) if (key !== 'clientSecret') setConnectionValue(key, profile[key]);
  setConnectionValue('connectionMode', profile.connectionMode || 'manual');
  setConnectionValue('clientAuth', profile.clientAuth || 'basic');
  setConnectionValue('redirectUri', profile.redirectUri || location.origin + '/');
  loadedMetadataUrl = profile.connectionMode === 'discovery' && profile.discoveryLoadedAt ? profile.metadataUrl : '';
  discoveryLoadedAt = profile.discoveryLoadedAt || '';
  $('#profileName').value = profile.name;
  $('#profile').value = profile.id;
  $('#deleteProfile').disabled = false;
  $('[data-connection="clientSecret"]').placeholder = profile.hasClientSecret ? 'Saved securely — leave blank to reuse' : 'Optional for public clients';
  $('#connectionStatus').textContent = profile.configurationUnavailable ? 'Saved configuration unavailable. Enter connection details and save to recreate it.' : 'Saved connection loaded. Flow settings remain independent.';
  $('#discoveryStatus').textContent = discoveryLoadedAt ? 'Using saved provider configuration from ' + new Date(discoveryLoadedAt).toLocaleString() + '. Refresh only when needed.' : 'Using saved provider endpoints. Refresh only when needed.';
  renderConnectionMode();
  addTrace('Profile loaded', {id: profile.id, name: profile.name});
}
export function renderProfiles() {
  const select = $('#profile');
  select.replaceChildren(new Option('New / unsaved connection', ''));
  for (const profile of profiles) select.add(new Option(profile.name, profile.id));
  select.value = activeProfile;
}
export async function loadProfiles() {
  const response = await fetch('/api/profiles');
  const result = await response.json();
  if (!response.ok || !Array.isArray(result)) throw new Error(result.error || 'Could not load profiles.');
  profiles = result;
  renderProfiles();
}
export function applyDiscovery(candidate) {
  for (const key of ['metadataUrl','issuer','authorizationEndpoint','tokenEndpoint','deviceAuthorizationEndpoint']) setConnectionValue(key, candidate[key]);
  loadedMetadataUrl = candidate.metadataUrl;
  discoveryLoadedAt = candidate.discoveryLoadedAt;
  metadataCandidate = null;
  $('#metadataReview').hidden = true;
  $('#discoveryStatus').textContent = 'Provider configuration loaded at ' + new Date(discoveryLoadedAt).toLocaleString() + '.';
  $('#connectionStatus').textContent = 'Connection updated. Save the profile to keep these settings.';
  renderConnectionMode();
}
export async function loadMetadata() {
  const metadataUrl = connectionValue('metadataUrl');
  if (!metadataUrl) return reportError('Enter the full OpenID configuration URL.');
  const requestId = ++discoveryRequest;
  metadataCandidate = null;
  $('#metadataReview').hidden = true;
  $('#loadMetadata').disabled = true;
  $('#discoveryStatus').textContent = 'Loading provider configuration…';
  addTrace('Provider configuration request', {url: metadataUrl});
  try {
    const response = await postJson('/api/discovery', {metadataUrl});
    const candidate = await response.json();
    if (requestId !== discoveryRequest) return;
    if (!response.ok) throw new Error(candidate.error || 'Provider configuration could not be loaded.');
    const current = connectionFields();
    const changes = ['issuer','authorizationEndpoint','tokenEndpoint','deviceAuthorizationEndpoint'].filter(key => (current[key] || '') !== (candidate[key] || ''));
    if (current.tokenEndpoint && changes.length) {
      metadataCandidate = candidate;
      $('#metadataChanges').replaceChildren();
      const labels = {issuer:'Issuer',authorizationEndpoint:'Authorization endpoint',tokenEndpoint:'Token endpoint',deviceAuthorizationEndpoint:'Device authorization endpoint'};
      for (const key of changes) {
        const row = document.createElement('div');
        row.className = 'metadata-change';
        const title = document.createElement('strong');
        title.textContent = labels[key];
        const before = document.createElement('div');
        before.textContent = 'Current: ' + (current[key] || 'Not set');
        const after = document.createElement('div');
        after.textContent = 'Updated: ' + candidate[key];
        row.append(title, before, after);
        $('#metadataChanges').append(row);
      }
      $('#metadataReview').hidden = false;
      $('#discoveryStatus').textContent = 'Provider changes found. Review them before applying.';
    } else {
      applyDiscovery(candidate);
    }
    addTrace('Provider configuration received', {issuer:candidate.issuer,authorizationEndpoint:candidate.authorizationEndpoint,tokenEndpoint:candidate.tokenEndpoint});
  } catch (error) {
    if (requestId !== discoveryRequest) return;
    $('#discoveryStatus').textContent = error.message + ' Current configuration was kept.';
    setStatus('Discovery failed');
    addTrace('Provider configuration failed', {error:error.message});
  } finally {
    if (requestId === discoveryRequest) $('#loadMetadata').disabled = false;
  }
}

export function restorePendingConnection(pending) {
  for (const key of connectionKeys) setConnectionValue(key,pending[key]);
  activeProfile = pending.profileId || '';
  loadedMetadataUrl = pending.metadataUrl || '';
  discoveryLoadedAt = pending.discoveryLoadedAt || '';
}

export function bindConnections(onChange = () => {}) {
  onConnectionChange = onChange;
  $('#editConnection').onclick = () => setConnectionEditorOpen($('#connection').hidden);
  $('#closeConnection').onclick = () => {
    setConnectionEditorOpen(false);
    $('#editConnection').focus();
  };
  $('#loadMetadata').onclick = loadMetadata;
  $('#applyMetadata').onclick = () => { if (metadataCandidate) applyDiscovery(metadataCandidate); };
  $('#keepMetadata').onclick = () => {
    metadataCandidate = null;
    $('#metadataReview').hidden = true;
    $('#discoveryStatus').textContent = 'Current provider configuration kept.';
  };
  $('[data-connection="connectionMode"]').onchange = () => {
    invalidateDiscovery();
    renderConnectionMode();
    $('#connectionStatus').textContent = 'Connection method changed. Save to update the profile.';
  };
  $('[data-connection="metadataUrl"]').oninput = () => {
    invalidateDiscovery();
    $('#discoveryStatus').textContent = connectionValue('metadataUrl') === loadedMetadataUrl ? 'Using the loaded provider configuration.' : 'URL changed. Load this URL before saving or running a flow.';
  };
  $$('[data-connection]').forEach(input => input.addEventListener('input', () => {
    if (connectionValue('connectionMode') === 'manual' && ['authorizationEndpoint','tokenEndpoint'].includes(input.dataset.connection)) {
      loadedMetadataUrl = '';
      discoveryLoadedAt = '';
    }
    $('#connectionStatus').textContent = 'Connection edited. Requests use these values; save to update the profile.';
    renderConnectionSummary();
  }));
  $('#profile').onchange = event => {
    const profile = profiles.find(item => item.id === event.target.value);
    if (profile) applyProfile(profile); else resetConnection();
  };
  $('#newProfile').onclick = () => { resetConnection(); setConnectionEditorOpen(true); addTrace('New connection',{}); };
  $('#saveProfile').onclick = async () => {
    const error = connectionError();
    if (error) return reportError(error);
    const name = $('#profileName').value.trim();
    if (!name) return reportError('Enter a profile name before saving.');
    const {profileId, ...config} = connectionFields();
    const payload = {...config,id:activeProfile || crypto.randomUUID(),name};
    $('#saveProfile').disabled = true;
    try {
      const response = await postJson('/api/profiles', payload);
      const saved = await response.json();
      if (!response.ok) throw new Error(saved.error || 'Could not save profile.');
      profiles = profiles.filter(profile => profile.id !== saved.id).concat(saved);
      renderProfiles();
      applyProfile(saved);
      $('#connectionStatus').textContent = 'Profile saved. Client secret remains on the server.';
      addTrace('Profile saved',{id:saved.id,name:saved.name});
    } catch (error) { reportError(error.message); }
    finally { $('#saveProfile').disabled = false; }
  };
  $('#deleteProfile').onclick = async () => {
    if (!activeProfile || !confirm('Delete profile “' + $('#profileName').value + '”?')) return;
    try {
      const response = await fetch('/api/profiles/' + encodeURIComponent(activeProfile), {method:'DELETE'});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Could not delete profile.');
      profiles = profiles.filter(profile => profile.id !== activeProfile);
      resetConnection();
      renderProfiles();
      addTrace('Profile deleted',{id:data.deleted});
    } catch (error) { reportError(error.message); }
  };
}
