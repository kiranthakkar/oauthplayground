import {$, $$, setStatus} from './dom.js';
import {state} from './state.js';
import {postJson} from './api.js';
import {addTrace} from './components/trace.js';

export const connectionKeys = ['connectionMode', 'metadataUrl', 'issuer', 'authorizationEndpoint', 'tokenEndpoint', 'deviceAuthorizationEndpoint', 'clientId', 'clientSecret', 'clientAuth', 'redirectUri', 'discoveryLoadedAt'];
export let profiles = [], activeProfile = '', loadedMetadataUrl = '', metadataCandidate = null;
let discoveryRequest = 0, discoveryLoadedAt = '';
let onConnectionChange = () => {};
export let connectionContext = 'playground';
const connectionDrafts = {};
let cleanConnection='',credentialReference={};
const referenceFields=value=>value?.authorizationContextId?{authorizationContextId:value.authorizationContextId,authorizationState:value.authorizationState}:{};
const connectionSnapshot=()=>JSON.stringify({...connectionFields(),name:$('#profileName').value});
export const connectionHasUnsavedChanges=()=>Boolean(cleanConnection&&connectionSnapshot()!==cleanConnection);
function confirmConnectionReplacement(){return !connectionHasUnsavedChanges()||confirm('Discard unsaved '+(connectionContext==='playground'?'Playground':connectionContext)+' connection changes?');}
let pendingExchangeProfiles=null;
const deletingProfiles = new Set();
let onContextsChange = () => {};
export function bindConnectionContexts(callback) { onContextsChange = callback; }
function captureConnection() {
  return {fields:connectionFields(), loadedMetadataUrl, discoveryLoadedAt, cleanConnection,
    name:$('#profileName').value, secretHint:$('[data-connection="clientSecret"]').placeholder,
    status:$('#connectionStatus').textContent, discoveryStatus:$('#discoveryStatus').textContent,
    open:!$('#connection').hidden};
}
export function contextConnection(context) {
  return context === connectionContext ? connectionFields() : {...(connectionDrafts[context]?.fields || {})};
}
function hasConnectionSettings(fields) {
  return Boolean(fields.profileId || fields.metadataUrl || fields.issuer || fields.tokenEndpoint ||
    fields.authorizationEndpoint || fields.deviceAuthorizationEndpoint || fields.clientId || fields.clientSecret ||
    fields.connectionMode === 'manual' || (fields.clientAuth && fields.clientAuth !== 'basic') || (fields.redirectUri && fields.redirectUri !== location.origin + '/'));
}
// Only saved profile references survive an authorization redirect; no extra credentials.
export function exchangeProfileSelections(){
  return Object.fromEntries(['source','target'].map(role=>[role,contextConnection(role).profileId||'']));
}
export function restoreExchangeProfileSelections(value){
  if(!value||typeof value!=='object'||Array.isArray(value))return;
  pendingExchangeProfiles=Object.fromEntries(['source','target'].filter(role=>typeof value[role]==='string'&&value[role].length>0&&value[role].length<=200)
    .map(role=>[role,{id:value[role],draft:connectionDrafts[role]}]));
  restoreLoadedExchangeProfiles();
}
function restoreLoadedExchangeProfiles(final=false){
  if(!pendingExchangeProfiles)return;
  for(const [role,pending] of Object.entries(pendingExchangeProfiles)){
    if(connectionContext===role||connectionDrafts[role]!==pending.draft||hasConnectionSettings(contextConnection(role))||connectionDrafts[role]?.name){delete pendingExchangeProfiles[role];continue;}
    const profile=profiles.find(item=>item.id===pending.id);if(!profile){if(final)delete pendingExchangeProfiles[role];continue;}
    const fields=Object.fromEntries(connectionKeys.map(key=>[key,profile[key]||'']));
    fields.clientSecret='';fields.profileId=profile.id;fields.connectionMode=profile.connectionMode||'manual';fields.clientAuth=profile.clientAuth||'basic';fields.redirectUri=profile.redirectUri||location.origin+'/';
    connectionDrafts[role]={fields,name:profile.name||'',loadedMetadataUrl:fields.connectionMode==='discovery'&&fields.discoveryLoadedAt?fields.metadataUrl:'',discoveryLoadedAt:fields.discoveryLoadedAt,
      secretHint:profile.hasClientSecret?'Saved securely — leave blank to reuse':'Optional for public clients',open:false,
      status:profile.configurationUnavailable?'Saved configuration unavailable. Enter connection details and save to recreate it.':'Saved connection selection restored after sign-in.',
      discoveryStatus:'Using saved provider endpoints. Refresh only when needed.'};
    delete pendingExchangeProfiles[role];
  }
}
export function preparePlaygroundFromSource() {
  const source = connectionContext === 'source' ? captureConnection() : connectionDrafts.source;
  if (!source || !hasConnectionSettings(source.fields)) {
    switchConnectionContext('source');
    reportError('Choose or configure a Source connection before getting a token via Playground.');
    return false;
  }
  const existing = connectionContext === 'playground' ? captureConnection() : connectionDrafts.playground;
  const differs = [...connectionKeys,'profileId','authorizationContextId'].some(key => (existing?.fields[key] || '') !== (source.fields[key] || '')) ||
    (existing?.name || '') !== (source.name || '');
  if (existing && (hasConnectionSettings(existing.fields) || existing.name) && differs &&
      !confirm('Replace existing Playground connection settings, including unsaved edits, with the Source connection? Target and exchange inputs will stay unchanged.')) return false;
  // Keep the actual discovery-validation state: an edited metadata URL is not a loaded snapshot.
  connectionDrafts.playground = {...source,fields:{...source.fields},open:false,
    status:'Source connection copied for OIDC sign-in. Review settings before starting; no profile was saved.'};
  return true;
}
// Only allowlisted connection fields cross from an issuing-result snapshot.
export function prepareSourceConnection(connection) {
  const fields = Object.fromEntries(connectionKeys.map(key => [key,connection[key] || '']));
  fields.profileId = connection.profileId || '';
  Object.assign(fields,referenceFields(connection));
  const current = contextConnection('source');
  const hasSettings = hasConnectionSettings(current);
  const differs = [...connectionKeys,'profileId','authorizationContextId'].some(key => (current[key] || '') !== (fields[key] || ''));
  if (hasSettings && differs && !confirm('Replace existing Source connection settings, including unsaved edits, with the connection that issued this token? Target settings will stay unchanged.')) return false;
  if (connectionContext === 'source') {
    // The Playground action normally runs in its own context; keep this helper safe for direct callers.
    switchConnectionContext('playground');
  }
  const profile = profiles.find(item => item.id === fields.profileId);
  connectionDrafts.source = {fields,
    loadedMetadataUrl:fields.connectionMode === 'discovery' && fields.discoveryLoadedAt ? fields.metadataUrl : '',
    discoveryLoadedAt:fields.discoveryLoadedAt,
    name:profile?.name || '',
    secretHint:fields.profileId && !fields.clientSecret ? 'Saved securely — leave blank to reuse' : 'Optional for public clients',
    status:'Issuing connection copied from Playground. Review before exchanging; no profile was saved.',
    discoveryStatus:'Using the issuing connection snapshot. Refresh only when needed.',open:false};
  return true;
}
export function switchConnectionContext(context) {
  if (context === connectionContext) return;
  connectionDrafts[connectionContext] = captureConnection();
  invalidateDiscovery();
  connectionContext = context;
  const draft = connectionDrafts[context];
  resetConnection();
  if (draft) {
    for (const key of connectionKeys) setConnectionValue(key,draft.fields[key]);
    activeProfile = draft.fields.profileId || '';
    credentialReference=referenceFields(draft.fields);
    loadedMetadataUrl = draft.loadedMetadataUrl;
    discoveryLoadedAt = draft.discoveryLoadedAt;
    $('#profileName').value = draft.name;
    $('[data-connection="clientSecret"]').placeholder = draft.secretHint;
    $('#connectionStatus').textContent = draft.status;
    $('#discoveryStatus').textContent = draft.discoveryStatus;
    cleanConnection=draft.cleanConnection||connectionSnapshot();
  }
  renderProfiles();
  $('#deleteProfile').disabled = !activeProfile;
  setConnectionEditorOpen(Boolean(draft?.open));
  renderConnectionMode();
}
export function renderConnectionContexts() {
  const exchanges = state.workspace === 'exchanges';
  $('#exchangeConnections').hidden = !exchanges;
  $('#playgroundConnectionBar').hidden = exchanges;
  const role = connectionContext === 'playground' ? '' : connectionContext === 'source' ? 'Source · ' : 'Target · ';
  $('#connectionHeading').textContent = role + 'Connection settings';
  for (const context of ['source','target']) {
    const select = $('#' + context + 'Profile'), config = contextConnection(context);
    select.replaceChildren(new Option('New / unsaved connection',''));
    for (const profile of profiles) select.add(new Option(profile.name,profile.id));
    select.value = config.profileId || '';
    const profile = profiles.find(item => item.id === config.profileId);
    $('#' + context + 'Summary').textContent = (profile?.name || 'Unsaved connection') + ' · ' + (config.tokenEndpoint || 'Token endpoint not set');
  }
  const playgroundProfile=contextConnection('playground').profileId;
  $('#deleteConnection').disabled=!playgroundProfile||deletingProfiles.has(playgroundProfile);
  $('#deleteProfile').disabled=!activeProfile||deletingProfiles.has(activeProfile);
  onContextsChange();
}

export function connectionValue(key) { return $('[data-connection="' + key + '"]')?.value.trim() || ''; }
export function setConnectionValue(key, value) { const input = $('[data-connection="' + key + '"]'); if (input) input.value = value || ''; }
export function connectionFields() {
  return {...Object.fromEntries(connectionKeys.map(key => [key, connectionValue(key)])), discoveryLoadedAt, profileId: activeProfile,...(!connectionValue('clientSecret')&&connectionValue('clientAuth')!=='none'?credentialReference:{})};
}
export function setConnectionEditorOpen(open) {
  $('#connection').hidden = !open;
  $('#editConnection').setAttribute('aria-expanded', String(open && connectionContext === 'playground'));
  $('#editSource').setAttribute('aria-expanded', String(open && connectionContext === 'source'));
  $('#editTarget').setAttribute('aria-expanded', String(open && connectionContext === 'target'));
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
  renderConnectionContexts();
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
  credentialReference={};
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
  cleanConnection=connectionSnapshot();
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
  cleanConnection=connectionSnapshot();
  addTrace('Profile loaded', {id: profile.id, name: profile.name});
}
export function renderProfiles() {
  const select = $('#profile');
  select.replaceChildren(new Option('New / unsaved connection', ''));
  for (const profile of profiles) select.add(new Option(profile.name, profile.id));
  select.value = activeProfile;
  renderConnectionContexts();
}
export async function loadProfiles() {
  const response = await fetch('/api/profiles');
  const result = await response.json();
  if (!response.ok || !Array.isArray(result)) throw new Error(result.error || 'Could not load profiles.');
  profiles = result;
  restoreLoadedExchangeProfiles(true);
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
  credentialReference=referenceFields(pending);
  for (const key of connectionKeys) setConnectionValue(key,pending[key]);
  activeProfile = pending.profileId || '';
  if(pending.authorizationContextId)$('[data-connection="clientSecret"]').placeholder='Temporary credentials retained by local relay; re-enter to change or save';
  loadedMetadataUrl = pending.metadataUrl || '';
  discoveryLoadedAt = pending.discoveryLoadedAt || '';
}

export function bindConnections(onChange = () => {}) {
  onConnectionChange = onChange;
  for (const context of ['source','target']) {
    $('#' + context + 'Profile').onchange = event => {
      const id = event.target.value,previousContext=connectionContext;
      switchConnectionContext(context);
      if(id===activeProfile){renderProfiles();return;}
      if(!confirmConnectionReplacement()){switchConnectionContext(previousContext);renderProfiles();return;}
      const profile = profiles.find(item => item.id === id);
      if (profile) applyProfile(profile); else resetConnection();
    };
    $('#edit' + (context === 'source' ? 'Source' : 'Target')).onclick = () => {
      switchConnectionContext(context);
      setConnectionEditorOpen(true);
    };
  }
  $('#editConnection').onclick = () => setConnectionEditorOpen($('#connection').hidden);
  $('#closeConnection').onclick = () => {
    setConnectionEditorOpen(false);
    $(connectionContext === 'playground' ? '#editConnection' : connectionContext === 'source' ? '#editSource' : '#editTarget').focus();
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
    if(event.target.value===activeProfile){renderProfiles();return;}
    if(!confirmConnectionReplacement()){renderProfiles();return;}
    const profile = profiles.find(item => item.id === event.target.value);
    if (profile) applyProfile(profile); else resetConnection();
  };
  $('#newProfile').onclick = () => { if(!confirmConnectionReplacement())return;resetConnection(); setConnectionEditorOpen(true); addTrace('New connection',{}); };
  $('#saveProfile').onclick = async () => {
    if(connectionFields().authorizationContextId)return reportError('Re-enter the client secret before saving. Temporary sign-in credentials stay in relay memory and are not saved in profiles.');
    const error = connectionError();
    if (error) return reportError(error);
    const name = $('#profileName').value.trim();
    if (!name) return reportError('Enter a profile name before saving.');
    const {profileId, ...config} = connectionFields();
    const payload = {...config,id:activeProfile || crypto.randomUUID(),name};
    const savingContext = connectionContext, savingRevision = discoveryRequest;
    $('#saveProfile').disabled = true;
    try {
      const response = await postJson('/api/profiles', payload);
      const saved = await response.json();
      if (!response.ok) throw new Error(saved.error || 'Could not save profile.');
      profiles = profiles.filter(profile => profile.id !== saved.id).concat(saved);
      renderProfiles();
      if (connectionContext !== savingContext || discoveryRequest !== savingRevision) return;
      applyProfile(saved);
      $('#connectionStatus').textContent = 'Profile saved. Client secret remains on the server.';
      addTrace('Profile saved',{id:saved.id,name:saved.name});
    } catch (error) { reportError(error.message); }
    finally { $('#saveProfile').disabled = false; }
  };
  $('#deleteProfile').onclick = () => deleteSavedConnection(connectionContext);
  $('#deleteConnection').onclick = () => deleteSavedConnection('playground');
}
export async function deleteSavedConnection(context) {
  const deletingId=contextConnection(context).profileId;
  if(!deletingId||deletingProfiles.has(deletingId))return;
  const name=profiles.find(profile=>profile.id===deletingId)?.name||deletingId;
  if(!confirm('Delete saved connection “'+name+'”? It will be removed from Playground, Source and Target selections.'))return;
  deletingProfiles.add(deletingId);renderConnectionContexts();
  try {
    const response=await fetch('/api/profiles/'+encodeURIComponent(deletingId),{method:'DELETE'});
    const data=await response.json();
    if(!response.ok)throw Error(data.error||'Could not delete saved connection.');
    profiles=profiles.filter(profile=>profile.id!==deletingId);
    for(const draft of Object.values(connectionDrafts)){
      if(draft.fields.profileId===deletingId){
        draft.fields.profileId='';draft.fields.clientSecret='';
        draft.secretHint='Optional for public clients';
        draft.status='Saved connection deleted. Enter credentials to use this unsaved connection.';
      }
    }
    if(activeProfile===deletingId){
      invalidateDiscovery();activeProfile='';setConnectionValue('clientSecret','');
      $('[data-connection="clientSecret"]').placeholder='Optional for public clients';
      $('#connectionStatus').textContent='Saved connection deleted. Enter credentials to use this unsaved connection.';
    }
    renderProfiles();renderConnectionSummary();
    addTrace('Profile deleted',{id:deletingId});
  } catch(error){
    if(connectionContext===context)reportError(error.message);else setStatus(error.message);
  } finally {
    deletingProfiles.delete(deletingId);renderConnectionContexts();
  }
}
