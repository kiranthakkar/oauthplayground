import {capabilitySummary,capabilityLabel} from './providers/trust-capabilities.js';
import {domainState, configureSingleDomain, renderDomainActions, showDomainReview, showDomainEditor, readDomainTrusts, prepareDomainTrust, applyDomainTrust, handoffDomainToken} from './providers/domain-workspace.js';
import {directionalState, configureDirectionalEditor, directionalPayload, directionalReady} from './providers/directional-trust.js';
import {bindSourcePolicies, readSourcePolicies, sourcePolicyPayload} from './providers/source-trust.js';
import {clientCredentialsHandoffResult, bindTrustSetupHandoff} from './components/tokens.js';
import {selectWorkspace, selectFlow} from './playground/flows.js';
import {trustWizard, sourceFormEnabled, wizardMode, wizardRoles, wizardSelections, wizardTemplates, renderWizard, moveWizardFields, renderTrustTable, resetWizardTrust, selectWizardTrust, trustDraftAction, showWizardStep, bindTrustWizard} from './providers/trust-wizard.js';
// Generic provider forms and review lifecycle; vendor request construction stays in Python.
import {setTone,$, setStatus} from './dom.js';
import {postJson} from './api.js';

export const providerState = {providers:[],csrf:'',loaded:false,loading:false,revision:0,plan:null,busy:false,
  trusts:{source:[],target:[]},resources:[],history:[]};
const roles = ['source','target'];
const field = key => $('#providerField_' + key);
const credentialVersions = {source:0,target:0};
const adminVersion = role => credentialVersions[role];
const adminDomain = role => $('#admin'+role+'Domain').value.trim();
const env = role => ({domainUrl:adminDomain(role),accessToken:$('#admin'+role+'Token').value.trim()});
const environments = () => Object.fromEntries(wizardRoles().map(role => [role,env(role)]));
const selected = () => providerState.providers.find(item => item.id === $('#adminProvider').value);
const operation = () => selected()?.operations[0];
function node(tag,text,className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}
function message(text) { $('#providerStatus').textContent = text; }
function providerErrorMessage(result) {
  return (result.error || 'Administrative request failed.') +
    (result.providerStatus ? ' (provider HTTP '+result.providerStatus+')' : '') +
    (result.requestId ? ' · Request '+result.requestId : '');
}
export function invalidateProviderPlan() {
  providerState.revision++;
  providerState.plan = null;
  $('#providerReview').hidden = true;
  $('#providerReviewAck').checked = false;
  renderProviderActions();
}
function renderProviderActions() {
  if(domainState.enabled)renderDomainActions();
  $('#adminProvider').disabled = providerState.busy || providerState.loading;
  $('#readProviderConfig').disabled = !providerState.loaded || providerState.busy || providerState.loading;
  $('#prepareProviderPlan').disabled = !providerState.loaded || providerState.busy || providerState.loading;
  for (const role of roles) {
    for(const id of ['read'+role+'Provider','new'+role+'Trust'])$('#'+id).disabled=!providerState.loaded||providerState.busy||providerState.loading;
  }
  $('#applyProviderPlan').disabled = providerState.busy || !providerState.plan ||
    providerState.plan.state !== 'prepared' || !$('#providerReviewAck').checked;
}
function renderConditionalFields() {
  for (const definition of operation()?.fields || []) {
    if(definition.type==='outbound-policies')continue;
    const visible = (!(definition.sourceForm || definition.sourceCreateOnly) || sourceFormEnabled() || trustWizard.actions.source==='create') &&
      !(definition.key==='sourceClientId' && (sourceFormEnabled() || trustWizard.actions.source==='create') && wizardMode()==='source') &&
      (!definition.visibleWhen || Object.entries(definition.visibleWhen).every(([key,value]) => field(key).value === value));
    $('#providerLabel_' + definition.key).hidden = !visible;
  }
}
export function renderProviderFields() {
  const single=operation()?.singleDomainTrustForm===true;
  configureSingleDomain({enabled:single,serviceUsers:selected()?.serviceUsers===true,state:providerState,wizard:trustWizard,providerId:()=>selected()?.id,
    send:adminRequest,review:renderProviderPlan,invalidate:invalidateProviderPlan,actions:renderProviderActions,
    payload:()=>directionalPayload(['source']),focused:operation()?.capabilityTrustForm===true,capabilities:operation()?.capabilities||[]});
  if(single){$('#providerDescription').textContent=operation()?.description||'';return;}

  const container = $('#providerFields');
  for(const id of ['sourceGeneralFields','sourcePolicyFields','sourceKeyFields','sourceAdvancedFields','targetGeneralFields','targetPolicyFields','targetKeyFields','targetMappingFields'])$('#'+id).replaceChildren();
  container.replaceChildren();
  for (const definition of operation()?.fields || []) {
    if(definition.type==='outbound-policies')continue;
    const label = node('label',definition.label);
    label.id = 'providerLabel_' + definition.key;
    if (definition.type === 'textarea') label.className = 'full';
    const input = document.createElement(definition.type === 'textarea' ? 'textarea' : definition.type === 'select' ? 'select' : 'input');
    input.id = 'providerField_' + definition.key;
    if (input.tagName !== 'TEXTAREA' && definition.type !== 'select') input.type = definition.type || 'text';
    input.required = Boolean(definition.required);
    input.autocomplete = 'off';
    for (const choice of definition.choices || []) input.add(new Option(choice.label,choice.value));
    if(definition.type==='checkbox'){label.className='check-label';input.type='checkbox';input.checked=definition.default!==false;}
    else input.value = definition.default || '';
    input.oninput = input.onchange = () => { invalidateProviderPlan(); renderConditionalFields(); };
    label.append(input);
    container.append(label);
  }
  bindSourcePolicies(invalidateProviderPlan);
  configureDirectionalEditor(operation()?.directionalTrustForm===true,trustWizard,invalidateProviderPlan,{sourceDomain:()=>adminDomain('source'),signingPath:()=>selected()?.sourceSigningKeyPath||''});
  $('#providerDescription').textContent = operation()?.description || '';
  moveWizardFields();
  renderConditionalFields();
  renderWizard();
}
export async function loadProviderTools(force = false) {
  if ((providerState.loaded && !force) || providerState.busy || providerState.loading) return;
  const previous = $('#adminProvider').value, hadFields = providerState.loaded;
  if (force) invalidateProviderPlan();
  providerState.loading = true; renderProviderActions();
  message('Loading provider tools…');
  try {
    const response = await fetch('/api/providers');
    const body = await response.json();
    if (!response.ok) throw Error(body.error || 'Provider tools could not be loaded.');
    providerState.providers = body.providers;
    providerState.csrf = body.csrfToken;
    $('#adminProvider').replaceChildren();
    for (const provider of body.providers) $('#adminProvider').add(new Option(provider.label,provider.id));
    $('#adminProvider').value = body.providers.some(provider => provider.id === previous) ? previous : body.providers[0]?.id || '';
    if (!selected()) throw Error('No compatible provider adapter is installed.');
    providerState.loaded = true;
    if (!hadFields || previous !== $('#adminProvider').value) renderProviderFields();
    message('Use a Playground Client Credentials access token or paste one for the selected domain, then load trusts. Nothing is sent automatically.');
  } catch(error) { message(error.message); }
  finally { providerState.loading = false; renderProviderActions(); }
}
async function adminRequest(path,payload) {
  const response = await postJson('/api/providers/'+path,{
    providerId:selected().id,operationId:operation().id,...payload,
  },{'X-Playground-Admin':providerState.csrf});
  let result;
  try { result = await response.json(); }
  catch { throw Error('The local relay returned an unreadable response (HTTP '+response.status+'). Restart the server and reload provider tools.'); }
  if (!response.ok) throw Error(providerErrorMessage(result));
  return result;
}
function showTrusts(role) {
  const select = $('#admin'+role+'Trust'), previous = select.value;
  select.replaceChildren(new Option('Create a new trust',''));
  for (const trust of providerState.trusts[role]) select.add(new Option((trust.name || trust.id)+' · '+trust.issuer,trust.id));
  select.value = providerState.trusts[role].some(trust => trust.id === previous) ? previous : '';
  renderTrustTable(role,providerState.trusts[role]);
  showTrustSnapshot(role);
}
function showTrustSnapshot(role) {
  const trust = providerState.trusts[role].find(item => item.id === $('#admin'+role+'Trust').value);
  selectWizardTrust(role,trust);
  $('#admin'+role+'Snapshot').textContent = trust ? JSON.stringify(trust,null,2) : 'No existing trust selected. Preparation will check for conflicting active trusts.';
}
export function useExistingTrust(role) {
  const trust=providerState.trusts[role].find(item=>item.id===$('#admin'+role+'Trust').value);
  selectWizardTrust(role,trust);
  trustDraftAction(role,'edit');
  renderConditionalFields();
}
function renderExistingApis() {
  const select = $('#existingApi'), previous = select.value;
  select.replaceChildren(new Option('Choose an existing target API',''));
  for (const resource of providerState.resources) select.add(new Option(resource.name+' · '+resource.resource,resource.id));
  select.value = providerState.resources.some(resource => resource.id === previous) ? previous : '';
  renderExistingScopes();
}
export async function readProviderConfiguration(onlyRole) {
  if(domainState.enabled)return readDomainTrusts();
  if (providerState.busy || !providerState.loaded) return;
  if (onlyRole && !roles.includes(onlyRole)) return;
  invalidateProviderPlan();
  const connections = Object.fromEntries(roles.map(role=>[role,env(role)])), providerId = selected().id;
  const versions=Object.fromEntries(roles.map(role=>[role,adminVersion(role)]));
  const requestedRoles = onlyRole ? [onlyRole] : roles;
  const jobs = [], skipped = [], missing = [];
  for (const role of requestedRoles) {
    const connection = connections[role], label = role === 'source' ? 'Source' : 'Target';
    if (!connection.domainUrl || !connection.accessToken) {
      const empty = !connection.domainUrl && !connection.accessToken;
      $('#admin'+role+'ReadStatus').textContent = empty
        ? label+' not read. Enter its domain URL and admin access token when ready.'
        : 'Enter both the '+label+' domain URL and admin access token before reading.';
      (empty ? skipped : missing).push(role);
      continue;
    }
    $('#admin'+role+'ReadStatus').textContent = 'Reading '+label+' trusts…';
    jobs.push({key:role,role,kind:'trusts'});
    if (role === 'target') {
      $('#targetResourceReadStatus').textContent = 'Reading existing Target API resources…';
      jobs.push({key:'resources',role,kind:'resources'});
    }
  }
  if (!jobs.length) {
    message('Enter a domain URL and its admin access token to read that domain. The other domain can stay empty.');
    return;
  }
  providerState.busy = true; renderProviderActions();
  message('Reading configured connections. Results appear beside each connection as they arrive.');
  let failures = 0, superseded = 0;
  try {
    await Promise.all(jobs.map(async job => {
      const matches = () => selected()?.id === providerId &&
        adminVersion(job.role)===versions[job.role] && JSON.stringify(env(job.role))===JSON.stringify(connections[job.role]);
      const status = job.key === 'resources' ? $('#targetResourceReadStatus') : $('#admin'+job.role+'ReadStatus');
      try {
        const result = await adminRequest('read',{environment:connections[job.role],kind:job.kind});
        if (!matches()) { superseded++; return; }
        if (job.key === 'resources') {
          if (!Array.isArray(result.resources)) throw Error('The relay returned an invalid API resource list.');
          providerState.resources = result.resources;
          renderExistingApis();
          status.textContent = result.resources.length+' existing Target API resource(s) loaded.';
        } else {
          if (!Array.isArray(result.trusts)) throw Error('The relay returned an invalid trust list.');
          providerState.trusts[job.role] = result.trusts;
          showTrusts(job.role);
          status.textContent = result.trusts.length
            ? result.trusts.length+' trust(s) loaded. Open the '+(job.role === 'source' ? 'Source domain' : 'Target domain')+' trust list below to select one.'
            : 'No existing trusts found in this domain. You can prepare a new trust.';
        }
      } catch(error) {
        if (!matches()) { superseded++; return; }
        failures++;
        status.textContent = 'Read failed: '+error.message;
      }
    }));
    message(failures ? 'Read completed with errors. See the messages beside the connections and API resource list.'
      : superseded ? 'Read finished. Responses for changed connections were ignored; read those connections again.'
      : missing.length ? 'Read finished for complete connections. Complete the missing credentials shown above.'
      : skipped.length ? 'Read complete for the configured domain. The other domain can be read separately when ready.'
      : 'Read complete. Select an existing trust or create a new one. Each domain keeps its own draft.');
  } finally {
    providerState.busy = false; renderProviderActions();
  }
}
export function renderExistingScopes() {
  const app = providerState.resources.find(item => item.id === $('#existingApi').value);
  $('#existingScope').replaceChildren(new Option('Choose a scope',''));
  for (const scope of app?.scopes || []) $('#existingScope').add(new Option(scope,scope));
  $('#existingScope').value = '';
  $('#existingApiHint').textContent = app ? 'Existing resource: '+app.resource : 'Read target resources to choose existing values. No applications or scopes will be created.';
}
export function addExistingResource() {
  const app = providerState.resources.find(item => item.id === $('#existingApi').value);
  if (!app) return;
  const values = field('resources').value.split(/\s+/).filter(Boolean);
  field('resources').value = [...new Set([...values,app.resource])].join('\n');
  invalidateProviderPlan();
}
export function addExistingScope() {
  const value = $('#existingScope').value;
  if (!value) return;
  const values = field('scopes').value.split(/\s+/).filter(Boolean);
  field('scopes').value = [...new Set([...values,value])].join(' ');
  invalidateProviderPlan();
}
function payloadFields() {
  if(directionalState.enabled)return directionalPayload(wizardRoles());
  const includeSource=wizardMode()!=='target' && (sourceFormEnabled() || trustWizard.actions.source==='create');
  const fields={};
  for(const definition of operation().fields){
    if(definition.key==='sourcePolicies'){
      if(includeSource)Object.assign(fields,sourcePolicyPayload());
      continue;
    }
    if((definition.sourceForm || definition.sourceCreateOnly) && !includeSource)continue;
    const input=field(definition.key);
    fields[definition.key]=definition.type==='checkbox'?input.checked:
      ['resources','scopes','sourceOauthClients'].includes(definition.key)?input.value.trim().split(/\s+/).filter(Boolean):input.value.trim();
  }
  return fields;
}
export function renderProviderPlan(plan) {
  if(domainState.enabled)showDomainReview();else showWizardStep('review');
  $('#providerReview').hidden = false;
  const compact=domainState.enabled,prepared=plan.state==='prepared';
  $('#providerReviewHeading').textContent=prepared?'Review trust changes':'Trust change result';
  $('#providerReviewIntro').textContent=prepared?'Check the domain and changes before applying.':'Review the outcome. Load trusts to reconcile before making more changes.';
  $('#providerReviewApproval').hidden=!prepared;
  $('#reviewBack').textContent=prepared?'← Back to edit':'← Back to trusts';
  const deleting=plan.operations.some(change=>change.method==='DELETE');
  $('#applyProviderPlan').textContent=deleting?'Delete reviewed trust':'Apply reviewed trust changes';
  $('#applyProviderPlan').classList.toggle('danger',deleting);
  $('#providerPlanNotice').textContent=plan.validationNotice || 'The selected domain changes apply separately. Completed writes are not automatically rolled back.';
  $('#providerPlanSummary').textContent = 'Plan '+plan.id+' · '+plan.state+' · expires '+new Date(plan.expiresAt*1000).toLocaleTimeString();
  setTone($('#providerPlanSummary'),plan.operations.some(change=>change.result?.state==='unknown')?'unknown':plan.state);
  const container = $('#providerPlanOperations'); container.replaceChildren();
  for (const change of plan.operations) {
    const card = node('section',undefined,'provider-operation');
    const technical=compact?node('details',undefined,'provider-technical'):card;
    if(compact)technical.append(node('summary','Technical details'));
    const overview=compact?node('table',undefined,'trust-detail-table review-change-table'):null;
    if(overview){const heading=node('tr');heading.append(node('th','Field'),node('th','Current'),node('th','Proposed'));overview.append(heading);}
    const concise=(value,key)=>{
      if(value===undefined)return 'Not set';
      if(key==='idJagClients'&&Array.isArray(value))return value.length+' policy row(s) · clients: '+value.flatMap(row=>row.idJagOauthClientIds||[]).join(', ');
      const text=typeof value==='string'?value:JSON.stringify(value);
      return text.length>180?text.slice(0,177)+'…':text;
    };
    card.append(node('h3',change.method==='DELETE'?'Delete entire trust: '+(change.before?.name||change.trustId):domainState.enabled?(change.capability?capabilityLabel(change.capability):change.direction+' ID-JAG'):change.direction ? (change.role==='source'?'Source':'Target')+' domain · '+change.direction+' ID-JAG' : change.role === 'source' ? 'Source · outbound trust' : 'Target · inbound trust'));
    card.append(node('p',change.method+' '+change.domainUrl+change.path,'hint'));
    if (change.result) {const outcome=node('p',change.result.state+(change.result.error ? ' · '+providerErrorMessage(change.result) : '')+(change.result.trustId ? ' · Trust '+change.result.trustId : ''),'provider-outcome');setTone(outcome,change.result.state);card.append(outcome);}
    else if (plan.state !== 'prepared') card.append(node('p','Not started.','hint'));

    if(change.method==='DELETE'){
      const warning=node('div',undefined,'trust-delete-warning');
      warning.append(node('strong','This deletes the entire trust, not only this capability.'),node('p','Issuer: '+(change.before?.issuer||'')),node('p','Detected configuration: '+capabilitySummary(change.before)),node('p','All inbound, outbound and other uses are removed. Other uses may not be identifiable from the stored fields.'));
      card.append(warning);
    }else if(change.before)card.append(node('p','Shared trust configuration: '+capabilitySummary(change.before)+'. Common changes can affect these and other uses.','hint'));
    if(change.body){
      const details=node('details');details.open=!compact&&change.method==='POST';
      details.append(node('summary','Full JSON request'),node('pre',JSON.stringify(change.body,null,2),'token-value'));
      technical.append(details);
    }
    if(change.after){
      const expected=node('details');expected.append(node('summary','Expected trust configuration JSON'),node('pre',JSON.stringify(change.after,null,2),'token-value'));technical.append(expected);
    }
    const observed=change.result?.writeResult;
    if(observed){
      const verification=observed.verification||{};
      card.append(node('p',verification.state==='matched'?'Saved state matches the reviewed fields: '+(verification.fields||[]).join(', ')+'.':verification.state==='not_required'?'No write was needed; the loaded trust is unchanged.':verification.state==='not_applicable'?'Whole-trust deletion was accepted.':'Saved-state verification: '+(verification.state||'unavailable')+'. Do not retry automatically.','hint'));
      for(const [key,label] of [['providerResponse','Provider write response JSON · trust fields'],['savedTrust',change.method==='NONE'?'Loaded trust JSON · no write':'Saved trust JSON · read back']]){
        if(!Object.hasOwn(observed,key))continue;
        const details=node('details');details.append(node('summary',label),node('pre',JSON.stringify(observed[key],null,2),'token-value'));technical.append(details);
      }
      technical.append(node('p','The request is the reviewed payload. Known trust fields are shown. The saved trust also includes unchanged settings and provider-assigned IDs, metadata or defaults. The editor refreshes only when you Load trusts.','hint'));
    }
    const keys = [...new Set([...Object.keys(change.before || {}),...Object.keys(change.after || {})])];
    let changed = 0;
    for (const key of keys) {
      if (['meta','id','schemas'].includes(key) || JSON.stringify(change.before?.[key]) === JSON.stringify(change.after?.[key])) continue;
      changed++;
      if(overview&&change.method!=='DELETE'){
        const row=node('tr');row.append(node('th',key),node('td',concise(change.before?.[key],key)),node('td',concise(change.after?.[key],key)));overview.append(row);
      }
      if(change.method==='POST')continue;
      const details = node('details');
      details.append(node('summary',key));
      details.append(node('p','Current','hint'),node('pre',JSON.stringify(change.before?.[key] ?? '(not set)',null,2),'token-value'));
      details.append(node('p','Proposed','hint'),node('pre',JSON.stringify(change.after?.[key] ?? '(removed)',null,2),'token-value'));
      technical.append(details);
    }
    if(overview&&changed&&change.method!=='DELETE'){const wrap=node('div',undefined,'trust-table-scroll');wrap.append(overview);card.append(wrap);}
    if(compact)card.append(technical);
    if (!changed) card.append(node('p','No changes required.','hint'));
    container.append(card);
  }
  $('#providerReviewAck').checked = false;
  renderProviderActions();
}
export async function prepareProviderPlan() {
  if(domainState.enabled)return prepareDomainTrust();
  if (providerState.busy) return;
  for(const role of wizardRoles()){
    if(directionalState.enabled?!directionalReady(role):($('#'+role+'TrustDraft').hidden || trustWizard.actions[role]==='view')){
      showWizardStep(role);message('Choose Edit, Duplicate or Create new trust for '+role+' before preparing.');return;
    }
  }
  invalidateProviderPlan();
  const revision = providerState.revision, payload = {mode:wizardMode(),environments:environments(),fields:payloadFields(),
    trustIds:wizardSelections(),templateIds:wizardTemplates()};
  providerState.busy = true; renderProviderActions(); message('Preparing changes. Reading current state; no provider writes…');
  try {
    const plan = await adminRequest('prepare',payload);
    if (revision !== providerState.revision) return;
    providerState.plan = plan; renderProviderPlan(plan);
    message('Review the selected domains and every proposed field. Preparation has made no provider changes.');
  } catch(error) { if (revision === providerState.revision) message(error.message); }
  finally { providerState.busy = false; renderProviderActions(); }
}
export async function applyProviderPlan() {
  if(domainState.enabled)return applyDomainTrust();
  const plan = providerState.plan;
  if (providerState.busy || !plan || plan.state !== 'prepared' || !$('#providerReviewAck').checked) return;
  providerState.busy = true; renderProviderActions(); message('Rechecking the selected domains, then applying the reviewed plan…');
  try {
    const result = await adminRequest('apply',{environments:environments(),planId:plan.id,mode:plan.mode||wizardMode()});
    providerState.history.unshift({id:result.id,state:result.state,at:new Date().toISOString(),
      operations:result.operations.map(item=>({role:item.role,domainUrl:item.domainUrl,result:item.result || {state:'not_started'}}))});
    providerState.history = providerState.history.slice(0,20);
    $('#providerAdminHistory').textContent = JSON.stringify(providerState.history,null,2);
    if (providerState.plan?.id !== plan.id) { message('An earlier reviewed plan finished. See administrative results below.'); return; }
    providerState.plan = result; renderProviderPlan(result);
    message(result.state === 'complete' ? 'Reviewed trust changes completed for the selected domains.' :
      'Some changes failed or have an unknown outcome. Read current configuration and prepare a new plan; nothing is rolled back automatically.');
  } catch(error) {
    if (providerState.plan?.id === plan.id) {
      providerState.plan.state = 'unresolved';
      renderProviderPlan(providerState.plan);
      message(error.message+' Read current configuration before preparing another plan.');
    }
  } finally { providerState.busy = false; renderProviderActions(); }
}
function credentialsChanged(role, domainChanged=false) {
  credentialVersions[role]++;
  invalidateProviderPlan();
  $('#admin'+role+'ReadStatus').textContent='Credentials edited. Load this domain to refresh its trusts.';
  if (domainChanged) {
    providerState.trusts[role]=[];resetWizardTrust(role);showTrusts(role);
    if(role==='target'){providerState.resources=[];renderExistingApis();}
  }
  if(role==='target')$('#targetResourceReadStatus').textContent='Load Target to refresh its API resources.';
}
export function getAdminTokenViaPlayground(role) {
  if (!roles.includes(role)) return;
  // Navigation only: retain the Playground draft and both trust setup sides.
  selectFlow('twoleg');
  setStatus('Client Credentials ready. Select the administrative connection and review its scopes, then request an access token. Use token → '+(role==='source'?'Source':'Target')+' trust setup brings it back. No request has been sent.');
}
export async function usePlaygroundAccessTokenForTrust(role) {
  const destination=typeof role==='string'&&(role==='service-users'||role.startsWith('idjag-')||role.startsWith('jwt-'))?role:undefined;
  if(role===undefined||destination){
    const result=clientCredentialsHandoffResult(),revision=domainState.revision;
    if(!result||providerState.busy||providerState.loading)return;
    let origin;
    try{const url=new URL(result.connection.tokenEndpoint);if(url.protocol!=='https:'||url.username||url.password||url.hash)return;origin=url.origin;}catch{return;}
    await loadProviderTools();
    if(!domainState.enabled||clientCredentialsHandoffResult()!==result||domainState.revision!==revision)return;
    if(destination==='service-users'){
      if(!selected()?.serviceUsers)return;
    }else if(destination&&operation()?.capabilityTrustForm&&!operation().capabilities?.some(item=>item.id===destination))return;
    if(handoffDomainToken(origin,result.body.access_token.trim(),destination)){
      selectWorkspace('configure');showDomainEditor();
      message('Access token copied to '+(destination==='service-users'?'Service users':destination?capabilityLabel(destination):'Trust Configuration')+'. Review the domain before loading configuration; nothing was sent automatically.');
    }
    return;
  }

  if (!roles.includes(role) || providerState.busy || providerState.loading) return;
  const result=clientCredentialsHandoffResult();
  if (!result) return;
  let domain;
  try {
    const endpoint=new URL(result.connection.tokenEndpoint);
    if(endpoint.protocol!=='https:' || endpoint.username || endpoint.password || endpoint.hash) return;
    domain=endpoint.origin;
  } catch { return; }
  const token=result.body.access_token.trim(), current=env(role), version=adminVersion(role);
  if ((current.domainUrl || current.accessToken) &&
      (current.domainUrl!==domain || current.accessToken!==token) &&
      !confirm('Replace the existing '+role+' trust setup domain and access token? The other side stays unchanged.')) return;
  // Descriptor loading is local only. Never read trusts or dispatch the token here.
  await loadProviderTools();
  if (!providerState.loaded || providerState.busy || clientCredentialsHandoffResult()!==result || adminVersion(role)!==version || JSON.stringify(env(role))!==JSON.stringify(current)) return;
  const domainChanged=current.domainUrl!==domain;
  $('#admin'+role+'Domain').value=domain;
  $('#admin'+role+'Token').value=token;
  credentialsChanged(role,domainChanged);
  if (!wizardRoles().includes(role)) {
    trustWizard.mode=role;$('#providerSetupMode').value=role;
  }
  selectWorkspace('configure');
  showWizardStep(role);
  message('Playground access token copied to '+role+' trust setup. Review the domain, then load trusts when ready. Nothing has been sent.');
  $('#admin'+role+'ReadStatus').textContent='Access token from Playground is ready. No management request has been sent.';
}
export function bindProviderConfiguration() {
  bindTrustSetupHandoff(usePlaygroundAccessTokenForTrust);
  bindTrustWizard({onChange:()=>{invalidateProviderPlan();renderConditionalFields();},onRead:readProviderConfiguration,
    onPrepare:prepareProviderPlan,getDomain:adminDomain,getDefinitions:()=>operation()?.fields||[],
    getSigningPath:()=>selected()?.sourceSigningKeyPath||''});
  $('#loadProviderTools').onclick = () => loadProviderTools(true);
  $('#adminProvider').onchange = () => {
    invalidateProviderPlan(); providerState.trusts = {source:[],target:[]}; providerState.resources = [];
    renderProviderFields(); roles.forEach(showTrusts); renderExistingScopes();
  };
  for (const role of roles) {
    $('#get'+role+'AdminToken').onclick = () => getAdminTokenViaPlayground(role);
    for (const suffix of ['Domain','Token']) $('#admin'+role+suffix).oninput = () => {
      if(suffix==='Domain')$('#admin'+role+'Token').value='';
      credentialsChanged(role,suffix==='Domain');
    };
    $('#clear'+role+'AdminToken').onclick = () => {
      $('#admin'+role+'Token').value='';credentialsChanged(role);
      $('#admin'+role+'ReadStatus').textContent='Access token cleared from this page.';
    };
    $('#showAll'+role+'Trusts').onchange = () => renderTrustTable(role,providerState.trusts[role]);
    $('#admin'+role+'Trust').onchange = () => { invalidateProviderPlan(); showTrustSnapshot(role); };
    $('#use'+role+'Trust').onclick = () => useExistingTrust(role);
  }
  $('#readProviderConfig').onclick = () => readProviderConfiguration();
  for (const role of roles) $('#read'+role+'Provider').onclick = () => readProviderConfiguration(role);
  $('#prepareProviderPlan').onclick = prepareProviderPlan;
  $('#applyProviderPlan').onclick = applyProviderPlan;
  $('#providerReviewAck').onchange = renderProviderActions;
  $('#existingApi').onchange = renderExistingScopes;
  $('#addExistingResource').onclick = addExistingResource;
  $('#addExistingScope').onclick = addExistingScope;
  $('#clearAdminCredentials').onclick = () => {
    roles.forEach(role => { $('#admin'+role+'Token').value = ''; credentialVersions[role]++; $('#admin'+role+'ReadStatus').textContent = 'Admin credentials cleared. Enter a token to read this domain.'; });
    $('#targetResourceReadStatus').textContent = 'Target admin credentials cleared. Enter a token to read Target APIs.';
    invalidateProviderPlan(); message('Administrative credentials cleared from this page.');
  };
  renderProviderActions();
}
