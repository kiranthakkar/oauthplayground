import {configureServiceUsers,renderServiceUsers} from './service-users.js';
// Single-domain administration. All sessions, drafts and credentials are page-memory only.
import {$,setStatus,setTone} from '../dom.js';
import {trustCapabilities,capabilitySummary,capabilityLabel,canonicalTrustCapability} from './trust-capabilities.js';
import {selectFlow} from '../playground/flows.js';
import {directionalState,configureDirectionalEditor,captureDirectionalEditor,renderDirectionalEditor,
  directionalAction,directionalReady,directionalHasUnsavedChanges,restoreDirectionalDraft,cancelDirectionalEdit} from './directional-trust.js';
const clone=value=>JSON.parse(JSON.stringify(value));
export const domainState={enabled:false,sessions:new Map(),active:null,revision:0,running:null,capability:'idjag-inbound',section:'trusts'};
let config;
const current=()=>domainState.sessions.get(domainState.active);
const status=(text,tone='neutral')=>{$('#domainStatus').textContent=text;setTone($('#domainStatus'),tone);};
const message=text=>{$('#providerStatus').textContent=text;};
function node(tag,text){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;return el;}
export function domainOrigin(value){
  const url=new URL(value.trim());
  if(url.protocol!=='https:'||url.username||url.password||url.hash||url.search||!['','/'].includes(url.pathname))throw Error('Enter an HTTPS domain origin without a path, query or credentials.');
  return url.origin;
}
const sessionKey=origin=>config.providerId()+'|'+origin;
function activeMatches(){
  try{return Boolean(current())&&domainOrigin($('#adminDomainUrl').value)===current().origin;}
  catch{return false;}
}
function saveCurrent(capture=true){
  const entry=current();if(!entry)return;
  if(capture)captureDirectionalEditor();
  entry.draft=clone(directionalState.drafts.source);
  entry.action=config.wizard.actions.source;
  entry.template=config.wizard.templates.source;
  entry.showAll=$('#showAllDomainTrusts').checked;
  if(config.focused){entry.views||={};entry.views[entry.capability||domainState.capability]={draft:clone(entry.draft),action:entry.action,template:entry.template,showAll:entry.showAll,selected:clone(entry.selected),refreshTrust:entry.refreshTrust||null,browsing:Boolean(entry.browsing)};}
}
function invalidate(){
  domainState.revision++;config.invalidate();renderDomainActions();
}
function edited(){
  const entry=current();if(entry)entry.revision++;
  invalidate();
}
function renderSessions(){
  const select=$('#trustDomainSession');select.replaceChildren(new Option('New domain…',''));
  for(const [key,entry] of domainState.sessions){
    if(key.startsWith(config.providerId()+'|'))select.add(new Option(entry.origin,key));
  }
  select.value=domainState.active||'';
}
const emptyView=()=>({draft:null,action:'create',template:'',selected:null,showAll:false,refreshTrust:null,browsing:false});
export function activateTrustDomain(origin,token,destination){
  origin=domainOrigin(origin);saveCurrent();
  const key=sessionKey(origin);let entry=domainState.sessions.get(key);
  if(!entry){
    entry={origin,token:token||'',capability:domainState.capability,views:{},revision:0,trusts:[],selected:null,action:'create',template:'',draft:null,showAll:false,status:'Trusts have not been loaded.',requiresRead:false};
    domainState.sessions.set(key,entry);
  }else if(token!==undefined && token!==entry.token){
    entry.token=token;entry.revision++;
  }
  domainState.active=key;
  if(config.focused){
    const capability=canonicalTrustCapability(destination||domainState.capability);
    const pendingRefresh=entry.refreshTrust;
    if(pendingRefresh){entry.views||={};entry.views[entry.capability]={...(entry.views[entry.capability]||emptyView()),refreshTrust:pendingRefresh};}
    const view=entry.views?.[capability]||emptyView();
    Object.assign(entry,clone(view),{capability});domainState.capability=capability;
  }
  invalidate();
  $('#adminDomainUrl').value=origin;$('#domainAdminToken').value=entry.token;
  $('#showAllDomainTrusts').checked=entry.showAll;
  restoreDirectionalDraft('source',entry.draft);
  config.wizard.mode='source';config.wizard.step='source';
  config.wizard.actions.source=entry.action;config.wizard.templates.source=entry.template;
  config.wizard.selected.source=entry.selected;
  if(entry.refreshTrust){
    entry.selected=clone(entry.refreshTrust);config.wizard.selected.source=entry.selected;
    directionalAction('source','view',entry.refreshTrust);
    entry.draft=clone(directionalState.drafts.source);entry.action='view';entry.refreshTrust=null;
  }
  $('#domainAccess').open=!entry.token;
  renderCapabilityNav();renderSessions();showDomainEditor();renderDomainTrusts();status(entry.status);message('');
}
function newDomain(){
  saveCurrent();domainState.active=null;invalidate();$('#domainAccess').open=true;
  $('#adminDomainUrl').value='';$('#domainAdminToken').value='';
  $('#showAllDomainTrusts').checked=false;
  restoreDirectionalDraft('source',null);
  config.wizard.selected.source=null;config.wizard.actions.source='create';config.wizard.templates.source='';
  renderSessions();showDomainEditor();renderDomainTrusts();status('Enter a domain, then choose Load trusts or Create new trust. Typing and session switching send no requests.');
}
export function configureSingleDomain(options){
  config=options;domainState.enabled=options.enabled;
  $('#singleDomainWorkspace').hidden=!options.enabled;
  $('#legacyProviderWorkspace').hidden=options.enabled;
  $('#wizardSettings').hidden=options.enabled;$('#trustWizardTabs').hidden=options.enabled;
  $('#cancelDomainReview').hidden=!options.enabled;
  $('#providerHeading').hidden=options.enabled;
  $('#prepareProviderPlan').hidden=options.enabled;
  if(!options.enabled)return;
  configureServiceUsers({current,matches:activeMatches,activate:activateEnteredDomain,send:config.send,
    busy:()=>config.state.busy,setBusy:value=>{config.state.busy=value;renderDomainActions();},
    refresh:()=>{if(domainState.section==='trusts')renderDirectionalEditor('source','source');}});
  configureDirectionalEditor(true,config.wizard,edited,{singleDomain:true,focused:config.focused,capability:()=>domainState.capability});
  config.wizard.mode='source';config.wizard.step='source';
  $('#trustDomainSession').onchange=()=>{
    const entry=domainState.sessions.get($('#trustDomainSession').value);
    if(entry)activateTrustDomain(entry.origin);else newDomain();
  };
  $('#adminDomainUrl').oninput=()=>{
    if(!activeMatches())$('#domainAdminToken').value='';
    invalidate();renderServiceUsers();status(activeMatches()?'Active domain restored.':'Load trusts or Create new trust will activate this address. Existing drafts remain saved in this page.');
  };
  $('#domainAdminToken').oninput=()=>{
    const entry=current();
    if(entry&&activeMatches()){entry.token=$('#domainAdminToken').value.trim();entry.revision++;}
    invalidate();renderServiceUsers();
  };
  $('#clearDomainToken').onclick=()=>{
    $('#domainAdminToken').value='';const entry=current();if(entry&&activeMatches()){entry.token='';entry.revision++;}
    invalidate();renderServiceUsers();status('Access token cleared from this domain session.');
  };
  $('#getDomainAdminToken').onclick=()=>{
    saveCurrent();selectFlow('twoleg');
    setStatus('Client Credentials ready. Review the connection and scopes, request a token, then Use token → Trust Configuration. No request has been sent.');
  };
  $('#closeDomainAccess').onclick=()=>{$('#domainAccess').open=false;};
  $('#backToDomainTrusts').onclick=()=>{const entry=current();if(!entry||domainState.running?.kind==='apply')return;saveCurrent();entry.browsing=true;entry.revision++;invalidate();saveCurrent(false);renderDomainActions();};
  $('#resumeDomainTrust').onclick=()=>{const entry=current();if(!entry)return;entry.browsing=false;saveCurrent(false);showDomainEditor();};
  $('#loadDomainTrusts').onclick=readDomainTrusts;
  $('#showAllDomainTrusts').onchange=()=>{
    const entry=current();if(entry)entry.showAll=$('#showAllDomainTrusts').checked;
    renderDomainTrusts();
  };
  $('#newDomainTrust').onclick=()=>domainTrustAction('create');
  $('#editDomainTrust').onclick=()=>domainTrustAction('edit');
  $('#duplicateDomainTrust').onclick=()=>domainTrustAction('duplicate');
  $('#deleteDomainTrust').onclick=()=>{
    if(config.wizard.actions.source!=='view')return;
    domainTrustAction('delete');return prepareDomainTrust();
  };
  $('#reviewDomainTrust').onclick=prepareDomainTrust;
  $('#cancelDomainTrust').onclick=cancelDomainTrust;
  $('#clearDomainTrust').onclick=clearDomainTrust;
  $('#cancelDomainReview').onclick=cancelDomainTrust;
  $('#reviewBack').onclick=()=>{
    const entry=current();if(entry&&config.state.plan?.state!=='prepared'){entry.browsing=true;saveCurrent(false);}
    showDomainEditor();renderDomainTrusts();
  };
  if(domainState.active&&!domainState.active.startsWith(config.providerId()+'|'))newDomain();
  renderCapabilityNav();renderSessions();showDomainEditor();renderDomainTrusts();
}
export function renderDomainActions(){
  if(!domainState.enabled||!config)return;
  const entry=current(),busy=config.state.busy,ready=Boolean(entry)&&activeMatches()&&config.state.loaded;
  let origin;try{origin=domainOrigin($('#adminDomainUrl').value);}catch{}
  const entered=origin?domainState.sessions.get(sessionKey(origin)):null;
  const canActivate=Boolean(origin)&&config.state.loaded&&!busy;
  const token=$('#domainAdminToken').value.trim()||entered?.token;
  $('#loadDomainTrusts').disabled=!canActivate||!token;
  $('#newDomainTrust').disabled=!canActivate||Boolean(entered?.requiresRead);
  $('#editDomainTrust').disabled=!ready||!entry?.selected||entry?.requiresRead||busy;
  $('#duplicateDomainTrust').disabled=!ready||!entry?.selected||entry?.requiresRead||busy;
  $('#deleteDomainTrust').disabled=!ready||!entry?.token||!entry?.selected||entry?.requiresRead||busy||config.wizard.actions.source!=='view';
  $('#reviewDomainTrust').disabled=!ready||!entry?.token||!(directionalReady('source')||entry?.action==='delete')||entry?.requiresRead||busy;
  for(const row of ($('#domainTrustRows').children||[])){
    const button=row.children?.[0]?.children?.[0];if(button?.onclick)button.disabled=!ready||busy||Boolean(entry?.requiresRead);
  }
  const canCancel=Boolean(entry)&&!entry.requiresRead&&Boolean(entry.draft?.open||directionalState.drafts.source?.open)&&config.wizard.actions.source!=='view';
  $('#cancelDomainTrust').hidden=!canCancel;
  const applying=domainState.running?.kind==='apply'&&domainState.running.key===domainState.active;
  $('#cancelDomainTrust').disabled=applying;
  const hasDetails=Boolean(entry?.selected||directionalState.drafts.source?.open);
  $('#clearDomainTrust').hidden=!hasDetails;
  $('#clearDomainTrust').textContent=directionalReady('source')?'Clear form':'Clear selection';
  $('#clearDomainTrust').disabled=!ready||applying;
  $('#cancelDomainReview').disabled=applying;
  $('#cancelDomainReview').hidden=!canCancel||config.state.plan?.state!=='prepared';
  renderDomainPresentation();
}
// Presentation state is independent of the loaded selection, editable draft and plan.
function renderDomainPresentation(){
  const entry=current(),draft=directionalState.drafts.source,hasDetails=Boolean(entry?.selected||draft?.open);
  const showing=hasDetails&&!entry?.browsing,editing=directionalReady('source');
  $('#domainAccessName').textContent=entry&&activeMatches()?entry.origin:'Domain and administrative access';
  $('#domainAccessToken').textContent=entry&&activeMatches()?(entry.token?'Access token available':'Access token needed'):'No active domain';
  setTone($('#domainAccessToken'),entry&&activeMatches()&&entry.token?'success':'neutral');
  $('#domainTrustBrowse').hidden=showing;
  $('#domainTrustDetail').hidden=!showing;
  $('#resumeDomainTrust').hidden=!hasDetails||showing;
  $('#resumeDomainTrust').textContent=editing?'Resume draft':'View selected trust';
  $('#domainEditorSlot').hidden=!showing;
  $('#domainTrustViewActions').hidden=!showing||editing;
  $('#reviewDomainTrust').hidden=!showing||!editing;
  $('#domainTrustStep').textContent=editing?'Browse → Edit → Review → Result':'Saved trust · read-only';

}
export function showDomainEditor(){
  if(!domainState.enabled)return;
  $('#singleDomainWorkspace').hidden=false;$('#providerReviewStep').hidden=true;
  $('#domainTrustContent').hidden=domainState.section==='service-users';
  $('#serviceUsersPanel').hidden=domainState.section!=='service-users';
  $('#loadDomainTrusts').hidden=domainState.section==='service-users';
  renderServiceUsers();
  renderDirectionalEditor('source','source');renderDomainActions();
}
export function showDomainReview(){
  saveCurrent();$('#singleDomainWorkspace').hidden=true;
  $('#idJagTrustEditor').hidden=true;$('#providerReviewStep').hidden=false;
}
export function renderDomainTrusts(){
  const entry=current(),trusts=entry?.trusts||[],all=$('#showAllDomainTrusts').checked;
  const visible=all?trusts:trusts.filter(trust=>config.focused?trustCapabilities(trust).includes(domainState.capability):trust.idJagEnabled===true);
  const tbody=$('#domainTrustRows');tbody.replaceChildren();
  for(const trust of visible){
    const row=node('tr'),cell=node('td'),button=node('button',trust.name||trust.id);
    button.type='button';button.className='secondary';button.onclick=()=>{
      if(entry!==current()||!activeMatches()||config.state.busy||entry.requiresRead)return;
      if(directionalReady('source')&&directionalHasUnsavedChanges('source')&&!confirm('Discard unsaved changes and select this trust?'))return;
      entry.selected=clone(trust);entry.requiresRead=false;entry.browsing=false;
      directionalAction('source','view',trust);
      config.wizard.selected.source=entry.selected;
      entry.action='view';entry.template='';saveCurrent(false);showDomainEditor();
    };
    cell.append(button);
    const capabilities=node('td');
    if(config.focused){const found=trustCapabilities(trust);for(const capability of found){const badge=node('span',capabilityLabel(capability));badge.className='trust-capability-badge';capabilities.append(badge);}if(!found.length)capabilities.textContent=capabilitySummary(trust);}
    else capabilities.textContent=trust.idJagEnabled?'Yes':'No';
    row.append(cell,node('td',trust.issuer||''),node('td',trust.active?'Yes':'No'),capabilities);tbody.append(row);
  }
  if(!visible.length){
    const row=node('tr'),cell=node('td',trusts.length?'No matching capability configuration. Select Include all trusts to configure an existing issuer.':'Load trusts or create a new trust. Loading is always explicit.');
    cell.colSpan=4;row.append(cell);tbody.append(row);
  }
  $('#domainTrustFilterStatus').textContent=visible.length+' of '+trusts.length+' trusts shown.'+(!all?' Filter: '+(config.focused?capabilityLabel(domainState.capability):'ID-JAG enabled')+'.':' Showing all trusts.')+
    (entry?.selected&&!visible.some(trust=>trust.id===entry.selected.id)?' The selected draft is retained outside this filter.':'');
  renderDomainActions();
}
function activateEnteredDomain(){
  if(config.state.busy)return null;
  try{
    const origin=domainOrigin($('#adminDomainUrl').value);
    if(!activeMatches())activateTrustDomain(origin,$('#domainAdminToken').value.trim()||undefined);
    return current();
  }catch(error){status(error.message);return null;}
}
export function domainTrustAction(action){
  const entry=action==='create'?activateEnteredDomain():current();if(!entry||!activeMatches()||config.state.busy||entry.requiresRead)return;
  if(action!=='create'&&(!entry.selected||entry.requiresRead))return;
  if(action==='create'&&directionalReady('source')&&directionalHasUnsavedChanges('source')&&!confirm('Discard the current unsaved trust draft and create a new trust?'))return;
  if(action==='create')entry.selected=null;
  entry.browsing=false;
  directionalAction('source',action,entry.selected);
  config.wizard.selected.source=entry.selected;
  entry.action=action;entry.template=action==='duplicate'?entry.selected.id:'';
  saveCurrent(false);showDomainEditor();
}
export function cancelDomainTrust(){
  const entry=current();if(!entry)return;
  if(entry.requiresRead || (domainState.running?.kind==='apply'&&domainState.running.key===domainState.active)){
    status('Apply may already have changed the provider. Cancel cannot roll it back; load trusts to refresh its state.');return;
  }
  const restored=cancelDirectionalEdit('source');
  entry.selected=restored;config.wizard.selected.source=restored;
  entry.action=restored?'view':'create';entry.template='';entry.revision++;
  invalidate();saveCurrent(false);showDomainEditor();
  entry.status=restored?'Edits cancelled. Showing the last loaded values; no changes were saved.':'New trust cancelled. No changes were saved.';
  status(entry.status);message(entry.status);
}
// Local dismissal only: it never cancels a submitted write or resets reconciliation.
export function clearDomainTrust(){
  const entry=current();
  if(!entry||!activeMatches()||!domainState.enabled)return;
  if(domainState.running?.kind==='apply'&&domainState.running.key===domainState.active)return;
  if(!entry.selected&&!directionalState.drafts.source?.open)return;
  if(directionalHasUnsavedChanges('source')&&!confirm('Discard unsaved changes in this form and clear it? Other drafts and the actual trust will not be changed.'))return;
  entry.selected=null;entry.template='';entry.action='create';entry.refreshTrust=null;entry.browsing=false;entry.revision++;
  config.wizard.selected.source=null;config.wizard.templates.source='';config.wizard.actions.source='create';
  $('#adminsourceTrust').value='';
  restoreDirectionalDraft('source',null);
  invalidate();saveCurrent(false);showDomainEditor();renderDomainTrusts();
  entry.status='Selection and form cleared locally. No request was sent.'+
    (entry.requiresRead?' Load trusts to reconcile the previous Apply before further changes.':'');
  status(entry.status);message(entry.status);
}
function credentials(entry){return {domainUrl:entry.origin,accessToken:entry.token};}
function requireEntry(){
  const entry=current();
  if(!entry||!activeMatches()){$('#domainAccess').open=true;status('Load trusts or Create new trust to activate the entered HTTPS address first.');return null;}
  if(!entry.token){$('#domainAccess').open=true;status('Enter an access token for this domain.');return null;}
  return entry;
}
export async function readDomainTrusts(){
  const entry=activateEnteredDomain();if(!entry||config.state.busy)return;
  if(!entry.token){status('Enter an access token for this domain.');return;}
  invalidate();const revision=entry.revision,key=domainState.active,refreshAfterApply=entry.requiresRead&&entry.action==='view';
  const capability=entry.capability,refreshId=entry.selected?.id||entry.lastOutcome?.operations[0]?.result?.trustId;
  config.state.busy=true;domainState.running={kind:'read',key};renderDomainActions();
  status('Reading trusts…');
  try{
    const result=await config.send('read',{environment:credentials(entry),kind:'trusts'});
    if(entry.revision!==revision)return;
    if(!Array.isArray(result.trusts))throw Error('Invalid trust list from the relay.');
    entry.trusts=result.trusts;entry.requiresRead=false;
    if(config.focused&&refreshAfterApply&&entry.views)delete entry.views[capability];
    if(refreshAfterApply){
      const fresh=entry.trusts.find(trust=>trust.id===refreshId);
      if(config.focused&&entry.capability!==capability){
        entry.views||={};entry.views[capability]=fresh?{...emptyView(),action:'view',selected:clone(fresh),refreshTrust:clone(fresh)}:emptyView();
      }else if(fresh){entry.selected=clone(fresh);entry.refreshTrust=clone(fresh);}
      else {
        entry.selected=null;entry.draft=null;entry.action='create';entry.template='';
        if(domainState.active===key){
          restoreDirectionalDraft('source',null);config.wizard.selected.source=null;
          config.wizard.actions.source='create';config.wizard.templates.source='';showDomainEditor();
        }
      }
    }
    entry.status=entry.trusts.length+' trusts loaded. Select a trust or create a new one.';
    if(domainState.active===key){if(entry.refreshTrust)activateTrustDomain(entry.origin);renderDomainTrusts();status(entry.status,'success');}
  }catch(error){if(entry.revision===revision){entry.status='Read failed: '+error.message;if(domainState.active===key)status(entry.status,'error');}}
  finally{config.state.busy=false;domainState.running=null;renderDomainActions();}
}
export async function prepareDomainTrust(){
  const entry=requireEntry();if(!entry||config.state.busy||!(directionalReady('source')||entry.action==='delete'))return;
  if(entry.requiresRead){status('Load trusts again to refresh the applied or uncertain state before preparing.');return;}
  saveCurrent();invalidate();
  const key=domainState.active,revision=entry.revision,uiRevision=domainState.revision;
  const deleting=entry.action==='delete';
  const fields=deleting?{deleteTrust:{id:entry.selected.id,baseline:clone(entry.selected)}}:config.payload();
  config.state.busy=true;domainState.running={kind:'prepare',key};renderDomainActions();
  status('Preparing changes. No provider writes…');
  try{
    const plan=await config.send('prepare',{mode:'source',environments:{source:credentials(entry)},fields,
      trustIds:deleting?{}:{source:entry.action==='edit'?entry.selected.id:''},templateIds:deleting?{}:{source:entry.template||''}});
    if(domainState.active!==key||entry.revision!==revision||domainState.revision!==uiRevision)return;
    config.state.plan=plan;config.review(plan);message('Review the domain, capability, shared settings and exact changes before applying.');
  }catch(error){if(domainState.active===key&&entry.revision===revision)status(error.message);}
  finally{config.state.busy=false;domainState.running=null;renderDomainActions();config.actions();}
}
export async function applyDomainTrust(){
  const entry=requireEntry(),plan=config.state.plan;
  if(!entry||config.state.busy||!plan||plan.state!=='prepared'||!$('#providerReviewAck').checked)return;
  if(plan.operations.some(op=>op.domainUrl!==entry.origin)){invalidate();status('The reviewed domain changed. Prepare again.');return;}
  const key=domainState.active,revision=entry.revision,capability=entry.capability;
  config.state.busy=true;domainState.running={kind:'apply',key};renderDomainActions();config.actions();
  try{
    const result=await config.send('apply',{mode:'source',planId:plan.id,environments:{source:credentials(entry)}});
    entry.requiresRead=true;entry.lastOutcome=result;entry.appliedCapability=capability;
    if(entry.revision===revision&&(!config.focused||entry.capability===capability)){
      entry.action='view';
      if(domainState.active===key)config.wizard.actions.source='view';
    }
    config.state.history.unshift({id:result.id,domain:entry.origin,state:result.state,at:new Date().toISOString(),
      operations:result.operations.map(op=>({method:op.method,trustId:op.trustId,direction:op.direction,result:op.result||{state:'not_started'}}))});
    config.state.history=config.state.history.slice(0,20);$('#providerAdminHistory').textContent=JSON.stringify(config.state.history,null,2);
    entry.status='Apply '+result.state+'. Load trusts to refresh the provider state before further edits.';
    if(domainState.active!==key||entry.revision!==revision||config.state.plan?.id!==plan.id)return;
    config.state.plan=result;config.review(result);message(entry.status);
  }catch(error){
    entry.requiresRead=true;entry.status=error.message+' Load trusts to reconcile before preparing again.';
    if(entry.revision===revision&&(!config.focused||entry.capability===capability)){entry.action='view';if(domainState.active===key)config.wizard.actions.source='view';}
    if(domainState.active===key&&config.state.plan?.id===plan.id){plan.state='unresolved';config.review(plan);message(entry.status);}
  }finally{config.state.busy=false;domainState.running=null;renderDomainActions();config.actions();}
}
export function handoffDomainToken(origin,token,destination){
  const existing=domainState.sessions.get(sessionKey(domainOrigin(origin)));
  if(existing?.token&&existing.token!==token&&!confirm('Replace the access token for '+origin+'? Its trust draft will be preserved.'))return false;
  if(destination==='service-users'&&!config.serviceUsers)return false;
  domainState.section=destination==='service-users'?'service-users':'trusts';
  activateTrustDomain(origin,token,destination==='service-users'?undefined:destination);
  status('Access token from Playground is ready. No trust read or write has been sent.');
  return true;
}

function renderCapabilityNav(){
  const container=$('#trustCapabilityNav');container.replaceChildren();
  if(!config.focused)return;
  let group='';
  for(const capability of config.capabilities||[]){
    if(capability.group!==group){group=capability.group;container.append(node('h3',group));}
    const button=node('button',capability.label);button.type='button';button.setAttribute('data-trust-capability',capability.id);
    button.setAttribute('aria-pressed',String(domainState.section==='trusts'&&capability.id===domainState.capability));button.className=domainState.section==='trusts'&&capability.id===domainState.capability?'active':'';
    button.onclick=()=>switchTrustCapability(capability.id);container.append(button);
  }
  if(config.serviceUsers){
    container.append(node('h3','Supporting configuration'));
    const users=node('button','Service users');users.id='serviceUsersNav';users.type='button';users.className=domainState.section==='service-users'?'active':'';
    users.setAttribute('aria-pressed',String(domainState.section==='service-users'));
    users.onclick=()=>{saveCurrent();domainState.section='service-users';status('');renderCapabilityNav();showDomainEditor();};container.append(users);
  }
  const selected=(config.capabilities||[]).find(item=>item.id===domainState.capability);
  $('#trustCapabilityHeading').textContent=domainState.section==='service-users'?'Service users':selected?.label||'';
  $('#trustCapabilityDescription').textContent=domainState.section==='service-users'?'Create and browse service users independently of trust configuration.':selected?.description||'';
}
export function switchTrustCapability(capability){
  capability=canonicalTrustCapability(capability);
  if(!config?.focused||!(config.capabilities||[]).some(item=>item.id===capability)||(capability===domainState.capability&&domainState.section==='trusts'))return;
  domainState.section='trusts';
  saveCurrent();const entry=current();domainState.capability=capability;invalidate();
  if(entry){
    const view=entry.views?.[capability]||emptyView();
    Object.assign(entry,clone(view),{capability});
    $('#showAllDomainTrusts').checked=entry.showAll;
    restoreDirectionalDraft('source',entry.draft);
    config.wizard.actions.source=entry.action;config.wizard.templates.source=entry.template;config.wizard.selected.source=entry.selected;
    if(entry.refreshTrust){entry.selected=clone(entry.refreshTrust);config.wizard.selected.source=entry.selected;directionalAction('source','view',entry.refreshTrust);entry.draft=clone(directionalState.drafts.source);entry.action='view';entry.refreshTrust=null;}
  }else restoreDirectionalDraft('source',null);
  renderCapabilityNav();showDomainEditor();renderDomainTrusts();
  status(entry?.requiresRead?'Load trusts to reconcile the previous Apply before further changes.':'');
}
