import {directionalState, renderDirectionalEditor, directionalAction, directionalReady, clearDirectionalRole} from './directional-trust.js';
import {readSourcePolicies, resetSourcePolicies, setSourcePolicies, setSourcePoliciesReadOnly} from './source-trust.js';
// Guided trust selection and drafts; provider construction and writes stay on the relay.
import {$} from '../dom.js';
export const trustWizard={mode:'both',step:'source',selected:{source:null,target:null},
  actions:{source:'create',target:'create'},templates:{source:'',target:''}};
let changed=()=>{},read=()=>{},prepare=()=>{},domain=()=>'',definitions=()=>[];
const field=key=>$('#providerField_'+key);
export const sourceFormEnabled=()=>definitions().some(item=>item.key==='sourcePolicies');
const sourceField=definition=>definition.sourceForm || definition.sourceCreateOnly;
function node(tag,text,className){const element=document.createElement(tag);if(text!==undefined)element.textContent=text;if(className)element.className=className;return element;}
export function wizardMode(){return trustWizard.mode;}
export function wizardRoles(){return trustWizard.mode==='both'?['source','target']:[trustWizard.mode];}
export function wizardSelections(){
  return Object.fromEntries(wizardRoles().map(role=>[role,trustWizard.actions[role]==='edit'?$('#admin'+role+'Trust').value:'']));
}
export function wizardTemplates(){return Object.fromEntries(wizardRoles().map(role=>[role,trustWizard.templates[role]||'']));}
export function renderWizard(){
  const {mode,step}=trustWizard;
  $('#providerSourceStep').hidden=step!=='source';
  $('#providerTargetStep').hidden=step!=='target';
  $('#providerReviewStep').hidden=step!=='review';
  $('#wizardSourceTab').hidden=mode==='target';
  $('#wizardTargetTab').hidden=mode==='source';
  for(const item of ['source','target','review'])$('#wizard'+item[0].toUpperCase()+item.slice(1)+'Tab').setAttribute('aria-current',step===item?'step':'false');
  $('#sourceNext').textContent=mode==='source'?'Review Source changes →':'Configure inbound trust →';
  if(directionalState.enabled){
    $('#sourceNext').textContent=mode==='source'?'Review trust changes →':'Configure Target domain →';
    $('#targetBack').hidden=mode==='target';
    renderDirectionalEditor(step,mode);
    return;
  }
  $('#wizardSourceSummary').textContent='Source issuer: '+(field('sourceIssuer')?.value||'Not set')+' · Runtime client: '+(field('sourceClientId')?.value||'Not set');
  const creatingSource=sourceFormEnabled() || trustWizard.actions.source==='create';
  $('#sourceOnlyScopeNotice').hidden=false;
  $('#sourceCreatePolicies').hidden=!creatingSource;
  $('#sourceAdvanced').hidden=!creatingSource;
  $('#sourceFixedFields').hidden=!creatingSource;
  $('#sourceLegacyKeySettings').hidden=creatingSource;
  $('#sourcePolicyFields').hidden=creatingSource;
  $('#targetOnlyNotice').hidden=mode!=='target';
  $('#targetScopeNotice').hidden=mode!=='target';
  $('#targetBack').hidden=mode==='target';
  $('#existingApiSection').hidden=mode==='source' || creatingSource;
  moveWizardFields();
  if(sourceFormEnabled()){
    const viewing=trustWizard.actions.source==='view',trust=trustWizard.selected.source;
    for(const definition of definitions().filter(item=>sourceField(item) || ['sourceIssuer','sourceTrustName','sourceActive'].includes(item.key))){
      if(definition.type==='outbound-policies')continue;
      const input=field(definition.key);
      input.readOnly=viewing;input.disabled=viewing && ['select','checkbox'].includes(definition.type);
    }
    $('#sourceNext').disabled=viewing;
    $('#sourceTypeValue').textContent=viewing?(trust?.type||'Not set'):'JWT';
    $('#sourceIdJagValue').textContent=String(viewing?Boolean(trust?.idJagEnabled):true);
    $('#sourceImpersonationValue').textContent=viewing&&trust?.allowImpersonation?'Enabled':'Disabled';
    $('#sourceViewNotice').hidden=false;
    $('#sourceViewNotice').textContent=viewing?'Viewing saved values. Choose Edit to make changes, or Duplicate to create a copy.':
      trustWizard.actions.source==='create'?'Creating a new outbound trust. Review changes before applying.':
      'Editing the same trust form. Review changes before applying; other policy settings are preserved.';
  }
}
export function moveWizardFields(){
  for(const definition of definitions()){
    if(definition.type==='outbound-policies')continue;
    const key=definition.key,label=$('#providerLabel_'+key);
    let container;
    if(sourceField(definition)){
      container=key==='sourceDescription'?'sourceGeneralFields':'sourceAdvancedFields';
      label.hidden=!sourceFormEnabled() && trustWizard.actions.source!=='create' || Boolean(definition.visibleWhen && !Object.entries(definition.visibleWhen).every(([name,value])=>field(name).value===value));
    }
    else if(['targetClientId','targetTrustName','targetActive'].includes(key))container='targetGeneralFields';
    else if(['subjectClaimName','subjectMappingAttribute'].includes(key))container='targetMappingFields';
    else if(['keyMethod','publicKeyEndpoint','publicCertificate'].includes(key))container=trustWizard.mode==='source'?'sourceKeyFields':'targetKeyFields';
    else if(['resources','scopes'].includes(key))container=trustWizard.mode==='target'?'targetPolicyFields':'sourcePolicyFields';
    else if(key==='sourceClientId' && (trustWizard.mode==='target' || sourceFormEnabled() || trustWizard.actions.source==='create')) {
      container='targetGeneralFields';
      label.hidden=trustWizard.mode==='source';
    }
    else if(key==='sourceIssuer'&&trustWizard.mode==='target')container='targetGeneralFields';
    else container='sourceGeneralFields';
    if(key==='sourceClientId' && !sourceFormEnabled() && trustWizard.actions.source!=='create')label.hidden=false;
    $('#'+container).append(label);
  }
}
function usePolicy(role,entry){
  if(!entry)return;
  if(role==='source'){
    field('sourceClientId').value=entry.idJagOauthClientIds?.length===1?entry.idJagOauthClientIds[0]:'';
    field('resources').value=(entry.outboundIdJagPermittedResources||[]).join('\n');
    field('scopes').value=(entry.outboundIdJagPermittedScopes||[]).join(' ');
  }else{
    field('targetClientId').value=entry.idJagOauthClientIds?.length===1?entry.idJagOauthClientIds[0]:'';
    field('sourceClientId').value=entry.inboundIdJagCrossDomainClientId?.length===1?entry.inboundIdJagCrossDomainClientId[0]:'';
  }
}
export function selectWizardTrust(role,trust){
  trustWizard.selected[role]=trust||null;
  $('#'+role+'SelectedTrustDetails').open=Boolean(trust);
  const details=$('#'+role+'TrustDetails');details.replaceChildren();
  $('#edit'+role+'Trust').disabled=!trust;$('#duplicate'+role+'Trust').disabled=!trust;
  if(!trust){
    details.textContent='Select a trust to inspect it, or create a new one.';
    if(directionalState.enabled && trustWizard.actions[role]==='view')clearDirectionalRole(role);
    if(role==='source' && trustWizard.actions.source==='view')$('#sourceTrustDraft').hidden=true;
    return;
  }
  const table=node('table',undefined,'trust-detail-table');
  for(const key of ['name','issuer','type','active','idJagEnabled','publicKeyEndpoint','subjectClaimName','subjectMappingAttribute']){
    if(!(key in trust))continue;const row=node('tr');row.append(node('th',key),node('td',String(trust[key])));table.append(row);
  }
  details.append(table);
  const rows=$('#'+role+'PolicyRows');rows.replaceChildren();
  for(const entry of trust.idJagClients||[]){
    const row=node('tr');
    for(const key of ['idJagOauthClientIds','inboundIdJagCrossDomainClientId','outboundIdJagPermittedScopes','outboundIdJagPermittedResources'])row.append(node('td',(entry[key]||[]).join(', ')));
    rows.append(row);
  }
  const policySelect=$('#'+role+'PolicyChoice');policySelect.replaceChildren(new Option('Select a client policy',''));
  (trust.idJagClients||[]).forEach((entry,index)=>policySelect.add(new Option((entry.idJagOauthClientIds||[]).join(', ')||'Policy '+(index+1),String(index))));
  policySelect.value=trust.idJagClients?.length===1?'0':'';
  $('#'+role+'PolicyDetails').textContent=JSON.stringify(trust.idJagClients||[],null,2);
  $('#admin'+role+'Snapshot').textContent=JSON.stringify(trust,null,2);
  if(directionalState.enabled){
    directionalAction(role,'view',trust);
    $('#'+role+'SelectedTrustDetails').open=false;
    renderWizard();return;
  }
  if(role==='source' && sourceFormEnabled()){
    trustWizard.actions.source='view';trustWizard.templates.source='';
    $('#adminsourceTrust').value=trust.id;
    loadSourceTrust(trust);
    setSourcePoliciesReadOnly(true);
    $('#sourceTrustDraft').hidden=false;
    $('#sourceDraftHeading').textContent='View outbound trust';
    $('#sourceSelectedTrustDetails').open=false;
    $('#sourceDuplicateNotice').hidden=true;
    renderWizard();
  }
}
export function resetWizardTrust(role){
  if(directionalState.enabled)clearDirectionalRole(role);
  trustWizard.selected[role]=null;trustWizard.actions[role]='create';trustWizard.templates[role]='';
  $('#admin'+role+'Trust').value='';$('#'+role+'TrustDraft').hidden=true;
  selectWizardTrust(role,null);
}
export function renderTrustTable(role,trusts){
  const tbody=$('#'+role+'TrustRows');tbody.replaceChildren();
  const shown=directionalState.enabled && !$('#showAll'+role+'Trusts').checked?trusts.filter(trust=>trust.idJagEnabled===true):trusts;
  $('#'+role+'TrustFilterStatus').textContent=shown.length+' of '+trusts.length+' trusts shown. '+(!$('#showAll'+role+'Trusts').checked?'Filter: ID-JAG enabled. Show all includes unflagged inbound and other trusts.':'Showing all trusts; ID-JAG enabled is not an exclusive trust type.');
  if(directionalState.enabled && trustWizard.selected[role] && !shown.some(trust=>trust.id===trustWizard.selected[role].id))
    $('#'+role+'TrustFilterStatus').textContent+=' The selected trust is outside this filter; its draft remains open.';
  for(const trust of shown){
    const row=node('tr');
    const cell=node('td'),button=node('button',trust.name||trust.id,'secondary');
    button.type='button';button.onclick=()=>{$('#admin'+role+'Trust').value=trust.id;selectWizardTrust(role,trust);changed();};
    cell.append(button);row.append(cell,node('td',trust.issuer||''),node('td',trust.active?'Yes':'No'),node('td',trust.idJagEnabled?'Yes':'No'));
    tbody.append(row);
  }
  if(!shown.length){const row=node('tr'),cell=node('td',trusts.length?'No ID-JAG-enabled trusts in this list. Select Show all trusts to inspect other configurations.':'No trusts loaded. Load trusts, or create a new trust.');cell.colSpan=4;row.append(cell);tbody.append(row);}
}
function loadSourceTrust(trust){
  const values={
    sourceIssuer:trust.issuer||'',sourceTrustName:trust.name||'',sourceDescription:trust.description||'',
    sourceOauthClientMode:Array.isArray(trust.oauthClients)?'custom':'omit',
    sourceOauthClients:(trust.oauthClients||[]).join('\n'),
    sourceKeyMethod:trust.publicKeyEndpoint?'endpoint':trust.publicCertificate?'certificate':'none',
    sourcePublicKeyEndpoint:trust.publicKeyEndpoint||'',sourcePublicCertificate:trust.publicCertificate||'',
    sourceSubjectClaimName:trust.subjectClaimName||'',sourceSubjectMappingAttribute:trust.subjectMappingAttribute||'',
    sourceSubjectType:trust.subjectType||''
  };
  for(const [key,value] of Object.entries(values))field(key).value=value;
  field('sourceActive').checked=Boolean(trust.active);
  setSourcePolicies(trust.idJagClients||[],true);
}
export function trustDraftAction(role,action){
  const trust=trustWizard.selected[role];
  if(action!=='create'&&!trust)return;
  if(directionalState.enabled){directionalAction(role,action,trust);renderWizard();return;}
  trustWizard.actions[role]=action;trustWizard.templates[role]=action==='duplicate'?trust.id:'';
  $('#admin'+role+'Trust').value=action==='edit'?trust.id:'';
  $('#'+role+'TrustDraft').hidden=false;$('#'+role+'SelectedTrustDetails').open=false;
  $('#'+role+'DraftHeading').textContent=(action==='edit'?'Edit':action==='duplicate'?'Duplicate as new':'Create new')+' '+(role==='source'?'outbound':'inbound')+' trust';
  if(action==='create'){
    field(role+'TrustName').value=role==='source'?'New outbound ID-JAG trust':'New inbound ID-JAG trust';
    field(role+'Active').checked=true;
    field(role+'ClientId').value='';
    if(role==='source'){
      field('sourceIssuer').value='';field('scopes').value='';field('resources').value='';
      resetSourcePolicies();
      for(const definition of definitions().filter(item=>sourceField(item) && item.type!=='outbound-policies'))field(definition.key).value=definition.default||'';
    }
  }else if(role==='source' && sourceFormEnabled()){
    loadSourceTrust(trust);
    setSourcePoliciesReadOnly(false);
    field('sourceTrustName').value=(trust.name||'Trust')+(action==='duplicate'?' copy':'');
    field('sourceActive').checked=action==='duplicate'?false:Boolean(trust.active);
  }else{
    field('sourceIssuer').value=trust.issuer||'';
    field(role+'TrustName').value=(trust.name||'Trust')+(action==='duplicate'?' copy':'');
    field(role+'Active').checked=action==='duplicate'?false:Boolean(trust.active);
    if(trust.publicKeyEndpoint){field('keyMethod').value='endpoint';field('publicKeyEndpoint').value=trust.publicKeyEndpoint;}
    else if(trust.publicCertificate){field('keyMethod').value='certificate';field('publicCertificate').value=trust.publicCertificate;}
    if(role==='target'){
      field('subjectClaimName').value=trust.subjectClaimName||'sub';
      field('subjectMappingAttribute').value=trust.subjectMappingAttribute||'userName';
    }
    const index=$('#'+role+'PolicyChoice').value;
    if(index!=='')usePolicy(role,trust.idJagClients?.[Number(index)]);
  }
  $('#'+role+'DuplicateNotice').hidden=action!=='duplicate';
  changed();renderWizard();
}
export function showWizardStep(step){
  if(!['source','target','review'].includes(step))return;
  if(step==='source'&&trustWizard.mode==='target')return;
  if(step==='target'&&trustWizard.mode==='source')return;
  trustWizard.step=step;renderWizard();
}
export function bindTrustWizard({onChange,onRead,onPrepare,getDomain,getDefinitions,getSigningPath}){
  changed=onChange;read=onRead;prepare=onPrepare;domain=getDomain;definitions=getDefinitions;signingPath=getSigningPath||(()=> '');
  $('#providerSetupMode').onchange=()=>{
    trustWizard.mode=$('#providerSetupMode').value||'both';
    trustWizard.step=trustWizard.mode==='target'?'target':'source';changed();renderWizard();
  };
  for(const role of ['source','target']){
    $('#new'+role+'Trust').onclick=()=>trustDraftAction(role,'create');
    $('#edit'+role+'Trust').onclick=()=>trustDraftAction(role,'edit');
    $('#duplicate'+role+'Trust').onclick=()=>trustDraftAction(role,'duplicate');
    $('#'+role+'PolicyChoice').onchange=()=>{
      const choice=$('#'+role+'PolicyChoice').value;
      const entry=choice!==''?trustWizard.selected[role]?.idJagClients?.[Number(choice)]:null;
      $('#'+role+'PolicyDetails').textContent=JSON.stringify(entry||trustWizard.selected[role]?.idJagClients||[],null,2);
      if(!$('#'+role+'TrustDraft').hidden && !(role==='source' && sourceFormEnabled())){usePolicy(role,entry);changed();}
    };
    $('#wizard'+role[0].toUpperCase()+role.slice(1)+'Tab').onclick=()=>showWizardStep(role);
  }
  $('#wizardReviewTab').onclick=()=>showWizardStep('review');
  $('#sourceNext').onclick=()=>{
    if(directionalState.enabled){
      if(!directionalReady('source'))return;
      if(trustWizard.mode==='source')return prepare();
      trustWizard.step='target';renderWizard();return;
    }
    if($('#sourceTrustDraft').hidden || trustWizard.actions.source==='view'){
      $('#adminsourceReadStatus').textContent='Choose Edit, Duplicate or Create new trust before continuing.';return;
    }
    if(trustWizard.mode==='source')return prepare();
    const policies=sourceFormEnabled() || trustWizard.actions.source==='create'?readSourcePolicies():null;
    if(policies && !field('sourceClientId').value.trim())field('sourceClientId').value=policies[0]?.idJagOauthClientIds[0]||'';
    if(!domain('source')||!field('sourceIssuer').value.trim()||!field('sourceClientId').value.trim()){
      $('#sourceTrustDraft').hidden=false;
      $('#adminsourceReadStatus').textContent='Enter the Source domain, source issuer and runtime client ID before continuing.';return;
    }
    const signingPath=selectedSigningPath();
    if(!field('publicKeyEndpoint').value&&field('keyMethod').value==='endpoint'&&signingPath){
      field('publicKeyEndpoint').value=domain('source').replace(/\/$/,'')+signingPath;
    }
    trustWizard.step='target';renderWizard();
  };
  $('#targetNext').onclick=()=>{if(directionalState.enabled){if(directionalReady('target'))return prepare();return;}if($('#targetTrustDraft').hidden){$('#admintargetReadStatus').textContent='Choose Edit, Duplicate or Create new trust before review.';return;}return prepare();};
  $('#targetBack').hidden=trustWizard.mode==='target';
  $('#targetBack').onclick=()=>showWizardStep('source');
  $('#reviewBack').onclick=()=>showWizardStep(trustWizard.mode==='source'?'source':'target');
  renderWizard();
}
let signingPath=()=>'';
function selectedSigningPath(){return signingPath();}
