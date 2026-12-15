// One DOM form, independent domain drafts, and an explicit editing direction.
import {$} from '../dom.js';
import {jwtDraft,renderJwtFields,jwtPayload} from './jwt-trust.js';
import {capabilityLabel} from './trust-capabilities.js';
const POLICY=['idJagOauthClientIds','outboundIdJagPermittedScopes','outboundIdJagPermittedResources','inboundIdJagCrossDomainClientId','outboundIdJagAud'];
const LABELS=POLICY;
const LIST_HINTS={idJagOauthClientIds:'One OAuth client ID per line.',inboundIdJagCrossDomainClientId:'One source OAuth client ID per line.',outboundIdJagPermittedScopes:'One scope per line.',outboundIdJagPermittedResources:'One resource identifier per line.',outboundIdJagAud:'One audience per line.'};
const INPUTS=['name','description','issuer','oauthMode','oauthClients','keyMethod','publicKeyEndpoint','publicCertificate','subjectClaimName','subjectMappingAttribute','subjectType'];
const INBOUND=new Set(['subjectClaimName','subjectMappingAttribute','subjectType']);
const split=value=>value.trim().split(/\s+/).filter(Boolean);
const clone=value=>JSON.parse(JSON.stringify(value));
let wizard,changed=()=>{},active=null,sequence=0,context={};
export const directionalState={enabled:false,drafts:{source:null,target:null}};
function blank(role,direction=role==='source'?'outbound':'inbound'){
  const capability=context.capability?.()||'idjag-'+direction;
  if(context.focused)direction=capability==='idjag-inbound'?'inbound':'outbound';
  return {open:false,direction,capability,jwt:jwtDraft(null),baseline:null,values:{name:capability.startsWith('jwt-')?'New '+capabilityLabel(capability)+' trust':'New ID-JAG trust',description:'',issuer:'',active:true,oauthMode:'policies',oauthClients:'',
    keyMethod:'none',publicKeyEndpoint:'',publicCertificate:'',subjectClaimName:'sub',subjectMappingAttribute:'userName',subjectType:capability==='jwt-rpst'?'Resource':'User'},
    rows:[{id:++sequence,index:null,...Object.fromEntries(POLICY.map(key=>[key,'']))}]};
}
function editableSnapshot(draft){
  return JSON.stringify({direction:draft.direction,values:draft.values,jwt:draft.jwt,
    rows:draft.rows.map(({id,...row})=>row)});
}
export function directionalHasUnsavedChanges(role){
  if(!directionalReady(role))return false;
  if(active===role)captureDirectionalEditor();
  const draft=directionalState.drafts[role];
  return draft.pristine===undefined||editableSnapshot(draft)!==draft.pristine;
}
function node(tag,text){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;return el;}
export function configureDirectionalEditor(enabled,state,onChange,options={}){
  directionalState.enabled=enabled;wizard=state;changed=onChange;context=options;
  if(!enabled)return;
  for(const role of ['source','target'])if(!directionalState.drafts[role])directionalState.drafts[role]=blank(role);
  $('#trustDirection').onchange=()=>{
    captureDirectionalEditor();
    directionalState.drafts[active].direction=$('#trustDirection').value;
    changed();renderControls();
  };
  for(const key of INPUTS){
    const input=$('#trustEdit_'+key);
    input.oninput=input.onchange=()=>{
      if(!active||wizard.actions[active]==='view')return;
      directionalState.drafts[active].values[key]=input.value;changed();renderControls();
    };
  }
  $('#trustEdit_active').onchange=()=>{
    if(!active||wizard.actions[active]==='view')return;
    directionalState.drafts[active].values.active=$('#trustEdit_active').checked;changed();
  };
  $('#addTrustPolicy').onclick=()=>{
    const draft=directionalState.drafts[active];
    if(wizard.actions[active]==='view'||draft.rows.length>=20)return;
    captureDirectionalEditor();draft.rows.push(blank(active).rows[0]);changed();renderRows();
  };
}
export function captureDirectionalEditor(){
  if(!directionalState.enabled||!active)return;
  const draft=directionalState.drafts[active];
  for(const key of INPUTS)draft.values[key]=$('#trustEdit_'+key).value;
  draft.values.active=$('#trustEdit_active').checked;
}
function loaded(role,trust){
  const draft=blank(role,directionalState.drafts[role]?.direction);
  draft.baseline=clone(trust);draft.jwt=jwtDraft(trust);
  Object.assign(draft.values,{name:trust.name||'',description:trust.description||'',issuer:trust.issuer||'',active:Boolean(trust.active),
    oauthMode:Array.isArray(trust.oauthClients)?'custom':'omit',oauthClients:(trust.oauthClients||[]).join('\n'),
    keyMethod:trust.publicKeyEndpoint?'endpoint':trust.publicCertificate?'certificate':'none',
    publicKeyEndpoint:trust.publicKeyEndpoint||'',publicCertificate:trust.publicCertificate||'',
    subjectClaimName:trust.subjectClaimName||'',subjectMappingAttribute:trust.subjectMappingAttribute||'',subjectType:trust.subjectType||'User'});
  draft.rows=(trust.idJagClients||[]).map((row,index)=>({id:++sequence,index,
    ...Object.fromEntries(POLICY.map(key=>[key,Array.isArray(row[key])?row[key].join('\n'):'']))}));
  if(!draft.rows.length)draft.rows=blank(role).rows;
  return draft;
}
export function directionalAction(role,action,trust){
  captureDirectionalEditor();
  const draft=action==='create'?blank(role,directionalState.drafts[role]?.direction):loaded(role,trust);
  if(action==='create' && role==='target' && draft.direction==='inbound'){
    const source=directionalState.drafts.source;
    if(source?.open && source.direction==='outbound'){
      draft.values.issuer=source.values.issuer;
      draft.rows[0].inboundIdJagCrossDomainClientId=split(source.rows[0]?.idJagOauthClientIds||'')[0]||'';
      const path=context.signingPath?.(),domain=context.sourceDomain?.();
      if(path && domain){draft.values.keyMethod='endpoint';draft.values.publicKeyEndpoint=domain.replace(/\/$/,'')+path;}
    }
  }
  if(context.focused && draft.capability.startsWith('jwt-'))draft.values.oauthMode='custom';
  if(action==='duplicate'){draft.values.name+=' copy';draft.values.active=false;}
  draft.open=true;draft.pristine=editableSnapshot(draft);
  directionalState.drafts[role]=draft;
  wizard.actions[role]=action;wizard.templates[role]=action==='duplicate'?trust.id:'';
  $('#admin'+role+'Trust').value=['edit','view'].includes(action)?trust.id:'';
  changed();
}
export function clearDirectionalRole(role){
  if(!directionalState.enabled)return;
  directionalState.drafts[role]=blank(role);if(active===role){active=null;$('#idJagTrustEditor').hidden=true;$('#'+role+'Next').disabled=true;}
}
export function restoreDirectionalDraft(role,draft){
  active=null;
  directionalState.drafts[role]=draft?clone(draft):blank(role);
}
export function cancelDirectionalEdit(role){
  captureDirectionalEditor();
  const baseline=directionalState.drafts[role]?.baseline;
  if(baseline){directionalAction(role,'view',baseline);return clone(baseline);}
  clearDirectionalRole(role);wizard.actions[role]='create';wizard.templates[role]='';return null;
}
export function directionalReady(role){return Boolean(directionalState.drafts[role]?.open) && ['create','edit','duplicate'].includes(wizard.actions[role]);}
export function renderDirectionalEditor(step,mode){
  if(!directionalState.enabled)return;
  if(active && active!==step)captureDirectionalEditor();
  for(const role of ['source','target']){
    $('#'+role+'TrustDraft').hidden=true;
    $('#'+role+'SelectedTrustDetails').hidden=true;
  }
  if(!['source','target'].includes(step)){
    $('#idJagTrustEditor').hidden=true;return;
  }
  const draft=directionalState.drafts[step];
  active=step;
  $(context.singleDomain?'#domainEditorSlot':'#'+step+'EditorSlot').append($('#idJagTrustEditor'));
  $('#idJagTrustEditor').hidden=!draft.open;
  $('#trustDirection').value=draft.direction;
  for(const key of INPUTS)$('#trustEdit_'+key).value=draft.values[key];
  $('#trustEdit_active').checked=draft.values.active;
  $('#sourceNext').disabled=step==='source'&&!directionalReady('source');
  $('#targetNext').disabled=step==='target'&&!directionalReady('target');
  $('#existingApiSection').hidden=true;
  renderRows();renderControls();
}
function renderControls(){
  if(!active)return;
  const draft=directionalState.drafts[active],viewing=['view','delete'].includes(wizard.actions[active]);
  $('#directionalHeading').textContent=(wizard.actions[active]==='delete'?'Delete':viewing?'View':wizard.actions[active]==='create'?'Create':wizard.actions[active]==='duplicate'?'Duplicate':'Edit')+' ID-JAG trust'+(context.singleDomain?'':' · '+active+' domain');
  $('#directionalNotice').textContent=wizard.actions[active]==='delete'?'Deletion removes the entire trust and all its uses, regardless of direction. Review before applying; Cancel returns to the saved trust.':viewing?'Viewing saved values. Choose Edit or Duplicate to make changes.':
    'Only '+draft.direction+' and shared settings will be applied. Greyed-out values are preserved. Shared changes may affect other uses of this trust.';
  const focused=context.focused===true,runtime=focused&&draft.capability?.startsWith('jwt-');
  $('#trustDirectionLabel').hidden=focused;
  $('#directionalLegacyHint').hidden=focused;
  $('#trustIdJagPolicies').hidden=runtime;
  $('#jwtTrustFields').hidden=!runtime;
  if(focused){
    $('#directionalHeading').textContent=(viewing?'View':wizard.actions[active]==='create'?'Create':wizard.actions[active]==='duplicate'?'Duplicate':'Edit')+' · '+capabilityLabel(draft.capability);
    $('#directionalNotice').textContent=wizard.actions[active]==='delete'?'Delete the whole trust, including every capability and other use. Review before applying.':viewing?'Read-only saved trust. Choose Edit or Duplicate to make changes.':'Only this capability’s fields and shared settings are edited. Other settings are preserved; shared changes can affect every use.';
    if(runtime&&draft.capability==='jwt-rpst'&&!viewing&&wizard.actions[active]!=='delete')$('#directionalNotice').textContent='Configure resource impersonation and workload claims for this RPST trust. Review all changes before applying.';
    if(runtime)renderJwtFields(draft,viewing,changed);
  }
  $('#directionalIdJag').textContent=String(runtime?Boolean(draft.baseline?.idJagEnabled):viewing?Boolean(draft.baseline?.idJagEnabled):true);
  $('#trustIdJagIndicator').hidden=runtime;
  $('#trustSubjectTypeValue').textContent=draft.values.subjectType||'Not configured';
  const requiredSubjectType=draft.capability==='jwt-rpst'?'Resource':'User';
  $('#trustSubjectTypeHint').textContent=runtime&&draft.values.subjectType!==requiredSubjectType?'This capability requires '+requiredSubjectType+'. The saved trust has a different subject type.':runtime?'Fixed by this form for the selected capability; Oracle defines subjectType as editable.':'';
  $('#directionalType').textContent=viewing?(draft.baseline?.type||'Not set'):'JWT';
  $('#directionalSavedJson').textContent=draft.baseline?JSON.stringify(draft.baseline,null,2):'No existing trust selected.';
  const savedIdentity=Boolean(draft.baseline?.id)&&!['create','duplicate'].includes(wizard.actions[active]);
  $('#trustIdentityDetails').hidden=!savedIdentity;
  $('#trustIdentityId').textContent=savedIdentity?draft.baseline.id:'';
  $('#trustIdentityOcid').textContent=savedIdentity?(draft.baseline.ocid||'Not returned by OCI.'):'';
  const immutableName=wizard.actions[active]==='edit';
  $('#trustNameHint').hidden=!immutableName;
  for(const key of INPUTS){
    const input=$('#trustEdit_'+key);
    const unrelated=INBOUND.has(key)&&draft.direction==='outbound'&&!runtime;
    const label=input.parentElement;
    if(label)label.hidden=focused&&((unrelated)||(key==='oauthMode'&&runtime)||(key==='publicCertificate'&&draft.values.keyMethod!=='certificate')||(key==='publicKeyEndpoint'&&draft.values.keyMethod!=='endpoint')||(runtime&&draft.capability==='jwt-rpst'&&['subjectClaimName','subjectMappingAttribute'].includes(key)));
    const methodInactive=(key==='publicCertificate'&&draft.values.keyMethod!=='certificate')||
      (key==='publicKeyEndpoint'&&draft.values.keyMethod!=='endpoint');
    input.disabled=viewing||(key==='name'&&immutableName)||unrelated||methodInactive||(key==='subjectType')||(key==='oauthClients'&&draft.values.oauthMode!=='custom');
    input.setAttribute('aria-disabled',String(input.disabled));
  }
  $('#trustKeyHint').textContent=runtime&&draft.capability==='jwt-rpst'?'Public key used to verify the source JWT. This is separate from the workload public key supplied in the token exchange.':runtime?'The trusted JWT issuer’s verification key is shared by every use of this trust.':draft.direction==='outbound'?
    'New JWT trusts require a public-key endpoint or public X.509 certificate for trust configuration. Outbound ID-JAG issuance does not read this key. Changes affect the shared trust and must be reviewed.':
    'Inbound uses the trusted source issuer’s public key to verify the ID-JAG signature. Choose an HTTPS public-key endpoint or public X.509 certificate.';
  $('#trustPolicyIntro').textContent=focused?(draft.direction==='inbound'?'Each policy pairs target client IDs with accepted source client IDs. Other policies are preserved.':'Each policy authorizes issuing client IDs, scopes and resources. outboundIdJagAud is optional and depends on the domain schema.'):'A policy may have inbound and outbound settings. Unrelated fields are preserved.';
  $('#trustOauthHint').textContent=runtime?(draft.capability==='jwt-rpst'?'Existing OAuth client IDs, one per line. Optional only when using OCI principal authentication instead of OAuth client authentication.':'One OAuth client ID per line. Required: existing clients allowed to exchange a JWT. This does not create applications.'):'One OAuth client ID per line. Custom list sets the top-level oauthClients array; ID-JAG authorization uses nested idJagClients bindings.';
  $('#trustSubjectTypeField').hidden=!runtime;
  $('#trustEdit_active').disabled=viewing;
  // Policy nodes retain their position and values while direction only changes editability.
  renderRowControls();
}
function renderRowControls(){
  const draft=directionalState.drafts[active],viewing=['view','delete'].includes(wizard.actions[active]);
  for(const row of draft.rows){
    const hasOutbound=Boolean(row.outboundIdJagPermittedScopes.trim()||row.outboundIdJagPermittedResources.trim());
    const hasInbound=Boolean(row.inboundIdJagCrossDomainClientId.trim());
    const otherOnly=row.index!==null && (draft.direction==='outbound'?!hasOutbound&&hasInbound:!hasInbound&&hasOutbound);
    for(const key of POLICY){
      const unrelated=draft.direction==='outbound'?key==='inboundIdJagCrossDomainClientId':key.startsWith('outbound');
      const input=$('#trustPolicy_'+row.id+'_'+key);
      input.disabled=viewing||unrelated;
      if(input.parentElement)input.parentElement.hidden=context.focused===true&&unrelated;
      const original=draft.baseline?.idJagClients?.[row.index];
      const unchangedClients=JSON.stringify(split(row.idJagOauthClientIds))===JSON.stringify(original?.idJagOauthClientIds||[]);
      input.required=key!=='outboundIdJagAud'&&!viewing&&!unrelated&&(key==='idJagOauthClientIds'||!otherOnly||!unchangedClients);
      input.setAttribute('aria-required',String(input.required));
    }
    $('#trustPolicyHint_'+row.id).textContent=draft.direction==='inbound'?
      'Inbound: idJagOauthClientIds requires target client IDs; inboundIdJagCrossDomainClientId requires accepted source client IDs in this same entry. Outbound scope/resource fields are not used.'+
        (otherOnly?' This saved outbound-only entry is preserved until you add an inbound binding. Changing its client IDs requires completing that binding and also affects its outbound use.':''):
      'Outbound: idJagOauthClientIds requires source client IDs, with permitted scopes and resources. Inbound bindings are not used.';
    $('#trustPolicyRemove_'+row.id).textContent='Remove '+draft.direction+' policy';
    $('#trustPolicyRemove_'+row.id).disabled=viewing||draft.rows.length===1||otherOnly;
  }
  $('#addTrustPolicy').disabled=viewing||draft.rows.length>=20;
}
function renderRows(){
  const draft=directionalState.drafts[active],container=$('#trustPolicyRows');container.replaceChildren();
  draft.rows.forEach((row,index)=>{
    const section=node('section');section.className='outbound-policy';
    const heading=node('div');heading.className='section-heading';
    const remove=node('button','Remove '+draft.direction+' policy');remove.type='button';remove.className='secondary';
    remove.id='trustPolicyRemove_'+row.id;
    remove.disabled=wizard.actions[active]==='view'||draft.rows.length===1;
    remove.onclick=()=>{
      if(wizard.actions[active]==='view'||draft.rows.length===1)return;
      draft.rows=draft.rows.filter(item=>item.id!==row.id);changed();renderRows();
    };
    heading.append(node('h4','idJagClients['+index+']'),remove);section.append(heading);
    const hint=node('p');hint.id='trustPolicyHint_'+row.id;hint.className='hint';section.append(hint);
    const fields=node('div');fields.className='fields trust-policy-fields';
    POLICY.forEach((key,i)=>{
      const label=node('label',LABELS[i]),input=node('textarea');
      input.id='trustPolicy_'+row.id+'_'+key;input.value=row[key];input.autocomplete='off';input.spellcheck=false;
      input.setAttribute('aria-label','idJagClients['+index+'].'+key);
      input.setAttribute('aria-describedby','trustPolicyHint_'+row.id+' '+input.id+'_hint');
      input.oninput=()=>{if(input.disabled)return;row[key]=input.value;changed();renderRowControls();};
      const help=node('span',LIST_HINTS[key]);help.className='hint';help.id=input.id+'_hint';
      label.append(input,help);fields.append(label);
    });
    section.append(fields);container.append(section);
  });
  renderRowControls();
}
export function directionalPayload(roles){
  captureDirectionalEditor();
  const draft=directionalState.drafts[roles[0]];
  if(context.focused&&draft?.capability?.startsWith('jwt-'))return jwtPayload(draft);
  return {trustEdits:Object.fromEntries(roles.map(role=>{
    const draft=directionalState.drafts[role],v=draft.values;
    return [role,{direction:draft.direction,baseline:clone(draft.baseline),indices:draft.rows.map(row=>row.index),
      rows:draft.rows.map(row=>Object.fromEntries(POLICY.map(key=>[key,split(row[key])]))),
      common:{name:v.name,description:v.description,issuer:v.issuer,active:v.active,oauthMode:v.oauthMode,oauthClients:split(v.oauthClients)},
      inbound:{keyMethod:v.keyMethod,publicKeyEndpoint:v.publicKeyEndpoint,publicCertificate:v.publicCertificate,
        subjectClaimName:v.subjectClaimName,subjectMappingAttribute:v.subjectMappingAttribute}}];
  }))};
}
