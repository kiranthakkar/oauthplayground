import {appendServiceUserSelector,loadServiceUsers,serviceUserStatus} from './service-users.js';
// Focused OCI JWT exchange settings; drafts and credentials never enter browser storage.
import {$} from '../dom.js';
const split=value=>value.trim().split(/\s+/).filter(Boolean);
const clone=value=>JSON.parse(JSON.stringify(value));
const TEXT=['clientClaimName','clientClaimValues','accountId','clockSkewSeconds','impersonatingResource','claimPropagations'];
export function jwtDraft(trust){
  const values={};for(const key of TEXT)values[key]=Array.isArray(trust?.[key])?trust[key].join('\n'):String(trust?.[key]??'');
  return {...values,allowImpersonation:trust?.allowImpersonation===true,
    impersonationServiceUsers:(trust?.impersonationServiceUsers||[]).map((row,index)=>({index,rule:row.rule||'',value:row.value||''})),
    claimValidations:(trust?.claimValidations||[]).map((row,index)=>({index,name:row.name||'',value:row.value||''}))};
}
function node(tag,text){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;return el;}
export function renderJwtFields(draft,viewing,changed){
  const container=$('#jwtTrustFields');container.replaceChildren();const v=draft.jwt||(draft.jwt=jwtDraft(draft.baseline)),resource=draft.capability==='jwt-rpst';
  const description=node('p',resource?'Configure a Resource trust for RPST issuance with explicit resource impersonation and workload claim restrictions.':'OAuth access-token and UPST trusts share these attributes. Configure user lookup or explicitly enable service-user impersonation.');description.className='hint full';container.append(description);
  function input(key,label,{area=false,check=false,hint='',type='text',parent=container}={}){
    const wrap=node('label',label),control=node(area?'textarea':'input');control.id='jwtTrust_'+key;if(!area)control.type=check?'checkbox':type;control.autocomplete='off';control.disabled=viewing;
    if(check){control.checked=v[key];wrap.className='check-label full';}else control.value=v[key];
    control.oninput=control.onchange=()=>{if(control.disabled)return;v[key]=check?control.checked:control.value;changed();if(check)renderJwtFields(draft,viewing,changed);};
    wrap.append(control);if(hint){const help=node('span',hint);help.className='hint';wrap.append(help);}parent.append(wrap);
  }
  input('allowImpersonation',resource?'allowImpersonation — resource impersonation (required for RPST)':'allowImpersonation — service-user impersonation',{check:true});
  if(resource)input('impersonatingResource','impersonatingResource *',{hint:'Resource subtype, e.g. githubactions or k8sworkload. Must exactly match res_type in the exchange request or source JWT; not a resource OCID.'});
  if(!resource){
    const claims=node('div');claims.id='jwtTrustClientClaims';claims.className='fields full jwt-client-claims';container.append(claims);
    input('clientClaimName','clientClaimName (optional)',{parent:claims,hint:'JWT claim identifying the calling application, e.g. aud or appid.'});
    input('clientClaimValues','clientClaimValues (optional)',{parent:claims,area:true,hint:'Allowed values, one per line. Configure together with clientClaimName.'});
  }
  if(resource)input('claimPropagations','claimPropagations (optional)',{area:true,hint:'One ext_ claim name per line; maximum 3 names carried into RPST.'});
  function rows(key,keys,limit,title){
    const section=node('section');section.id='jwtTrustRules_'+key;section.className='full trust-rule-section';
    const heading=node('div');heading.className='trust-rule-heading';heading.append(node('h4',title));
    if(key==='impersonationServiceUsers'&&v.allowImpersonation){
      const load=node('button','Load / refresh users');load.id='jwtTrust_loadServiceUsers';load.type='button';load.className='secondary compact-action';load.disabled=viewing;load.onclick=loadServiceUsers;heading.append(load);
    }
    section.append(heading);
    if(key==='impersonationServiceUsers'&&v.allowImpersonation){const help=node('p',serviceUserStatus());help.className='hint';section.append(help);}
    v[key].forEach((row,index)=>{
      const line=node('div');line.className='fields trust-rule-row jwt-rule-row';
      for(const name of keys){if(key==='impersonationServiceUsers'&&name==='value'&&v.allowImpersonation){appendServiceUserSelector(line,row,index,viewing,changed);continue;}const label=node('label',key==='impersonationServiceUsers'&&name==='rule'?'Rule '+(index+1):name),control=node('input');control.id='jwtTrust_'+key+'_'+index+'_'+name;control.value=row[name];control.disabled=viewing;control.oninput=()=>{row[name]=control.value;changed();};label.append(control);line.append(label);}
      const actions=node('div');actions.className='trust-rule-actions';
      const remove=node('button','Remove rule');remove.id='jwtTrust_'+key+'_'+index+'_remove';remove.type='button';remove.className='secondary compact-action';remove.disabled=viewing;remove.onclick=()=>{if(viewing)return;v[key].splice(index,1);changed();renderJwtFields(draft,viewing,changed);};actions.append(remove);
      if(key==='impersonationServiceUsers'){
        for(const [direction,offset] of [['up',-1],['down',1]]){
          const move=node('button','Move '+direction);move.id='jwtTrust_'+key+'_'+index+'_'+direction;move.type='button';move.className='secondary compact-action';
          move.setAttribute('aria-label','Move service-user rule '+(index+1)+' '+direction);
          move.disabled=viewing||index+offset<0||index+offset>=v[key].length;
          move.onclick=()=>{if(move.disabled)return;[v[key][index],v[key][index+offset]]=[v[key][index+offset],v[key][index]];changed();renderJwtFields(draft,viewing,changed);};actions.append(move);
        }
      }
      line.append(actions);section.append(line);
    });
    const add=node('button','Add '+(key==='claimValidations'?'claim validation':'service-user rule'));add.id='jwtTrust_add_'+key;add.type='button';add.className='secondary';add.disabled=viewing||v[key].length>=limit;add.onclick=()=>{v[key].push({index:null,...Object.fromEntries(keys.map(k=>[k,'']))});changed();renderJwtFields(draft,viewing,changed);};section.append(add);
    const hint=node('p',key==='claimValidations'?'All conditions must match exactly. Each row has one claim name and one expected string value; maximum 5 rules.':'Rules run from top to bottom; the first match wins. Use Move up/down to set priority. Example: sub eq *. Select an existing service user; no user is created.');hint.className='hint';section.append(hint);container.append(section);
  }
  if(resource)rows('claimValidations',['name','value'],5,'claimValidations (optional)');
  else if(v.allowImpersonation||v.impersonationServiceUsers.length){
    rows('impersonationServiceUsers',['rule','value'],20,'impersonationServiceUsers');
  }
  // Preserve saved optional schema settings without exposing them on the combined User form.
  if(!resource)return;
  const advanced=node('details');advanced.id='jwtTrustAdvanced';advanced.className='full provider-section';
  advanced.open=Boolean(draft.jwtAdvancedOpen);
  advanced.ontoggle=()=>{draft.jwtAdvancedOpen=advanced.open;};
  advanced.append(node('summary','Optional advanced settings'));
  const advancedFields=node('div');advancedFields.id='jwtTrustAdvancedFields';advancedFields.className='fields';advanced.append(advancedFields);
  input('accountId','accountId (optional)',{parent:advancedFields,hint:'External provider account identifier, such as an Azure tenant, AWS account or GCP project. Leave blank unless applicable.'});
  input('clockSkewSeconds','clockSkewSeconds (optional)',{parent:advancedFields,type:'number',hint:'Tolerance for token issue/expiry clock differences. Optional; the local editor accepts 0–300 seconds.'});
  container.append(advanced);
}
export function jwtPayload(draft){
  const v=draft.values,j=draft.jwt||jwtDraft(draft.baseline);
  return {capabilityEdit:{capability:draft.capability,baseline:clone(draft.baseline),
    common:{name:v.name,description:v.description,issuer:v.issuer,active:v.active},
    verification:{keyMethod:v.keyMethod,publicKeyEndpoint:v.publicKeyEndpoint,publicCertificate:v.publicCertificate},
    settings:{...clone(j),oauthClients:split(v.oauthClients),clientClaimValues:j.clientClaimValues.split(/\r?\n/).map(value=>value.trim()).filter(Boolean),claimPropagations:split(j.claimPropagations),
      clockSkewSeconds:j.clockSkewSeconds===''?'':Number(j.clockSkewSeconds),subjectClaimName:v.subjectClaimName,subjectMappingAttribute:v.subjectMappingAttribute}}};
}
