// Page-memory policy rows for new outbound trusts; Python validates the final payload.
import {$} from '../dom.js';
export const sourcePolicyDraft={rows:[],nextId:0,baseline:null,readOnly:false};
let changed=()=>{};
const keys=['idJagOauthClientIds','outboundIdJagPermittedScopes','outboundIdJagPermittedResources'];
const labels=['Source runtime client IDs','Permitted scopes','Permitted resources'];
const split=value=>value.trim().split(/\s+/).filter(Boolean);
function node(tag,text){const el=document.createElement(tag);if(text!==undefined)el.textContent=text;return el;}
export function readSourcePolicies(){
  return sourcePolicyDraft.rows.map(row=>Object.fromEntries(keys.map(key=>[key,split(row[key])])));
}
export function sourcePolicyPayload(){
  const payload={sourcePolicies:readSourcePolicies()};
  if(sourcePolicyDraft.baseline!==null){
    payload.sourcePolicyBaseline=sourcePolicyDraft.baseline;
    payload.sourcePolicyIndices=sourcePolicyDraft.rows.map(row=>row.originalIndex??null);
  }
  return payload;
}
export function setSourcePolicies(entries=[],readOnly=false){
  sourcePolicyDraft.baseline=JSON.parse(JSON.stringify(entries));
  sourcePolicyDraft.readOnly=readOnly;
  sourcePolicyDraft.rows=[];
  entries.forEach((entry,index)=>{
    if(!entry || (!('outboundIdJagPermittedScopes' in entry) && !('outboundIdJagPermittedResources' in entry)))return;
    sourcePolicyDraft.rows.push({id:++sourcePolicyDraft.nextId,originalIndex:index,
      ...Object.fromEntries(keys.map(key=>[key,Array.isArray(entry[key])?entry[key].join('\n'):'']))});
  });
  if(!sourcePolicyDraft.rows.length)sourcePolicyDraft.rows.push({id:++sourcePolicyDraft.nextId,...Object.fromEntries(keys.map(key=>[key,'']))});
  renderSourcePolicies();
}
export function setSourcePoliciesReadOnly(value){
  sourcePolicyDraft.readOnly=value;renderSourcePolicies();
}
export function addSourcePolicy(values={}){
  if(sourcePolicyDraft.readOnly || sourcePolicyDraft.rows.length>=20)return;
  sourcePolicyDraft.rows.push({id:++sourcePolicyDraft.nextId,...Object.fromEntries(keys.map(key=>[key,(values[key]||[]).join('\n')]))});
  renderSourcePolicies();changed();
}
export function resetSourcePolicies(){
  sourcePolicyDraft.rows=[];sourcePolicyDraft.baseline=null;sourcePolicyDraft.readOnly=false;addSourcePolicy();
}
export function renderSourcePolicies(){
  const container=$('#sourceOutboundRows');container.replaceChildren();
  sourcePolicyDraft.rows.forEach((row,index)=>{
    const card=node('section');card.className='outbound-policy';card.setAttribute('aria-label','Outbound policy '+(index+1));
    const heading=node('div');heading.className='section-heading';
    const remove=node('button','Remove policy');remove.type='button';remove.className='secondary';
    remove.disabled=sourcePolicyDraft.readOnly || sourcePolicyDraft.rows.length===1;
    remove.onclick=()=>{if(sourcePolicyDraft.readOnly)return;sourcePolicyDraft.rows=sourcePolicyDraft.rows.filter(item=>item.id!==row.id);renderSourcePolicies();changed();};
    heading.append(node('h4','Policy '+(index+1)),remove);card.append(heading);
    const fields=node('div');fields.className='fields';
    keys.forEach((key,i)=>{
      const label=node('label',labels[i]),input=node('textarea');
      input.id='sourcePolicy_'+row.id+'_'+key;input.value=row[key];input.autocomplete='off';input.spellcheck=false;input.readOnly=sourcePolicyDraft.readOnly;
      input.setAttribute('aria-label','Policy '+(index+1)+' '+labels[i]);
      input.oninput=()=>{if(sourcePolicyDraft.readOnly)return;row[key]=input.value;changed();};
      label.append(input);fields.append(label);
    });
    card.append(fields);container.append(card);
  });
  $('#addSourcePolicy').disabled=sourcePolicyDraft.readOnly || sourcePolicyDraft.rows.length>=20;
}
export function bindSourcePolicies(onChange){
  changed=onChange;
  $('#addSourcePolicy').onclick=()=>addSourcePolicy();
  if(!sourcePolicyDraft.rows.length)resetSourcePolicies();else renderSourcePolicies();
}
