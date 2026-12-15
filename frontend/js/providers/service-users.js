// Service-user administration is separate from trust drafts; all state stays in page memory.
import {$,setTone} from '../dom.js';
let config;
const operationId='service-user-create';
const stateFor=entry=>entry.serviceUsersState||(entry.serviceUsersState={users:[],loaded:false,createOpen:false,name:'',plan:null,ack:false,busy:false,browsing:false,resultVisible:false,status:'',outcome:null,needsRead:false,revision:0});
function node(tag,text){const element=document.createElement(tag);if(text!==undefined)element.textContent=text;return element;}
export function configureServiceUsers(options){config=options;}
export function serviceUserStatus(){return config?.current()?.serviceUsersState?.status||'Load service users from the active domain to populate this selector.';}
export function serviceUserOptions(){
  if(!config?.matches())return [];
  return config.current()?.serviceUsersState?.users||[];
}
export function renderServiceUsers(){
  const entry=config.current(),s=entry?stateFor(entry):null;
  const screen=s?.browsing?'browse':s?.resultVisible?'result':s?.createOpen&&s?.plan?.state==='prepared'?'review':s?.createOpen?'edit':'browse';
  $('#serviceUserBrowse').hidden=screen!=='browse';
  $('#backToServiceUsers').hidden=screen==='browse'||screen==='result';
  $('#serviceUserCreateForm').hidden=screen!=='edit';
  $('#serviceUserReview').hidden=screen!=='review';
  $('#serviceUserResult').hidden=screen!=='result';
  $('#serviceUserStep').textContent=screen==='browse'?'':'Browse → '+(screen==='edit'?'Create':screen==='review'?'Review':'Result');
  $('#resumeServiceUser').hidden=screen!=='browse'||!s?.createOpen&&!s?.resultVisible;
  $('#resumeServiceUser').textContent=s?.resultVisible?'View creation result':s?.plan?.state==='prepared'?'Resume review':'Resume creation draft';
  const browse=()=>{if(!s||config.busy())return;if(s.busy){s.revision++;s.plan=null;s.status='Draft retained. Resume when ready.';}s.browsing=true;s.ack=false;renderServiceUsers();};
  $('#backToServiceUsers').onclick=$('#serviceUserResultBack').onclick=browse;
  $('#backToServiceUsers').disabled=Boolean(config.busy());
  $('#serviceUserResultBack').disabled=Boolean(config.busy());
  $('#resumeServiceUser').onclick=()=>{if(!s||config.busy())return;s.browsing=false;renderServiceUsers();};
  $('#newServiceUser').disabled=Boolean(s?.busy)||Boolean(config.busy())||Boolean(s?.needsRead);
  $('#cancelServiceUserCreate').disabled=Boolean(config.busy());
  $('#serviceUserName').value=s?.name||'';
  $('#serviceUserName').disabled=!entry||!config.matches()||Boolean(s?.busy)||Boolean(config.busy());
  $('#serviceUserListDomain').textContent=entry?'Service users for '+entry.origin:'No active domain.';
  $('#serviceUserStatus').textContent=screen==='result'&&!s?.busy&&s?.outcome?.state==='complete'?'':s?.status||(entry?'':'Enter a domain and admin token to begin.');
  $('#serviceUserListDomain').hidden=screen!=='browse';
  $('#serviceUserOutcome').textContent=s?.outcome?JSON.stringify(s.outcome,null,2):'';
  const reviewSummary=$('#serviceUserReviewSummary');reviewSummary.replaceChildren();
  for(const [label,value] of [['Domain',entry?.origin||'Not set'],['Username',s?.name||''],['Operation','Create service user']])reviewSummary.append(node('dt',label),node('dd',value));
  $('#serviceUserOutcomeDetails').hidden=!s?.outcome;
  const complete=s?.outcome?.state==='complete',creating=Boolean(s?.busy)&&Boolean(config.busy());
  $('#serviceUserResultHeading').textContent=creating?'Creating service user…':complete?'Service user created':'Creation needs reconciliation';
  setTone($('#serviceUserResultHeading'),creating?'neutral':complete?'success':'unknown');
  $('#serviceUserResultSummary').textContent=creating?'Waiting for the reviewed operation. Do not retry.':complete?'Load service users to refresh the list. No trust was changed.':'Load service users and check the saved state before preparing again. No automatic retry will be sent.';
  $('#serviceUserJson').textContent=s?.plan?JSON.stringify(s.plan.operations,null,2):'';
  $('#serviceUserAck').checked=Boolean(s?.ack);
  const stale=s?.plan&&(s.planToken!==entry.token||s.planOrigin!==entry.origin||!config.matches());
  $('#applyServiceUser').disabled=!s?.plan||!s.ack||s.busy||Boolean(stale)||s.plan.state!=='prepared';
  $('#reviewServiceUser').disabled=!s?.createOpen||Boolean(s?.busy)||Boolean(config.busy())||Boolean(s?.needsRead);
  $('#loadServiceUsers').disabled=Boolean(s?.busy)||Boolean(config.busy());
  const tbody=$('#serviceUserRows');tbody.replaceChildren();
  for(const user of s?.users||[]){const row=node('tr');row.append(node('td',user.userName),node('td',user.id),node('td',user.active?'Yes':'No'));tbody.append(row);}
  if(!s?.users.length){const row=node('tr'),cell=node('td',s?.loaded?'No service users found.':'Service users have not been loaded.');cell.colSpan=3;row.append(cell);tbody.append(row);}
  $('#serviceUserName').oninput=()=>{if(!entry||s.busy)return;s.name=$('#serviceUserName').value;s.plan=null;s.ack=false;s.resultVisible=false;s.revision++;renderServiceUsers();};
  $('#serviceUserAck').onchange=()=>{if(!s)return;s.ack=$('#serviceUserAck').checked;renderServiceUsers();};
  $('#cancelServiceUserReview').onclick=()=>{if(!s||s.busy)return;s.plan=null;s.ack=false;s.resultVisible=false;s.revision++;renderServiceUsers();};
  $('#newServiceUser').onclick=startServiceUserCreate;
  $('#cancelServiceUserCreate').onclick=cancelServiceUserCreate;
  $('#loadServiceUsers').onclick=loadServiceUsers;
  $('#reviewServiceUser').onclick=prepareServiceUser;
  $('#applyServiceUser').onclick=applyServiceUser;
}
export function startServiceUserCreate(){
  if(config.busy())return;
  const entry=config.activate();if(!entry||!config.matches())return;
  const s=stateFor(entry);if(s.busy||s.needsRead)return;
  s.createOpen=true;s.browsing=false;s.resultVisible=false;renderServiceUsers();$('#serviceUserName').focus();
}
export function cancelServiceUserCreate(){
  const entry=config.current();if(!entry||config.busy())return;
  const s=stateFor(entry);
  if(s.name.trim()&&!confirm('Discard the unsaved service-user creation draft?'))return;
  s.createOpen=false;s.name='';s.plan=null;s.ack=false;s.browsing=false;s.resultVisible=false;s.revision++;
  renderServiceUsers();
}
function context(activate=false){
  if(config.busy())return null;
  const entry=activate?config.activate():config.current();
  if(!entry||!config.matches()||!entry.token){$('#domainAccess').open=true;$('#serviceUserStatus').textContent='Enter a domain-bound administrative token first.';return null;}
  return entry;
}
const environment=entry=>({domainUrl:entry.origin,accessToken:entry.token});
export async function loadServiceUsers(){
  const entry=context(true);if(!entry)return;const s=stateFor(entry);if(s.busy)return;
  const token=entry.token,revision=++s.revision;s.busy=true;s.plan=null;s.ack=false;s.status='Loading service users…';renderServiceUsers();
  try{
    const result=await config.send('read',{operationId,environment:environment(entry),kind:'service-users'});
    if(revision!==s.revision||entry.token!==token)return;
    if(!Array.isArray(result.serviceUsers))throw Error('Invalid service-user list.');
    s.users=result.serviceUsers;s.loaded=true;s.needsRead=false;s.status=s.users.length+' service users loaded. Selecting one in a trust changes only its draft.';
  }catch(error){if(revision===s.revision)s.status=error.message;}
  finally{s.busy=false;if(entry===config.current()){renderServiceUsers();config.refresh();}}
}
export async function prepareServiceUser(){
  const entry=context(true);if(!entry)return;const s=stateFor(entry);if(s.busy||!s.createOpen)return;
  if(s.needsRead){s.status='Load service users to reconcile the last creation before preparing again.';renderServiceUsers();return;}
  const token=entry.token,revision=++s.revision;s.busy=true;s.plan=null;s.ack=false;s.status='Preparing service-user creation; no writes…';renderServiceUsers();
  try{
    const plan=await config.send('prepare',{operationId,mode:'source',environments:{source:environment(entry)},fields:{serviceUserCreate:{userName:s.name}},trustIds:{}});
    if(s.revision!==revision||entry.token!==token)return;
    s.plan=plan;s.browsing=false;s.resultVisible=false;s.planToken=token;s.planOrigin=entry.origin;s.status='Review the domain and complete request, then acknowledge creation. No permissions or memberships are assigned.';
  }catch(error){if(s.revision===revision)s.status=error.message;}
  finally{s.busy=false;if(entry===config.current())renderServiceUsers();}
}
export async function applyServiceUser(){
  const entry=context();if(!entry)return;const s=stateFor(entry),plan=s.plan;
  if(s.busy||!s.createOpen||!s.ack||plan?.state!=='prepared'||s.planToken!==entry.token||s.planOrigin!==entry.origin)return;
  s.busy=true;s.needsRead=true;s.resultVisible=true;s.browsing=false;s.outcome=null;config.setBusy(true);s.status='Creating reviewed service user…';renderServiceUsers();
  try{
    const result=await config.send('apply',{operationId,mode:'source',planId:plan.id,environments:{source:environment(entry)}});
    s.plan=result;s.outcome=result;s.ack=false;
    if(result.state==='complete'){s.createOpen=false;s.name='';}
    s.status=result.state==='complete'?'Service user created. Load service users to refresh the list; no trust was changed.':'Creation did not complete or its outcome is uncertain. Load service users to reconcile before preparing again.';
  }catch(error){s.plan=null;s.ack=false;s.status=error.message+' Load service users to reconcile before preparing again.';}
  finally{s.busy=false;config.setBusy(false);if(entry===config.current())renderServiceUsers();}
}
// Selection only updates this policy draft; loading remains an explicit action.
export function appendServiceUserSelector(line,row,index,viewing,changed){
  const label=node('label','Service user'),select=node('select'),identifier=node('span');
  select.id='jwtTrust_impersonationServiceUsers_'+index+'_value';select.disabled=viewing;
  identifier.id='jwtTrust_serviceUserId_'+index;identifier.className='hint service-user-id';
  select.setAttribute('aria-describedby',identifier.id);
  select.append(new Option('Select service user…',''));
  const users=serviceUserOptions();
  for(const user of users)select.add(new Option(user.userName+(user.active?'':' (inactive)'),user.id));
  if(row.value&&!users.some(user=>user.id===row.value))select.add(new Option('Saved service user (not in loaded list)',row.value));
  select.value=row.value;
  const showId=()=>{identifier.textContent=select.value?'User ID: '+select.value:'Select a service user.';};
  select.oninput=select.onchange=()=>{if(viewing)return;row.value=select.value;showId();changed();};
  showId();label.append(select,identifier);line.append(label);
}
