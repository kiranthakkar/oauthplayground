// OCI signatures are supplied by the browser key owner; no private key enters this module.
import {$,setStatus} from '../dom.js';
import {state} from '../state.js';
import {postJson} from '../api.js';
import {beginExchangeTrace,finishExchangeTrace} from './trace.js';
let getResult=()=>null,canSign=()=>false,sign=()=>{};
let current={url:'',open:false,pending:false};
export function bindOciApiTester(options){getResult=options.result;canSign=options.canSign;sign=options.sign;}
export function clearOciApiTest(){current={url:'',open:false,pending:false};const panel=$('#ociApiTester');if(panel)panel.hidden=true;}
function available(result){return result?.flow==='upst'&&result.status>=200&&result.status<300&&!result.body.error&&typeof result.body.token==='string'&&Boolean(result.body.token);}
function panelForOciApi(){
  let panel=$('#ociApiTester');if(panel)return panel;
  panel=document.createElement('section');panel.id='ociApiTester';panel.className='api-tester';
  panel.innerHTML=`<details id="ociApiDrawer"><summary>Test an OCI API <span class="hint">GET · Signed with UPST</span></summary><div class="api-test-body">
    <p class="hint" id="ociApiKeyHint"></p><label>OCI API URL<input id="ociApiUrl" type="url" placeholder="https://iaas.region.oraclecloud.com/20160918/instances?compartmentId=…"></label>
    <div class="row"><button type="button" class="primary" id="sendOciApi">Send signed GET</button></div>
    <p class="hint" id="ociApiStatus" role="status"></p><pre class="token-value" id="ociApiError" role="alert" hidden></pre>
    <section id="ociApiResponse" hidden><h3>OCI API response</h3><p class="hint" id="ociApiResponseStatus"></p><p class="hint" id="ociApiResponseUrl"></p><details><summary>Response headers</summary><pre class="token-value" id="ociApiHeaders"></pre></details><pre class="token-value" id="ociApiBody"></pre></section>
  </div></details>`;
  $('#tokenResult').after(panel);
  panel.querySelector('#ociApiDrawer').ontoggle=event=>{current.open=event.target.open;};
  panel.querySelector('#ociApiUrl').oninput=event=>{current.url=event.target.value;};
  panel.querySelector('#sendOciApi').onclick=sendOciApiTest;return panel;
}
export function renderOciApiTester(result){
  let panel=$('#ociApiTester');
  if(state.workspace==='configure'||!available(result)){if(panel)panel.hidden=true;return;}
  if(current.owner!==result)current={url:current.url,open:current.open,pending:false,owner:result};
  panel=panelForOciApi();panel.hidden=false;const usable=canSign(result);
  panel.querySelector('#ociApiDrawer').open=current.open;panel.querySelector('#ociApiUrl').value=current.url;
  panel.querySelector('#sendOciApi').disabled=current.pending||!usable;
  panel.querySelector('#sendOciApi').textContent=current.pending?'Sending…':'Send signed GET';
  panel.querySelector('#ociApiKeyHint').textContent=usable?'Uses this UPST and its matching browser-generated key. Requests are signed in the browser, forwarded by the local relay, and never follow redirects.':'Testing requires the matching browser-generated private key. This UPST was obtained with a pasted public key, or its browser key is unavailable. Private-key import is not supported.';
  panel.querySelector('#ociApiStatus').textContent=current.pending?'Calling OCI API…':'Explicit GET only. The private key stays in this browser.';
  panel.querySelector('#ociApiError').hidden=!current.error;panel.querySelector('#ociApiError').textContent=current.error||'';
  panel.querySelector('#ociApiResponse').hidden=!current.response;
  if(current.response){const response=current.response;
    panel.querySelector('#ociApiResponseStatus').textContent='HTTP '+response.status+' · '+response.durationMs+' ms'+(response.truncated?' · Response truncated':'');
    panel.querySelector('#ociApiResponseUrl').textContent='GET '+current.responseUrl;
    panel.querySelector('#ociApiHeaders').textContent=JSON.stringify(response.headers,null,2);
    panel.querySelector('#ociApiBody').textContent=response.bodyFormat==='json'?JSON.stringify(response.body,null,2):String(response.body??'');
  }
}
export async function sendOciApiTest(){
  const result=getResult();if(state.flow!=='upst'||state.workspace==='configure'||!available(result)||!canSign(result)||current.pending)return;
  const attempt=current;attempt.pending=true;attempt.error='';attempt.response=null;renderOciApiTester(result);
  let id,relayStatus=0,started;
  try{
    const payload=await sign(result,attempt.url.trim());
    if(current!==attempt||getResult()!==result)return;
    id=crypto.randomUUID();started=performance.now();
    result.traceFlowId=beginExchangeTrace({id,flow:'upst',operation:'api',endpoint:payload.url,url:'/api/test-oci-api',body:payload,parentId:result.traceFlowId});
    const response=await postJson('/api/test-oci-api',payload,{'X-Playground-Trace':'1','X-Playground-Execution':id});
    relayStatus=response.status;const envelope=await response.json();
    if(envelope?.playgroundTrace?.version!==1||envelope.playgroundTrace.id!==id||envelope.result?.status!==response.status)throw Error('The relay OCI API trace did not match this request.');
    const body=envelope.result.body;
    finishExchangeTrace(id,{status:response.status,body,provider:envelope.playgroundTrace.provider,durationMs:performance.now()-started});
    if(current!==attempt||getResult()!==result)return;
    if(response.ok){attempt.response=body;attempt.responseUrl=envelope.playgroundTrace.provider?.request?.url||'OCI API request';}else attempt.error=body.error||'The local relay could not complete the signed GET.';
    setStatus(response.ok?'OCI API response received':'OCI API request failed');
  }catch(error){
    if(id)finishExchangeTrace(id,{status:relayStatus,error:error.message,durationMs:performance.now()-started});
    if(current===attempt&&getResult()===result)attempt.error=error.message;
  }finally{attempt.pending=false;renderOciApiTester(state.workspace==='configure'?null:getResult());}
}
