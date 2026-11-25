// Run with: node tests/test_frontend.cjs
// Exercise real browser modules with a DOM adapter and synthetic responses.
// Native modules are loaded unchanged in a fresh VM for each scenario.
// Relaunch with Node's VM-module flag so the normal test command stays simple.
if (!require('vm').SourceTextModule) {
  const result=require('child_process').spawnSync(process.execPath,
    ['--experimental-vm-modules', '--disable-warning=ExperimentalWarning', __filename],
    {stdio:'inherit'});
  process.exit(result.status ?? 1);
}
const fs=require('fs'), path=require('path'), vm=require('vm'), assert=require('assert/strict');
const {webcrypto}=require('crypto');
const moduleRoot=path.resolve('frontend/js');
async function environment(){
  const elements=new Map();
  class Element{
    constructor(){this.value='';this.checked=false;this.hidden=false;this.textContent='';this.innerHTML='';this.listeners={};this.style={};this.attributes={};const classes=new Set();this.classList={toggle(name,enabled){if(enabled)classes.add(name);else classes.delete(name);},contains(name){return classes.has(name);}};}
    setAttribute(name,value){this.attributes[name]=value;}
    getAttribute(name){return this.attributes[name]??null;}
    focus(){this.focused=true;}
    addEventListener(name,fn){(this.listeners[name]||=[]).push(fn);}
    querySelector(selector){return get(selector);}
    closest(){return this;}
    append(...items){(this.children||=[]).push(...items);}
    replaceChildren(...items){this.children=items;}
    add(item){this.append(item);}
    after(element){elements.set('#'+element.id,element);}
  }
  const get=selector=>{if(selector==='#tokenResult'&&!elements.has(selector))return null;if(!elements.has(selector))elements.set(selector,new Element());return elements.get(selector);};
  const keys=['connectionMode','metadataUrl','issuer','authorizationEndpoint','tokenEndpoint','clientId','clientSecret','clientAuth','redirectUri','discoveryLoadedAt'];
  const inputs=keys.map(key=>{const input=get('[data-connection="'+key+'"]');input.dataset={connection:key};return input;});
  const flowKeys=['oidc','twoleg','threeleg','idjag','jagaccess'];
  const flowButtons=flowKeys.map(flow=>{const el=get('[data-flow="'+flow+'"]');el.dataset={flow};return el;});
  const workspaceButtons=['playground','exchanges','configure'].map(workspace=>{const el=get('[data-workspace="'+workspace+'"]');el.dataset={workspace};return el;});
  const panels=flowKeys.map(id=>{const el=get('#'+id);el.id=id;return el;});
  const memory=new Map();
  const ctx=vm.createContext({
    document:{querySelector:get,querySelectorAll:selector=>({
      '[data-connection]':inputs,'[data-flow]':flowButtons,'[data-workspace]':workspaceButtons,'.flow':panels,
    }[selector]||[]),createElement:()=>new Element()},
    sessionStorage:{getItem:key=>memory.get(key)||null,setItem:(key,value)=>memory.set(key,value),removeItem:key=>memory.delete(key)},
    location:{origin:'http://localhost:5177',search:'',pathname:'/',assign(){}},
    history:{replaceState(){}},navigator:{clipboard:{writeText:async()=>{}}},
    setTimeout,URL,URLSearchParams,Date,TextEncoder,TextDecoder,Uint8Array,atob,btoa,crypto:webcrypto,
    Option:class{constructor(text,value){this.text=text;this.value=value;}},
    confirm:()=>true,fetch:async()=>{throw Error('Unexpected network request');},assert
  });
  const modules=new Map();
  function load(filename){
    filename=path.resolve(filename);
    if(!filename.startsWith(moduleRoot+path.sep))throw Error('Module outside frontend: '+filename);
    if(!modules.has(filename)){
      modules.set(filename,new vm.SourceTextModule(fs.readFileSync(filename,'utf8'),{context:ctx,identifier:filename}));
    }
    return modules.get(filename);
  }
  const entry=load(path.join(moduleRoot,'app.js'));
  await entry.link((specifier,referencing)=>load(path.resolve(path.dirname(referencing.identifier),specifier)));
  await entry.evaluate();
  // Live accessors preserve module bindings; no concatenation or source rewriting.
  for(const module of modules.values()){
    for(const name of Object.keys(module.namespace)){
      Object.defineProperty(ctx,name,{configurable:true,get:()=>module.namespace[name]});
    }
  }
  Object.defineProperty(ctx,'flow',{get:()=>ctx.state.flow,set:value=>{ctx.state.flow=value;}});
  vm.runInContext('bindControls();resetConnection();',ctx);
  return ctx;
}
const metadata={metadataUrl:'https://issuer.example/.well-known/openid-configuration',issuer:'https://issuer.example',authorizationEndpoint:'https://issuer.example/authorize',tokenEndpoint:'https://issuer.example/token',discoveryLoadedAt:'2026-11-05T00:00:00Z'};
let passed=0;
async function check(name,code){const ctx=await environment();ctx.metadata=metadata;await vm.runInContext('(async()=>{'+code+'})()',ctx);passed++;console.log('PASS:',name);}
(async()=>{
  await check('unloaded discovery blocks a flow',
    "setConnectionValue('clientId','test'); assert.match(connectionError(),/Load the current/);");
  await check('discovery sends only URL and applies the initial snapshot',
    "setConnectionValue('metadataUrl',metadata.metadataUrl); fetch=async(path,options)=>{assert.equal(path,'/api/discovery');assert.equal(Object.keys(JSON.parse(options.body)).join(','),'metadataUrl');return {ok:true,json:async()=>metadata};}; await loadMetadata();assert.equal(connectionValue('tokenEndpoint'),metadata.tokenEndpoint);assert.equal(loadedMetadataUrl,metadata.metadataUrl);");
  await check('changed endpoints require review and acceptance',
    "applyDiscovery(metadata);fetch=async()=>({ok:true,json:async()=>({...metadata,tokenEndpoint:'https://issuer.example/new-token'})});await loadMetadata();assert.equal(connectionValue('tokenEndpoint'),metadata.tokenEndpoint);assert.equal($('#metadataReview').hidden,false);$('#applyMetadata').onclick();assert.equal(connectionValue('tokenEndpoint'),'https://issuer.example/new-token');");
  await check('failed discovery preserves endpoints and blocks unresolved URL',
    "applyDiscovery(metadata);setConnectionValue('metadataUrl','https://other.example/config');fetch=async()=>({ok:false,json:async()=>({error:'Synthetic failure'})});await loadMetadata();assert.equal(connectionValue('tokenEndpoint'),metadata.tokenEndpoint);assert.match(connectionError(),/Load the current/);");
  await check('stale discovery cannot overwrite a new connection',
    "setConnectionValue('metadataUrl',metadata.metadataUrl);let finish;fetch=()=>new Promise(resolve=>finish=resolve);const loading=loadMetadata();resetConnection();finish({ok:true,json:async()=>metadata});await loading;assert.equal(connectionValue('metadataUrl'),'');assert.equal(connectionValue('tokenEndpoint'),'');");
  await check('manual edits cannot masquerade as discovered endpoints',
    "applyDiscovery(metadata);setConnectionValue('connectionMode','manual');$('[data-connection=\"connectionMode\"]').onchange();setConnectionValue('tokenEndpoint','https://other.example/token');for(const fn of $('[data-connection=\"tokenEndpoint\"]').listeners.input)fn();setConnectionValue('connectionMode','discovery');$('[data-connection=\"connectionMode\"]').onchange();assert.match(connectionError(),/Load the current/);");
  await check('profile load uses snapshot without fetching or exposing secret',
    "fetch=()=>{throw Error('Unexpected metadata refresh');};applyProfile({...metadata,connectionMode:'discovery',id:'p',name:'Saved',clientId:'test',clientAuth:'body',hasClientSecret:true});assert.equal(connectionValue('clientSecret'),'');assert.equal(connectionValue('clientAuth'),'body');assert.equal(connectionValue('tokenEndpoint'),metadata.tokenEndpoint);assert.equal(connectionError(),'');");
  await check('profile save excludes experiment fields',
    "applyDiscovery(metadata);setConnectionValue('clientId','test');$('#profileName').value='Test';$('#oidc [data-key=\"oidcScopes\"]').value='openid email';fetch=async(path,options)=>{const p=JSON.parse(options.body);assert.equal(p.metadataUrl,metadata.metadataUrl);for(const key of ['scopes','nonce','idToken','idJagToken','profileId'])assert.equal(key in p,false);return {ok:true,json:async()=>({...p,clientSecret:undefined,hasClientSecret:false})};};await $('#saveProfile').onclick();assert.notEqual(activeProfile,'');");
  await check('token result remains with originating flow during tab switch',
    "let finish;flow='twoleg';fetch=()=>new Promise(resolve=>finish=resolve);const loading=requestToken({flow:'twoleg',clientId:'test'},{grant_type:'client_credentials'});flow='idjag';finish({ok:true,status:200,text:async()=>JSON.stringify({access_token:'synthetic-access'})});await loading;assert.equal(tokenResultsByFlow.twoleg.body.access_token,'synthetic-access');assert.equal(tokenResultsByFlow.idjag,undefined);");
  await check('trace copying masks credentials, assertions, tokens and URL nonce',
    "addTrace('Synthetic',{clientSecret:'test-secret',assertion:'test-jag',access_token:'test-access',url:'https://issuer.example/authorize?nonce=test-nonce',tokenEndpoint:metadata.tokenEndpoint});let copied;navigator.clipboard.writeText=async text=>{copied=text;};await $('#copyTrace').onclick();for(const v of ['test-secret','test-jag','test-access','test-nonce'])assert.equal(copied.includes(v),false);assert.equal(copied.includes(metadata.tokenEndpoint),true);");
  const callback='handleCallback();';
  await check('callback with no pending state blocks code exchange',
    "location.search='?code=test&state=unexpected';"+callback+"assert.equal($('#exchange').hidden,true);");
  await check('valid authorization callback restores its originating flow',
    "sessionStorage.setItem('oauth-playground-pending',JSON.stringify({...metadata,connectionMode:'discovery',flow:'threeleg',state:'synthetic-state',clientId:'test',scopes:'api.read',redirectUri:location.origin+'/'}));location.search='?code=synthetic-code&state=synthetic-state';"+callback+"assert.equal(flow,'threeleg');assert.equal($('#exchange').hidden,false);assert.equal(connectionValue('tokenEndpoint'),metadata.tokenEndpoint);");
  await check('provider error blocks exchange even with matching state',
    "sessionStorage.setItem('oauth-playground-pending',JSON.stringify({flow:'oidc',state:'synthetic-state'}));location.search='?error=access_denied&code=synthetic-code&state=synthetic-state';"+callback+"assert.equal($('#exchange').hidden,true);");
  await check('authorization request creates PKCE and preserves connection snapshot',
    "applyDiscovery(metadata);setConnectionValue('clientId','test');$('#oidc [data-key=\"oidcScopes\"]').value='openid';let target;location.assign=url=>{target=url;};await startAuthorization();const request=new URL(target);assert.equal(request.searchParams.get('code_challenge_method'),'S256');assert.equal(request.searchParams.get('code_challenge').length,43);const pending=JSON.parse(sessionStorage.getItem('oauth-playground-pending'));assert.equal(request.searchParams.get('state'),pending.state);assert.equal(request.searchParams.get('nonce'),pending.nonce);assert.equal(pending.tokenEndpoint,metadata.tokenEndpoint);");
  await check('manual connection values survive all flow switches while irrelevant fields are disabled',
    "setConnectionValue('connectionMode','manual');renderConnectionMode();setConnectionValue('authorizationEndpoint',metadata.authorizationEndpoint);setConnectionValue('redirectUri','http://localhost:5177/custom-callback');for(const key of ['twoleg','idjag','jagaccess','oidc','threeleg']){selectFlow(key);const inactive=['twoleg','idjag','jagaccess'].includes(key);assert.equal($('[data-connection=\"authorizationEndpoint\"]').disabled,inactive);assert.equal($('[data-connection=\"redirectUri\"]').disabled,inactive);assert.equal(connectionValue('authorizationEndpoint'),metadata.authorizationEndpoint);assert.equal(connectionFields().redirectUri,'http://localhost:5177/custom-callback');assert.equal($('[data-connection=\"authorizationEndpoint\"]').readOnly,false);assert.notEqual($('[data-connection=\"tokenEndpoint\"]').disabled,true);}");
  await check('loading discovery or profiles preserves flow applicability and discovery read-only state',
    "selectFlow('twoleg');applyDiscovery(metadata);assert.equal($('[data-connection=\"authorizationEndpoint\"]').disabled,true);assert.equal($('[data-connection=\"tokenEndpoint\"]').readOnly,true);applyProfile({...metadata,id:'p',name:'Saved',connectionMode:'discovery',redirectUri:'http://localhost:5177/callback'});assert.equal($('[data-connection=\"redirectUri\"]').disabled,true);selectFlow('oidc');assert.equal($('[data-connection=\"redirectUri\"]').disabled,false);assert.equal($('[data-connection=\"authorizationEndpoint\"]').disabled,false);assert.equal($('[data-connection=\"authorizationEndpoint\"]').readOnly,true);assert.equal(connectionValue('redirectUri'),'http://localhost:5177/callback');");
  await check("token layouts and copy controls follow the active flow",
    "let copied;navigator.clipboard.writeText=async text=>{copied=text;};for(const key of ['oidc','twoleg','threeleg','idjag','jagaccess']){selectFlow(key);showTokenResult(200,{id_token:'synthetic-id-'+key,access_token:'synthetic-access-'+key});assert.equal($('#idTokenCard').hidden,key!=='oidc');assert.equal($('#accessTokenLabel').textContent,key==='idjag'?'ID-JAG token':'Access token');$('#copyAccessToken').onclick();await Promise.resolve();assert.equal(copied,'synthetic-access-'+key);}selectFlow('oidc');$('#copyIdToken').onclick();await Promise.resolve();assert.equal(copied,'synthetic-id-oidc');");
  await check("clear tokens removes only active response and leaves connection and trace intact",
    "applyDiscovery(metadata);addTrace('Existing trace',{event:'keep'});const previousTrace=sessionStorage.getItem('oauth-playground-trace');showTokenResult(200,{id_token:'id',access_token:'access'},'oidc');showTokenResult(200,{access_token:'other'},'twoleg');$('#clearTokens').onclick();assert.equal(latestTokenResult,null);assert.equal(tokenResultsByFlow.oidc,undefined);assert.equal($('#tokenResult').hidden,true);for(const id of ['idTokenValue','accessTokenValue','tokenResultError','tokenResultStatus'])assert.equal($('#'+id).textContent,'');assert.equal(connectionValue('tokenEndpoint'),metadata.tokenEndpoint);assert.equal(sessionStorage.getItem('oauth-playground-trace'),previousTrace);selectFlow('twoleg');assert.equal($('#tokenResult').hidden,false);assert.equal($('#accessTokenValue').textContent,'other');selectFlow('oidc');assert.equal($('#tokenResult').hidden,true);");
  await check("error responses remain visible and token fields stay redacted",
    "showTokenResult(400,{error:'invalid_grant',access_token:'',subject_token:'synthetic-sensitive'});assert.equal($('#tokenResultError').hidden,false);assert.match($('#tokenResultError').textContent,/invalid_grant/);assert.equal($('#tokenResultError').textContent.includes('synthetic-sensitive'),false);");
  await check("pending authorization exchange retains PKCE and clears callback on success",
    "sessionStorage.setItem('oauth-playground-pending',JSON.stringify({...metadata,flow:'threeleg',state:'s',verifier:'synthetic-verifier',redirectUri:location.origin+'/'}));location.search='?code=synthetic-code&state=s';handleCallback();fetch=async(path,options)=>{const payload=JSON.parse(options.body);assert.equal(payload.params.code_verifier,'synthetic-verifier');assert.equal(payload.params.code,'synthetic-code');assert.equal(payload.flow,'threeleg');return {ok:true,status:200,text:async()=>'{}'};};$('#exchange').onclick();await new Promise(resolve=>setTimeout(resolve,0));assert.equal($('#callback').hidden,true);assert.equal(sessionStorage.getItem('oauth-playground-pending'),null);");
  await check("startup preserves unsaved flows when encrypted profile storage is unavailable",
    "fetch=async path=>{if(path==='/api/profiles')return {ok:false,json:async()=>({error:'Synthetic unavailable'})};if(path==='/api/secrets-status')return {json:async()=>({ready:false,code:'secrets_not_initialized',error:'Synthetic unavailable'})};throw Error('Unexpected route');};initialize();await new Promise(resolve=>setTimeout(resolve,0));assert.equal(flow,'oidc');assert.equal(connectionValue('redirectUri'),location.origin+'/');assert.match(sessionStorage.getItem('oauth-playground-trace'),/Encrypted profile storage unavailable/);setConnectionValue('connectionMode','manual');setConnectionValue('clientId','test');setConnectionValue('tokenEndpoint',metadata.tokenEndpoint);assert.equal(connectionError(),'');");
  await check("JWT decoding remains local and distinguishes opaque tokens",
    "const part=value=>btoa(JSON.stringify(value)).replace(/=/g,'');const token=part({alg:'RS256'})+'.'+part({sub:'sample-user'})+'.signature';assert.equal(decodeJwt(token).payload.sub,'sample-user');assert.match(decodeJwt(token).note,/signature not verified/);assert.match(tokenDisplay('opaque','decoded'),/opaque/);");
  await check("workspace navigation preserves each area's selection, inputs and results",
    "selectFlow('threeleg');$('#threeleg [data-key=\"customScopes\"]').value='keep-scope';showTokenResult(200,{access_token:'grant-result'});selectWorkspace('exchanges');assert.equal(flow,'idjag');selectFlow('jagaccess');$('#jagaccess [data-key=\"idJagToken\"]').value='keep-assertion';showTokenResult(200,{access_token:'exchange-result'});selectWorkspace('playground');assert.equal(flow,'threeleg');assert.equal($('#threeleg [data-key=\"customScopes\"]').value,'keep-scope');assert.equal(latestTokenResult.body.access_token,'grant-result');selectWorkspace('exchanges');assert.equal(flow,'jagaccess');assert.equal($('#jagaccess [data-key=\"idJagToken\"]').value,'keep-assertion');assert.equal(latestTokenResult.body.access_token,'exchange-result');");
  await check("workspace and flow navigation have separate handlers and selected states",
    "selectFlow('oidc');setStatus('Previous failure');$('[data-workspace=\"exchanges\"]').onclick();assert.equal($('#status').textContent,'Ready');assert.equal(state.workspace,'exchanges');assert.equal(flow,'idjag');assert.equal($('[data-workspace=\"exchanges\"]').getAttribute('aria-pressed'),'true');assert.equal($('#grantNav').hidden,true);assert.equal($('#exchangeNav').hidden,false);$('[data-flow=\"jagaccess\"]').onclick();assert.equal(flow,'jagaccess');assert.equal($('[data-flow=\"jagaccess\"]').getAttribute('aria-current'),'page');$('[data-workspace=\"playground\"]').onclick();assert.equal(flow,'oidc');assert.equal($('#grantNav').hidden,false);assert.equal($('#exchangeNav').hidden,true);");
  await check("configuration placeholder hides protocol controls and retains existing results",
    "let requests=0;fetch=async()=>{requests++;throw Error('Unexpected request');};applyDiscovery(metadata);showTokenResult(200,{access_token:'keep-result'});selectWorkspace('configure');assert.equal($('#protocolWorkspace').hidden,true);assert.equal($('#providerWorkspace').hidden,false);assert.equal($('#tracePanel').hidden,true);assert.equal($('#tokenResult').hidden,true);assert.equal(latestTokenResult,null);assert.equal(tokenResultsByFlow.oidc.body.access_token,'keep-result');$('#backToPlayground').onclick();assert.equal($('#protocolWorkspace').hidden,false);assert.equal($('#providerWorkspace').hidden,true);assert.equal($('#tracePanel').hidden,false);assert.equal(latestTokenResult.body.access_token,'keep-result');assert.equal(connectionValue('tokenEndpoint'),metadata.tokenEndpoint);assert.equal(requests,0);");
  await check("connection editor opens and closes without clearing edits and opens for validation errors",
    "setConnectionEditorOpen(false);$('#editConnection').onclick();assert.equal($('#connection').hidden,false);assert.equal($('#editConnection').getAttribute('aria-expanded'),'true');setConnectionValue('clientId','edited-client');$('#closeConnection').onclick();assert.equal($('#connection').hidden,true);assert.equal($('#editConnection').getAttribute('aria-expanded'),'false');assert.equal(connectionValue('clientId'),'edited-client');reportError('Load configuration first');assert.equal($('#connection').hidden,false);assert.equal(connectionValue('clientId'),'edited-client');assert.match($('#connectionStatus').textContent,/Load configuration/);");
  await check("late token response stays hidden in configuration and is available when returning",
    "selectFlow('twoleg');let finish;fetch=()=>new Promise(resolve=>finish=resolve);const request=requestToken({flow:'twoleg',clientId:'test'},{grant_type:'client_credentials'});selectWorkspace('configure');finish({ok:true,status:200,text:async()=>'{\"access_token\":\"late-result\"}'});await request;assert.equal(tokenResultsByFlow.twoleg.body.access_token,'late-result');assert.equal($('#tokenResult'),null);assert.equal($('#protocolWorkspace').hidden,true);selectWorkspace('playground');assert.equal(flow,'twoleg');assert.equal($('#tokenResult').hidden,false);assert.equal(latestTokenResult.body.access_token,'late-result');");
  await check("authorization callback restores the playground from another workspace",
    "selectWorkspace('exchanges');sessionStorage.setItem('oauth-playground-pending',JSON.stringify({...metadata,flow:'threeleg',state:'saved-state',scopes:'read',redirectUri:location.origin+'/'}));location.search='?code=test-code&state=saved-state';handleCallback();assert.equal(state.workspace,'playground');assert.equal(flow,'threeleg');assert.equal($('#protocolWorkspace').hidden,false);assert.equal($('#exchange').hidden,false);assert.equal($('#threeleg [data-key=\"customScopes\"]').value,'read');");
  await check("trace summaries update without forcing the drawer open",
    "$('#traceDrawer').open=false;addTrace('Test event',{value:'test'});assert.equal($('#traceSummary').textContent,'1 event');assert.equal($('#traceDrawer').open,false);$('#traceDrawer').open=true;clearTrace();assert.equal($('#traceSummary').textContent,'No requests yet');assert.equal($('#traceDrawer').open,true);");
  console.log(passed+' frontend regression checks passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
