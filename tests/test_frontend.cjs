// Run with: node tests/test_frontend.cjs
// Exercise the real inline JavaScript with a DOM adapter and synthetic responses.
const fs=require('fs'), vm=require('vm'), assert=require('assert/strict');
const {webcrypto}=require('crypto');
const html=fs.readFileSync('index.html','utf8');
const source=[...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(x=>x[1]).join('\n');
const setup=source.slice(0,source.indexOf("resetConnection();\nselectFlow('oidc');"));
function environment(){
  const elements=new Map();
  class Element{
    constructor(){this.value='';this.checked=false;this.hidden=false;this.textContent='';this.innerHTML='';this.listeners={};this.style={};this.classList={toggle(){}};}
    addEventListener(name,fn){(this.listeners[name]||=[]).push(fn);}
    querySelector(selector){return get(selector);}
    closest(){return this;}
    append(...items){(this.children||=[]).push(...items);}
    replaceChildren(...items){this.children=items;}
    add(item){this.append(item);}
    after(){}
  }
  const get=selector=>{if(!elements.has(selector))elements.set(selector,new Element());return elements.get(selector);};
  const keys=['connectionMode','metadataUrl','issuer','authorizationEndpoint','tokenEndpoint','clientId','clientSecret','clientAuth','redirectUri','discoveryLoadedAt'];
  const inputs=keys.map(key=>{const input=get('[data-connection="'+key+'"]');input.dataset={connection:key};return input;});
  const memory=new Map();
  const ctx=vm.createContext({
    document:{querySelector:get,querySelectorAll:selector=>selector==='[data-connection]'?inputs:[],createElement:()=>new Element()},
    sessionStorage:{getItem:key=>memory.get(key)||null,setItem:(key,value)=>memory.set(key,value),removeItem:key=>memory.delete(key)},
    location:{origin:'http://localhost:5177',search:'',pathname:'/',assign(){}},
    history:{replaceState(){}},navigator:{clipboard:{writeText:async()=>{}}},
    URL,URLSearchParams,Date,TextEncoder,TextDecoder,Uint8Array,atob,btoa,crypto:webcrypto,
    Option:class{constructor(text,value){this.text=text;this.value=value;}},
    confirm:()=>true,fetch:async()=>{throw Error('Unexpected network request');},assert
  });
  vm.runInContext(setup,ctx);
  vm.runInContext('resetConnection();',ctx);
  return ctx;
}
const metadata={metadataUrl:'https://issuer.example/.well-known/openid-configuration',issuer:'https://issuer.example',authorizationEndpoint:'https://issuer.example/authorize',tokenEndpoint:'https://issuer.example/token',discoveryLoadedAt:'2026-11-05T00:00:00Z'};
let passed=0;
async function check(name,code){const ctx=environment();ctx.metadata=metadata;await vm.runInContext('(async()=>{'+code+'})()',ctx);passed++;console.log('PASS:',name);}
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
  const callback=source.slice(source.indexOf('const query = new URLSearchParams(location.search);'),source.indexOf('loadProfiles().catch'));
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
  console.log(passed+' frontend regression checks passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
