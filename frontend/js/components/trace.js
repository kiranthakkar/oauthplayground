import {$, esc} from '../dom.js';
import {readSession} from '../session.js';
import {redact} from '../security/redaction.js';

const storageKey = 'oauth-playground-trace';
const maxEntries = 100, maxExchanges = 20, maxEntryChars = 64000, maxSessionBytes = 512 * 1024;
const flowLabels = {jwtoauth:'JWT → OAuth access token',upst:'JWT → UPST',rpst:'JWT → RPST',authcode:'Authorization Code',device:'Device Authorization',oidc:'OpenID Connect',twoleg:'Client Credentials',threeleg:'Authorization Code',idjag:'ID token → ID-JAG',jagaccess:'ID-JAG → Access token'};
const saved = readSession(storageKey, []);
let trace = Array.isArray(saved) ? saved.filter(entry => entry && typeof entry === 'object' && (entry.type !== 'flow' || (typeof entry.id === 'string' && Array.isArray(entry.exchanges) && entry.exchanges.every(exchange => exchange && typeof exchange === 'object')))).slice(-maxEntries).map(entry => redact(entry, '', false)) : [];

function bounded(value, depth = 0) {
  if (depth > 12) return '[truncated]';
  if (typeof value === 'string') return value.length > 12000 ? value.slice(0,12000) + '… [truncated]' : value;
  if (Array.isArray(value)) return value.slice(-100).map(item => bounded(item, depth + 1));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).slice(0,100).map(([key,item]) => [key,bounded(item,depth + 1)]));
  return value;
}
const sizeOf = value => JSON.stringify(value)?.length || 0;
const truncation = '[truncated: trace size limit]';

// Keep structured values so sensitive keys remain redactable after compaction.
function fitValue(value, budget) {
  if (sizeOf(value) <= budget) return value;
  if (budget < 64 && typeof value !== 'string') return '[truncated]';
  if (typeof value === 'string') {
    const suffix = budget >= 64 ? '… ' + truncation : '…';
    let low = 0, high = value.length;
    while (low < high) {
      const middle = Math.ceil((low + high) / 2);
      if (sizeOf(value.slice(0,middle) + suffix) <= budget) low = middle;
      else high = middle - 1;
    }
    return value.slice(0,low) + suffix;
  }
  if (Array.isArray(value)) {
    const result = [];
    let remaining = budget - sizeOf(truncation) - 4;
    for (const item of value) {
      if (remaining < 16) break;
      const fitted = fitValue(item,remaining - 1);
      result.push(fitted);
      remaining -= sizeOf(fitted) + 1;
    }
    return [...result,truncation];
  }
  if (value && typeof value === 'object') {
    // Small protocol fields survive ahead of unusually large payload values.
    const entries = Object.entries(value).filter(([,item]) => item !== undefined)
      .sort((a,b) => sizeOf(a[1]) - sizeOf(b[1]));
    const kept = [];
    let remaining = budget - 32;
    const reserve = Math.min(1024,Math.floor(remaining / (entries.length + 1)));
    for (let index = 0; index < entries.length; index++) {
      const [key,item] = entries[index], overhead = sizeOf(key) + 2;
      const available = remaining - overhead - reserve * (entries.length - index - 1);
      if (available < 16) continue;
      const fitted = fitValue(item,available);
      kept.push([key,fitted]);
      remaining -= overhead + sizeOf(fitted);
    }
    kept.push(['_traceTruncated',true]);
    return Object.fromEntries(kept);
  }
  return value;
}
function dropOldestExchange(entry) {
  // Prefer older completed attempts, retaining the newest exchange and pending
  // correlations where possible. Evicted replies must never recreate entries.
  let index = entry.exchanges.slice(0,-1).findIndex(exchange => exchange.outcome !== 'pending');
  if (index < 0) index = 0;
  entry.exchanges.splice(index,1);
  entry.droppedExchanges = (Number.isSafeInteger(entry.droppedExchanges) ? entry.droppedExchanges : 0) + 1;
}
function limitEntry(entry) {
  let result = bounded(redact(entry, '', true));
  if (result.type !== 'flow') return fitValue(result,maxEntryChars);
  while (result.exchanges.length > maxExchanges) dropOldestExchange(result);
  if (sizeOf(result) <= maxEntryChars) return result;

  // Trim large response bodies before touching any retained request details.
  // Preserve HTTP status/headers/timing, and useful small fields such as error.
  const responses = result.exchanges.flatMap(exchange => [exchange.browser?.response,exchange.provider?.response])
    .filter(response => response && Object.hasOwn(response,'body') && sizeOf(response.body) > 2048)
    .sort((a,b) => sizeOf(b.body) - sizeOf(a.body));
  for (const response of responses) {
    if (sizeOf(result) <= maxEntryChars) break;
    response.body = fitValue(response.body,2048);
    response.bodyTruncated = true;
  }
  while (sizeOf(result) > maxEntryChars && result.exchanges.length > 1) dropOldestExchange(result);

  // A single pathological request/context still needs a hard bound. Compact
  // individual structured values rather than replacing entire request objects.
  if (sizeOf(result) > maxEntryChars) {
    const {exchanges,frontChannel,...metadata} = result;
    result = fitValue(metadata,4000);
    if (frontChannel) result.frontChannel = fitValue(frontChannel,8000);
    const remaining = maxEntryChars - sizeOf({...result,exchanges:[]}) - 32;
    result.exchanges = exchanges.length ? [fitValue(exchanges[0],remaining)] : [];
  }
  return result;
}
function persist() {
  trace = trace.slice(-maxEntries).map(limitEntry);
  // Transient values can be revealed in this page's memory, never restored
  // from a trace persisted while the reveal control happened to be enabled.
  let stored = JSON.stringify(redact(trace, '', false));
  while (trace.length && new TextEncoder().encode(stored).byteLength > maxSessionBytes) {
    trace.shift();
    stored = JSON.stringify(redact(trace, '', false));
  }
  try { sessionStorage.setItem(storageKey, stored); } catch { /* Storage may be disabled or full. */ }
}
function changed() { persist(); renderTrace(); }
function createFlow(id, flow, endpoint = '') {
  const entry = {type:'flow',id,flow,endpoint,at:new Date().toISOString(),exchanges:[]};
  trace.push(entry);
  return entry;
}
function findFlow(id) { return trace.find(entry => entry.type === 'flow' && entry.id === id); }

export function beginAuthorizationTrace(flow, endpoint, request, options = {}) {
  const id = crypto.randomUUID();
  const entry = createFlow(id, flow, endpoint);
  entry.protocol = options.protocol;
  entry.pkce = options.pkce;
  entry.frontChannel = {request};
  changed();
  return id;
}
export function recordAuthorizationCallback(id, flow, callback) {
  const entry = findFlow(id) || createFlow(crypto.randomUUID(), flow);
  entry.frontChannel = {...entry.frontChannel, callback};
  changed();
  return entry.id;
}
export function beginExchangeTrace({id,flow,endpoint,url,body,parentId,protocol,pkce,operation}) {
  const entry = findFlow(parentId) || createFlow(id,flow,endpoint);
  if (flow === 'authcode') { entry.protocol = protocol; entry.pkce = pkce; }
  entry.exchanges.push({id,operation,grantType:body?.params?.grant_type,at:new Date().toISOString(),outcome:'pending',browser:{request:{method:'POST',url,body}},provider:null});
  changed();
  return entry.id;
}
export function finishExchangeTrace(id, {status,body,provider,durationMs,error}) {
  const entry = trace.find(item => item.type === 'flow' && item.exchanges?.some(exchange => exchange.id === id));
  if (!entry) return; // Clear trace, eviction or a reload must not resurrect a request.
  const exchange = entry.exchanges.find(item => item.id === id);
  exchange.browser.durationMs = durationMs;
  exchange.browser.response = status ? {status} : null;
  exchange.provider = provider || null;
  exchange.outcome = error ? 'relay_error' : provider?.outcome || 'unobserved';
  if (error) exchange.browser.error = error;
  // IdP response detail comes from the backend's sanitized observation. Keep
  // the browser result here only when that hop was not observed/not dispatched.
  if (exchange.browser.response && !provider?.response) exchange.browser.response.body = body;
  if (provider?.request?.url && exchange.operation !== 'api') entry.endpoint = provider.request.url;
  changed();
}

function pre(value) { return '<pre>' + esc(JSON.stringify(redact(value), null, 2)) + '</pre>'; }
function ms(value) { return Number.isFinite(value) ? (value < 1 ? '<1 ms' : Math.round(value) + ' ms') : ''; }
function host(url) { try { return new URL(url).host; } catch { return 'Provider not set'; } }
function outcome(exchange) {
  if (!exchange) return '';
  const provider = exchange.provider;
  if (exchange.operation === 'device_poll') {
    const error = provider?.response?.body?.error;
    if (error === 'authorization_pending') return 'Authorization pending';
    if (error === 'slow_down') return 'Polling slowed';
  }
  if (exchange.outcome === 'success') return 'HTTP ' + (provider.response?.status ?? '?');
  if (exchange.outcome === 'http_error') return (exchange.operation === 'api' ? 'API HTTP ' : 'IdP HTTP ') + (provider.response?.status ?? '?');
  const target = exchange.operation === 'api' ? 'API' : 'IdP';
  return {pending:'In progress',not_sent:target + ' not contacted',network_error:target + ' connection failed',invalid_response:'Unreadable ' + target + ' response',relay_error:'Relay connection failed',unobserved:target + ' trace unavailable'}[exchange.outcome] || 'Trace unavailable';
}
function groupOutcome(entry, latest) {
  if (latest) return outcome(latest);
  const callback = entry.frontChannel?.callback;
  if (callback) return !callback.stateValid ? 'Callback rejected' : callback.parameters?.error ? 'Authorization denied' : 'Callback received';
  return 'Waiting for callback';
}
export function renderTrace() {
  const root = $('#trace');
  const open = new Set([...root.querySelectorAll('details[data-trace-key][open]')].map(el => el.getAttribute('data-trace-key')));
  function details(key, label, content, className='trace-detail') {
    return '<details class="' + className + '" data-trace-key="' + esc(key) + '" ' + (open.has(key) ? 'open' : '') + '><summary>' + label + '</summary>' + content + '</details>';
  }
  function renderExchange(exchange, key, numbered) {
    const provider = exchange.provider;
    const target = exchange.operation === 'api' ? 'API' : 'IdP';
    let primary;
    if (provider?.request) {
      const request = provider.request;
      primary = '<section class="trace-hop"><div class="trace-hop-heading"><strong>Local relay → ' + target + '</strong><span>' + esc(ms(provider.durationMs)) + '</span></div>' +
        '<p class="trace-endpoint">' + esc(request.method + ' ' + request.url) + '</p>' +
        '<p class="hint">' + (target === 'API' ? 'Authorization: Bearer access token' : 'Client authentication: ' + esc({basic:'HTTP Basic',body:'Request body',none:'None (public client)'}[provider.authentication] || 'Unspecified')) + '</p>' +
        details(key + ':provider-request','Request',pre(request)) +
        (provider.response ? details(key + ':provider-response','Response · HTTP ' + esc(provider.response.status),pre(provider.response)) : '') +
        (provider.error ? '<p class="trace-note">' + esc(provider.error.message) + '</p>' : '') + '</section>';
    } else {
      primary = '<p class="trace-note">' + esc(exchange.outcome === 'not_sent' ? 'Local validation or storage stopped this request. No ' + target + ' request was sent.' : exchange.outcome === 'pending' ? 'Waiting for the local relay and ' + target + ' observations.' : exchange.outcome === 'relay_error' ? 'The browser could not obtain a relay response. Whether an ' + target + ' request was sent is unknown.' : 'This relay response did not include an ' + target + ' observation. Only the browser hop is available.') + '</p>';
    }
    const browser = details(key + ':browser','Browser → Local relay <span class="hint">' + esc(ms(exchange.browser?.durationMs)) + '</span>',pre(exchange.browser));
    const content = primary + '<div class="trace-browser"' + ($('#showBrowserRelay').checked ? '' : ' hidden') + '>' + browser + '</div>';
    return numbered ? details(key,(exchange.operation === 'api' ? 'API GET ' : exchange.operation === 'device_authorization' ? 'Request device code ' : exchange.operation === 'device_poll' ? 'Token poll ' : exchange.grantType === 'refresh_token' ? 'Refresh access token ' : 'Token exchange ') + numbered + ' · ' + esc(outcome(exchange)),content,'trace-attempt') : content;
  }
  function renderFlow(entry) {
    const exchanges = Array.isArray(entry.exchanges) ? entry.exchanges : [];
    const latest = exchanges.at(-1);
    const label = (flowLabels[entry.flow] || 'Token exchange') + (entry.flow === 'authcode' ? ' · ' + (entry.protocol === 'oauth' ? 'OAuth' : 'OIDC') + ' · PKCE ' + (entry.pkce === false ? 'off' : 'S256') : '');
    const timing = ms(latest?.browser?.durationMs);
    const at = new Date(entry.at);
    const time = Number.isNaN(at.getTime()) ? '' : at.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'});
    const summary = '<span class="trace-flow-label"><span class="trace-time">' + esc(time) + '</span> ' + esc(label) + '<span class="trace-host">' + esc(host(entry.endpoint)) + '</span></span><span class="trace-flow-status">' + esc(groupOutcome(entry,latest)) + (timing ? ' · ' + esc(timing) : '') + '</span>';
    let content = entry.droppedExchanges ? '<p class="trace-note">' + esc(entry.droppedExchanges) + (entry.droppedExchanges === 1 ? ' older exchange was' : ' older exchanges were') + ' removed to keep this flow within retention limits.</p>' : '';
    if (entry.frontChannel) content += details(entry.id + ':front','Authorization redirect & callback',pre(entry.frontChannel));
    content += exchanges.map((exchange,index) => renderExchange(exchange,entry.id + ':' + exchange.id,exchanges.length > 1 ? index + 1 : 0)).join('');
    return details(entry.id,summary,'<div class="trace-flow-body">' + content + '</div>','trace-entry trace-flow');
  }
  const flows = trace.filter(entry => entry.type === 'flow');
  const events = trace.filter(entry => entry.type !== 'flow');
  const parts = [];
  if (flows.length) parts.push(flows.map(renderFlow).join(''));
  if (events.length) parts.push(details('context','Setup & navigation · ' + events.length + (events.length === 1 ? ' event' : ' events'),events.map((entry,index) => details('event:' + index,esc(String(entry.at || '').slice(11,19) + ' · ' + (entry.kind || 'Event')),pre(entry.data),'trace-entry')).join(''),'trace-context'));
  $('#traceSummary').textContent = flows.length ? flows.length + (flows.length === 1 ? ' flow' : ' flows') : events.length ? events.length + (events.length === 1 ? ' event' : ' events') : 'No requests yet';
  root.innerHTML = parts.join('') || '<p class="empty">No requests yet.</p>';
}
export function addTrace(kind, data) {
  trace.push({at:new Date().toISOString(),kind,data});
  changed();
}
export function copyTrace() {
  return navigator.clipboard.writeText(JSON.stringify(redact(trace),null,2));
}
export function clearTrace() {
  trace = [];
  sessionStorage.removeItem(storageKey);
  renderTrace();
}

// Upgrade/redact legacy session entries before rendering or saving any new work.
persist();
