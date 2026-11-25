import {$, esc} from '../dom.js';
import {readSession} from '../session.js';
import {redact} from '../security/redaction.js';

let trace = readSession('oauth-playground-trace', []);

export function renderTrace() {
  $('#traceSummary').textContent = trace.length ? trace.length + (trace.length === 1 ? ' event' : ' events') : 'No requests yet';
  $('#trace').innerHTML = trace.length ? trace.map((entry,index) => '<details class="trace-entry" ' + (index === trace.length - 1 ? 'open' : '') + '><summary>' + esc(entry.at.slice(11,19)) + ' · ' + esc(entry.kind) + '</summary><pre>' + esc(JSON.stringify(redact(entry.data), null, 2)) + '</pre></details>').join('') : '<p class="empty">No requests yet.</p>';
}
export function addTrace(kind, data) {
  trace.push({at: new Date().toISOString(), kind, data});
  try { sessionStorage.setItem('oauth-playground-trace', JSON.stringify(trace)); } catch {}
  renderTrace();
}

export function copyTrace() {
  return navigator.clipboard.writeText(JSON.stringify(redact(trace),null,2));
}

export function clearTrace() {
  trace = [];
  sessionStorage.removeItem('oauth-playground-trace');
  renderTrace();
}
