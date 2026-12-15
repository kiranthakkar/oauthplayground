// Shared DOM helpers; no screen-specific behavior.
export const $ = selector => document.querySelector(selector);
export const $$ = selector => [...document.querySelectorAll(selector)];
export function esc(value) { return String(value).replace(/[&<>"']/g, char => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[char])); }
export function statusTone(value) {
  if(typeof value==='number')return value>=200&&value<300?'success':value>=300&&value<400?'warning':'error';
  if(['success','complete','applied','matched'].includes(value))return 'success';
  if(['warning','unknown','unresolved','partial','stale','mismatch','unavailable'].includes(value))return 'warning';
  if(['error','failed','failure'].includes(value))return 'error';
  return 'neutral';
}
export function setTone(element,value) { element?.setAttribute('data-tone',statusTone(value)); }
export function setStatus(text,tone='neutral') { $('#status').textContent = text;setTone($('#status'),tone); }
