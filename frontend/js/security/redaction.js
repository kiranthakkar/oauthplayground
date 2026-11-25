import {$} from '../dom.js';

export function redact(value, key = '') {
  if ($('#showSecrets').checked) return value;
  if (/secret|token|authorization|verifier|code|nonce|assertion/i.test(key) && !/Endpoint$/i.test(key))
    return typeof value === 'string' && value ? '[redacted]' : value;
  if (Array.isArray(value)) return value.map(item => redact(item));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k,v]) => [k,redact(v,k)]));
  if (key === 'url' && typeof value === 'string') {
    try {
      const url = new URL(value, location.origin);
      for (const k of [...url.searchParams.keys()]) if (/secret|token|authorization|verifier|code|nonce|assertion/i.test(k)) url.searchParams.set(k, '[redacted]');
      return value.startsWith('/') ? url.pathname + url.search : url.href;
    } catch {}
  }
  return value;
}
