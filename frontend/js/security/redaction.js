import {$} from '../dom.js';

const sensitive = /secret|token|authorization|verifier|code|nonce|assertion|password|private.?key/i;
const permanent = /secret|authorization|password|private.?key/i;

const publicTokenTypes=new Set([
  'jwt','urn:oci:token-type:oci-upst','urn:oci:token-type:oci-rpst',
  'urn:ietf:params:oauth:token-type:id-jag',
  ...['access_token','id_token','jwt','refresh_token','saml1','saml2'].map(name=>'urn:ietf:params:oauth:token-type:'+name),
]);
const publicTokenType=(key,value)=>['requested_token_type','subject_token_type'].includes(key.toLowerCase())&&typeof value==='string'&&publicTokenTypes.has(value);

export function redact(value, key = '', reveal = $('#showSecrets').checked) {
  const endpoint = /Endpoint$/i.test(key);
  if (!endpoint && (permanent.test(key) || (!reveal && sensitive.test(key) && !publicTokenType(key,value)))) {
    if (value === 'Basic [redacted]') return value;
    return value === '' || value == null ? value : '[redacted]';
  }
  if (Array.isArray(value)) return value.map(item => redact(item, '', reveal));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k,v]) => [k,redact(v,k,reveal)]));
  if ((['url','location'].includes(key.toLowerCase()) || endpoint) && typeof value === 'string') {
    try {
      const url = new URL(value, location.origin);
      if (url.username) url.username = '[redacted]';
      if (url.password) url.password = '[redacted]';
      for (const k of [...url.searchParams.keys()]) {
        if (permanent.test(k) || (!reveal && sensitive.test(k) && !publicTokenType(k,url.searchParams.get(k)))) url.searchParams.set(k, '[redacted]');
      }
      return value.startsWith('/') ? url.pathname + url.search : url.href;
    } catch {}
  }
  return value;
}
