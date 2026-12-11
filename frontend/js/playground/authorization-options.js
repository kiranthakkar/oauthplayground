// Authorization Code request options. Client authentication belongs to connections.
import {$} from '../dom.js';

const input = key => $('#authcode [data-key="' + key + '"]');
const text = key => input(key).value.trim();
const scopes = value => value.split(/\s+/).filter(Boolean);

export function authorizationProtocol() {
  return $('#authorizationProtocol').value === 'oauth' ? 'oauth' : 'oidc';
}
export function authorizationPkce() {
  return $('#authorizationPkce').value !== 'off';
}
export function authorizationOptions() {
  const protocol = authorizationProtocol();
  const requested = scopes(text('scopes'));
  if (protocol === 'oidc' && !requested.includes('openid')) requested.unshift('openid');
  return {
    protocol, pkce:authorizationPkce(), scopes:requested.join(' '),
    nonce:protocol === 'oidc' ? text('nonce') : '',
    prompt:protocol === 'oidc' ? text('prompt') : '', extra:text('extra'),
  };
}
export function renderAuthorizationWarning() {
  $('#publicClientPkceWarning').hidden = authorizationPkce() || $('[data-connection="clientAuth"]').value !== 'none';
}
export function renderAuthorizationOptions(adjustScopes = false) {
  const protocol = authorizationProtocol(), pkce = authorizationPkce();
  $('#authorizationError').hidden = true;
  $('#authorizationProtocol').value = protocol;
  $('#authorizationPkce').value = pkce ? 's256' : 'off';
  if (adjustScopes) {
    const requested = scopes(text('scopes')).filter(scope => scope !== 'openid');
    if (protocol === 'oidc') requested.unshift('openid');
    input('scopes').value = requested.join(' ');
  }
  renderAuthorizationWarning();
  $('#oidcOptions').hidden = protocol !== 'oidc';
  $('#authorizationScopesHint').textContent = protocol === 'oidc'
    ? 'The openid scope is included automatically. ID token and access token are expected.'
    : 'Enter your API scopes. Only an access-token card is shown; choose OIDC to request an ID token.';
  $('#authorizationPkceHint').textContent = pkce
    ? 'The authorization request carries an S256 challenge; the code exchange carries the verifier. Client authentication stays independent.'
    : 'No code challenge or verifier will be sent. Your provider may require PKCE.';
  $('#startAuthorization').textContent = protocol === 'oidc' ? 'Start OIDC sign-in →' : 'Start authorization →';
}
export function bindAuthorizationOptions(onChange) {
  $('#authorizationProtocol').onchange = () => { renderAuthorizationOptions(true); onChange(); };
  $('#authorizationPkce').onchange = () => { renderAuthorizationOptions(); onChange(); };
}
export function normalizePendingAuthorization(saved) {
  if (!saved || !['authcode','oidc','threeleg'].includes(saved.flow)) return null;
  const config = {...saved,flow:'authcode',
    protocol:saved.protocol === 'oauth' || saved.flow === 'threeleg' ? 'oauth' : 'oidc',
    pkce:typeof saved.pkce === 'boolean' ? saved.pkce : true};
  if(config.clientSecret){config.secretReentryRequired=true;delete config.clientSecret;}
  if (!config.pkce) delete config.verifier;
  return config;
}
export function restoreAuthorizationOptions(config) {
  $('#authorizationProtocol').value = config.protocol;
  $('#authorizationPkce').value = config.pkce ? 's256' : 'off';
  for (const key of ['scopes','nonce','prompt','extra']) input(key).value = config[key] || '';
  renderAuthorizationOptions();
}
