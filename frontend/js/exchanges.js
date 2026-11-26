// Runtime exchange orchestration; independent of provider administration adapters.
import {$, setStatus} from './dom.js';
import {bindConnectionContexts, contextConnection, switchConnectionContext, connectionError, reportError, profiles, prepareSourceConnection, preparePlaygroundFromSource} from './connections.js';
import {fields, value, selectFlow} from './playground/flows.js';
import {renderAuthorizationOptions} from './playground/authorization-options.js';
import {requestToken} from './playground/requests.js';
import {tokenResultsByFlow, idTokenHandoffResult, tokenDisplay} from './components/tokens.js';

export function renderExchangeTokenInput(kind) {
  const id = kind === 'id' ? 'idjag' : 'jagaccess', key = kind === 'id' ? 'idToken' : 'idJagToken';
  const check = $(kind === 'id' ? '#decodeExchangeIdToken' : '#decodeExchangeIdJag');
  const preview = $(kind === 'id' ? '#exchangeIdTokenDecoded' : '#exchangeIdJagDecoded');
  preview.hidden = !check.checked;
  const token = $('#' + id + ' [data-key="' + key + '"]').value.trim();
  preview.textContent = check.checked ? (token ? tokenDisplay(token,'decoded') : 'Paste an encoded token to decode it locally.') : '';
}
export function getIdTokenViaPlayground() {
  if (!preparePlaygroundFromSource()) return;
  $('#authorizationProtocol').value = 'oidc';
  renderAuthorizationOptions(true);
  selectFlow('authcode');
  setStatus('Source connection ready in Playground. Review scopes, PKCE and client authentication, then start OIDC sign-in.');
}
export function usePlaygroundIdToken() {
  const result = idTokenHandoffResult();
  if (!result || !prepareSourceConnection(result.connection)) return;
  $('#idjag [data-key="idToken"]').value = result.body.id_token;
  renderExchangeTokenInput('id');
  selectFlow('idjag');
  setStatus('ID token and issuing connection copied to Source. Review audience, resource and scopes before sending.');
}
let suggestedAudience = '';
export function renderExchangeConnections() {
  const target = contextConnection('target'), input = $('#exchangeAudience');
  if (!input.value || input.value === suggestedAudience) {
    input.value = target.issuer || '';
    suggestedAudience = input.value;
  }
  $('#useTargetIssuer').disabled = !target.issuer;
  for (const [context,id] of [['source','idJagDestination'],['target','jagAccessDestination']]) {
    const config = contextConnection(context), profile = profiles.find(item => item.id === config.profileId);
    $('#' + id).textContent = 'Sending to ' + context + ': ' + (profile?.name || 'Unsaved connection') + ' · ' + (config.tokenEndpoint || 'Token endpoint not set');
  }
}
export function useIdJagInNextExchange() {
  const result = tokenResultsByFlow.idjag;
  if (!result || result.status < 200 || result.status >= 300 || result.body.error || result.refreshed ||
      typeof result.body.access_token !== 'string' || !result.body.access_token ||
      (result.body.issued_token_type && result.body.issued_token_type !== 'urn:ietf:params:oauth:token-type:id-jag')) return;
  $('#jagaccess [data-key="idJagToken"]').value = result.body.access_token;
  renderExchangeTokenInput('jag');
  selectFlow('jagaccess');
  setStatus('ID-JAG copied to the next exchange. Review target and scopes before sending.');
}
export function bindExchanges() {
  bindConnectionContexts(renderExchangeConnections);
  $('#getIdTokenViaPlayground').onclick = getIdTokenViaPlayground;
  for (const [kind,check,input] of [
    ['id','#decodeExchangeIdToken','#idjag [data-key="idToken"]'],
    ['jag','#decodeExchangeIdJag','#jagaccess [data-key="idJagToken"]'],
  ]) {
    $(check).onchange = () => renderExchangeTokenInput(kind);
    $(input).oninput = () => renderExchangeTokenInput(kind);
  }
  $('#exchangeAudience').oninput = () => { suggestedAudience = null; };
  $('#useTargetIssuer').onclick = () => {
    $('#exchangeAudience').value = contextConnection('target').issuer || '';
    suggestedAudience = $('#exchangeAudience').value;
  };
  $('#exchangeIdJag').onclick = () => {
    switchConnectionContext('source');
    const error = connectionError();
    if (error) return reportError(error);
    const idToken = value('idToken'), audience = $('#exchangeAudience').value.trim();
    if (!idToken) return reportError('An ID token is required.');
    if (!audience || /\s/.test(audience)) return reportError('Enter one audience identifying the target authorization server.');
    const config = fields();
    return requestToken(config,{},'/api/id-token-to-id-jag',{idToken,audience,scope:config.scopes,resource:value('resource')});
  };
  $('#exchangeJagAccess').onclick = () => {
    switchConnectionContext('target');
    const error = connectionError();
    if (error) return reportError(error);
    const idJagToken = value('idJagToken');
    if (!idJagToken) return reportError('An ID-JAG token is required.');
    const config = fields();
    return requestToken(config,{},'/api/id-jag-to-access-token',{idJagToken,scope:config.scopes});
  };
}
