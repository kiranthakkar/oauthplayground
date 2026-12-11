import {renderJwtOauthDestination} from './jwt-oauth.js';
import {renderRpstDestination} from './rpst.js';
import {renderUpstDestination} from './upst.js';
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
  $(kind === 'id' ? '#clearExchangeIdToken' : '#clearExchangeIdJag').disabled = !token;
  preview.textContent = check.checked ? (token ? tokenDisplay(token,'decoded') : 'Paste an encoded token to decode it locally.') : '';
}
export function clearExchangeTokenInput(kind) {
  const selector = kind === 'id' ? '#idjag [data-key="idToken"]' : '#jagaccess [data-key="idJagToken"]';
  $(selector).value = '';
  $(kind === 'id' ? '#decodeExchangeIdToken' : '#decodeExchangeIdJag').checked = false;
  renderExchangeTokenInput(kind);
  setStatus(kind === 'id' ? 'ID token input cleared' : 'ID-JAG input cleared');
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
  renderUpstDestination();renderRpstDestination();renderJwtOauthDestination();
  const target = contextConnection('target'), input = $('#exchangeAudience');
  if (suggestedAudience !== null && (!input.value || input.value === suggestedAudience)) {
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
  setStatus('ID-JAG ready in the access-token exchange. Review target and scopes before sending.');
}
function exchangeInputError(kind,message,input){
  $(kind==='id'?'#idJagInputStatus':'#jagAccessInputStatus').textContent=message;
  setStatus('Check exchange inputs');
  $(input).focus();
}
export function bindExchanges() {
  bindConnectionContexts(renderExchangeConnections);
  $('#getIdTokenViaPlayground').onclick = getIdTokenViaPlayground;
  for (const [kind,check,input] of [
    ['id','#decodeExchangeIdToken','#idjag [data-key="idToken"]'],
    ['jag','#decodeExchangeIdJag','#jagaccess [data-key="idJagToken"]'],
  ]) {
    $(check).onchange = () => renderExchangeTokenInput(kind);
    $(input).oninput = () => {
      $(kind==='id'?'#idJagInputStatus':'#jagAccessInputStatus').textContent='';
      renderExchangeTokenInput(kind);
    };
    $(kind === 'id' ? '#clearExchangeIdToken' : '#clearExchangeIdJag').onclick = () => clearExchangeTokenInput(kind);
    renderExchangeTokenInput(kind);
  }
  $('#exchangeAudience').oninput = () => { suggestedAudience = null; $('#idJagInputStatus').textContent=''; };
  $('#useTargetIssuer').onclick = () => {
    $('#exchangeAudience').value = contextConnection('target').issuer || '';
    suggestedAudience = $('#exchangeAudience').value;
    $('#idJagInputStatus').textContent='';
  };
  $('#exchangeIdJag').onclick = () => {
    $('#idJagInputStatus').textContent='';
    switchConnectionContext('source');
    const error = connectionError();
    if (error) return reportError(error);
    const idToken = value('idToken'), audience = $('#exchangeAudience').value.trim();
    if (!idToken) return exchangeInputError('id','An ID token is required.','#idjag [data-key="idToken"]');
    if (audience && /\s/.test(audience)) return exchangeInputError('id','Enter one audience identifier, or leave it blank.','#exchangeAudience');
    const config = fields();
    return requestToken(config,{},'/api/id-token-to-id-jag',{idToken,...(audience?{audience}:{}),scope:config.scopes,resource:value('resource')});
  };
  $('#exchangeJagAccess').onclick = () => {
    $('#jagAccessInputStatus').textContent='';
    switchConnectionContext('target');
    const error = connectionError();
    if (error) return reportError(error);
    const idJagToken = value('idJagToken');
    if (!idJagToken) return exchangeInputError('jag','An ID-JAG token is required.','#jagaccess [data-key="idJagToken"]');
    const config = fields();
    return requestToken(config,{},'/api/id-jag-to-access-token',{idJagToken,scope:config.scopes});
  };
}
