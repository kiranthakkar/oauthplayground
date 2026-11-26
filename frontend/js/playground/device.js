// RFC 8628 polling, isolated from navigation and persisted profiles.
import {$, setStatus} from '../dom.js';
import {state} from '../state.js';
import {connectionError, reportError} from '../connections.js';
import {fields} from './flows.js';
import {requestToken} from './requests.js';
import {showTokenResult, clearTokenResult} from '../components/tokens.js';

export let deviceSession = null;
const deviceGrant = 'urn:ietf:params:oauth:grant-type:device_code';
function live(session) { return deviceSession === session && session.active; }
function clearTimers(session) { clearTimeout(session.timer); clearTimeout(session.expiryTimer); }
function finish(session, message, response) {
  if (!live(session)) return;
  clearTimers(session);
  session.active = false;
  session.message = message;
  session.deviceCode = null;
  session.config = null;
  if (response) showTokenResult(response.status,response.body,'device',response.context);
  renderDeviceAuthorization();
  if (state.flow === 'device' && state.workspace === 'playground') setStatus(message === 'Device authorization complete.' ? 'Device authorized' : 'Device flow stopped');
}
export function stopDeviceAuthorization() {
  if (deviceSession?.active) finish(deviceSession,'Polling stopped. Request a new device code to restart.');
}
export function clearDeviceAuthorization() {
  stopDeviceAuthorization();
  deviceSession = null;
  renderDeviceAuthorization();
}
function verificationUrl(value) {
  if (typeof value !== 'string' || /[\s\x00-\x1f\x7f]/.test(value)) throw Error('The provider returned an invalid verification URL.');
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw Error('The provider returned an invalid verification URL.');
  return url.href;
}
function expireAtDeadline(session) {
  if (!live(session)) return;
  const remaining = session.expiresAt - Date.now();
  if (remaining <= 0) return finish(session,'Device code expired. Request a new code.');
  session.expiryTimer = setTimeout(() => expireAtDeadline(session),Math.min(remaining,60000));
}
function schedulePoll(session) {
  if (!live(session)) return;
  if (Date.now() >= session.expiresAt) return finish(session,'Device code expired. Request a new code.');
  const delay = Math.min(Math.max(0,session.nextPollAt - Date.now()),60000);
  session.timer = setTimeout(() => {
    if (!live(session)) return;
    if (Date.now() < session.nextPollAt) return schedulePoll(session);
    return poll(session);
  },delay);
}
async function poll(session) {
  if (!live(session)) return;
  if (Date.now() >= session.expiresAt) return finish(session,'Device code expired. Request a new code.');
  session.message = 'Checking for approval…';
  renderDeviceAuthorization();
  const response = await requestToken(session.config,{grant_type:deviceGrant,device_code:session.deviceCode},'/api/token',{}, {publish:false,quiet:true,operation:'device_poll'});
  if (!live(session)) return;
  session.config.traceFlowId = response.traceFlowId;
  const body = response.body;
  if (response.ok && typeof body.access_token === 'string' && body.access_token) return finish(session,'Device authorization complete.',response);
  if (body.error === 'authorization_pending') {
    session.message = 'Waiting for you to approve access on the verification page.';
  } else if (body.error === 'slow_down') {
    session.interval += 5;
    session.message = 'Provider requested slower polling.';
  } else if (response.status === 0 || response.provider?.outcome === 'network_error') {
    session.interval *= 2;
    session.message = 'Connection failed or timed out. Polling will retry less frequently.';
  } else {
    const message = body.error === 'access_denied' ? 'Authorization was denied. Request a new code to try again.'
      : body.error === 'expired_token' ? 'Device code expired. Request a new code.'
      : 'Device authorization failed. See the response and trace.';
    if (response.ok) { response.status = 400; response.body = {error:'The device token response did not contain an access token.'}; }
    return finish(session,message,response);
  }
  session.nextPollAt = Date.now() + session.interval * 1000;
  renderDeviceAuthorization();
  schedulePoll(session);
}
export function renderDeviceAuthorization() {
  const session = deviceSession;
  $('#startDevice').disabled = Boolean(session?.active);
  $('#stopDevice').hidden = !session?.active;
  $('#deviceStatus').textContent = session?.message || 'Ready to request a device code.';
  const showInstructions = Boolean(session?.verificationUri);
  $('#deviceInstructions').hidden = !showInstructions;
  $('#deviceUserCode').textContent = session?.userCode || '';
  $('#copyDeviceUserCode').disabled = !session?.active || !session?.userCode;
  const base = $('#deviceVerificationUrl'), link = $('#deviceVerificationLink');
  base.textContent = session?.verificationUri || '';
  base.setAttribute('href',session?.verificationUri || '');
  link.setAttribute('href',session?.active ? session.verificationUriComplete || session.verificationUri || '' : '');
  base.hidden = !showInstructions;
  link.hidden = !session?.active || !showInstructions;
  $('#deviceTiming').textContent = session?.expiresAt
    ? 'Code expires at ' + new Date(session.expiresAt).toLocaleTimeString() + '. Minimum polling interval: ' + session.interval + ' seconds.'
    : '';
}
export function bindDeviceAuthorization() {
  $('#startDevice').onclick = startDeviceAuthorization;
  $('#stopDevice').onclick = stopDeviceAuthorization;
  $('#copyDeviceUserCode').onclick = () => {
    if (deviceSession?.active && deviceSession.userCode) return navigator.clipboard.writeText(deviceSession.userCode).then(() => setStatus('User code copied'));
  };
  renderDeviceAuthorization();
}
export async function startDeviceAuthorization() {
  if (state.flow !== 'device' || state.workspace !== 'playground' || deviceSession?.active) return;
  const config = fields();
  const error = connectionError() || (!config.deviceAuthorizationEndpoint ? 'A device authorization endpoint is required. Refresh discovery or enter it using Manual endpoints.' : '');
  if (error) return reportError(error);
  clearTokenResult();
  setStatus('Requesting device code');
  const session = {active:true,config:{...config},message:'Requesting a device code…'};
  deviceSession = session;
  renderDeviceAuthorization();
  const started = Date.now();
  const response = await requestToken(config,{},'/api/device-authorization',{}, {publish:false,quiet:true,operation:'device_authorization'});
  if (!live(session)) return;
  if (!response.ok) return finish(session,'Could not request a device code. See the response and trace.',response);
  try {
    const body = response.body;
    if (typeof body.device_code !== 'string' || !body.device_code || typeof body.user_code !== 'string' || !body.user_code
      || !Number.isSafeInteger(body.expires_in) || body.expires_in <= 0
      || (body.interval !== undefined && (!Number.isSafeInteger(body.interval) || body.interval <= 0))) {
      throw Error('The device response must contain device_code, user_code, verification_uri, positive expires_in and an optional positive interval.');
    }
    session.verificationUri = verificationUrl(body.verification_uri);
    if (body.verification_uri_complete !== undefined) session.verificationUriComplete = verificationUrl(body.verification_uri_complete);
    session.deviceCode = body.device_code;
    session.userCode = body.user_code;
    session.interval = body.interval ?? 5;
    session.expiresAt = started + body.expires_in * 1000;
    if (!Number.isSafeInteger(session.expiresAt) || !Number.isFinite(new Date(session.expiresAt).getTime())) throw Error('The device code expiry is invalid.');
    session.config.traceFlowId = response.traceFlowId;
    session.nextPollAt = Date.now() + session.interval * 1000;
    if (state.flow === 'device' && state.workspace === 'playground') setStatus('Waiting for device approval');
    session.message = 'Open the verification page and enter the user code. Polling will continue until approval or expiry.';
    renderDeviceAuthorization();
    expireAtDeadline(session);
    schedulePoll(session);
  } catch (error) {
    finish(session,'Invalid device authorization response. See the response and trace.',{status:400,body:{error:error.message},context:response.context});
  }
}
