// Preserve the existing local JSON request format and response handling.
export function postJson(path, body, headers = {}) {
  return fetch(path, {method:'POST', headers:{'content-type':'application/json', ...headers}, body:JSON.stringify(body)});
}
