// Preserve the existing local JSON request format and response handling.
export function postJson(path, body) {
  return fetch(path, {method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify(body)});
}
