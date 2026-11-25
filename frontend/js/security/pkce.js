export function enc(bytes) { return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,''); }
export function random() { return enc(crypto.getRandomValues(new Uint8Array(32))); }
export async function challenge(verifier) { return enc(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))); }
