# OAuth Playground contributor guide

## Project shape

This is a local, loopback-only OAuth test utility. It has no build step:

- `server.py` is the startup entry point; `backend/http/` handles HTTP and lists every public asset explicitly.
- `backend/oauth/` owns discovery, token request construction and client authentication.
- `backend/connections/` owns the existing encrypted profile schema, storage and profile service.
- `backend/shared/` owns token transport, per-request IdP trace sanitization, URL validation, timestamps and storage errors.
- `frontend/index.html` is the existing UI shell; `frontend/styles/app.css` styles the three-area workspace.
- `frontend/js/main.js` starts the app; `app.js` wires controls to workspace, connection, flow, authorization, token and trace modules. `workspace.js` renders workspace navigation; `playground/flows.js` owns flow/workspace selection.
- `requirements.txt` pins `agentconfigsafe[oci]` for encrypted profile storage.
- `ARCHITECTURE.md` distinguishes this extraction from later UI, provider adapter and data-model work.

Run it with the virtual environment that contains the pinned dependency:

```sh
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python server.py
```

## Supported flows

| Flow key | UI flow | Expected response cards |
| --- | --- | --- |
| `authcode` | Authorization Code: OAuth/OIDC, PKCE on/off | OIDC: ID token and Access token; OAuth: Access token only |
| `device` | Device Authorization (RFC 8628) | Access token; ID token when returned; optional refresh-token card |
| `twoleg` | Client Credentials | Access token only |
| `idjag` | ID token → ID-JAG token (RFC 8693) | ID-JAG token only; it is returned in `access_token` |
| `jagaccess` | ID-JAG token → Access token (JWT bearer) | Access token only |

## Browser-state requirements

- Main navigation has Playground, Token Exchanges and Provider Configuration. Provider Configuration is a non-operational placeholder; do not imply provider management exists.
- Bind flow navigation only through `[data-flow]`, and workspace navigation through `[data-workspace]`. Never bind all `nav button` elements as flows.
- Keep the five live flow keys. Authorization Code defaults to OIDC with S256 PKCE; protocol and PKCE are independent from client authentication. Accept legacy `oidc`/`threeleg` pending callbacks by restoring them into `authcode`. Workspace changes preserve each area's last selected flow, DOM inputs, shared connection and flow-specific results.
- Device Authorization uses an optional shared deviceAuthorizationEndpoint from discovery or manual entry, saved only in the encrypted connection blob. Allow this optional endpoint to be edited in discovery mode without invalidating the loaded metadata snapshot for the authorization/token endpoints; manual changes to those core endpoints must still invalidate discovery. It needs no authorization endpoint, redirect URI or PKCE. Endpoint changes from discovery require review; an edited device endpoint must never receive a saved secret without explicit reentry.
- Device sessions snapshot the initiating connection and scopes in page memory. Keep request-code and poll exchanges in one trace group. Wait the supplied interval (default 5 seconds), add 5 seconds permanently on slow_down, and back off on connection failures. Stop on denial, expiry, other OAuth errors or user cancellation. Prevent overlap and ignore late responses from stopped/replaced sessions.
- Additional device authorization parameters are optional per-flow experiment inputs, empty by default. Parse key=value lines into structured deviceParameters; validate again in Python. Apply only to the initial device endpoint POST, never polling/refresh or saved profiles. Block scope/client authentication/grant/code overrides, reject duplicate/malformed lines, and capture extras in the existing sanitized trace.
- Device/user codes never enter profiles or persisted trace history unredacted. Display the user code, not the device code; validate verification links as HTTPS before presenting them. Tab/profile changes preserve the session without retargeting it; page reload stops it.
- Authorization callbacks must select the originating flow and its workspace. Provider Configuration hides protocol controls/results/trace without deleting them; late responses remain associated with their originating flow.
- The shared connection editor may be collapsed. Closing it preserves edits without saving; connection validation errors open it so their message is visible.
- Token results appear after the request form. The collapsible bottom trace groups each exchange's browser and actual IdP hops. Derive the IdP observation in Python from the request actually dispatched; never reconstruct it in JavaScript.
- Keep execution IDs stable per exchange and correlate replies before accepting their metadata/results. Authorization redirect, callback and code-exchange retries share a parent trace ID stored with pending authorization state.
- Show browser ↔ relay details is unchecked by default and controls visibility only. Always capture/persist/copy both hops under existing redaction rules; keep Reveal tokens & codes independent. Preserve browser expansion state while hiding/showing details.
- Preserve expanded trace details on updates. Keep setup/navigation events and the flow guide collapsed; distinguish IdP rejection, network failure, local non-dispatch and unknown dispatch after browser connection loss.
- Trace metadata uses an opt-in version-1 envelope separate from provider JSON. Callers without the trace header retain the existing API response shape.
- Clear trace or retention eviction during an in-flight request must not resurrect that entry at completion.

- Playground has one shared connection. Token Exchanges has independent source and target selections/drafts using the same saved-profile collection and a context-labelled editor. ID-JAG issuance uses source; redemption uses target. Preserve all three drafts across navigation; never transfer credentials during token handoff. Audience is required for ID-JAG issuance and distinct from resource. Suggest the target issuer without overwriting manual audience edits. Handoff is an explicit user action and never dispatches a request. Playground ID-token handoff uses the issuing-result connection snapshot, confirms replacement of different populated Source settings, preserves Target, and cancels without changing inputs/navigation. Get ID token via Playground copies Source into the Playground draft only after confirming replacement of different populated settings, prepares OIDC without starting sign-in, and preserves Target and exchange inputs. Retain the Source draft’s actual loaded-metadata state so changed metadata URLs still require discovery. Pasted-token decode controls are local text previews and must not change encoded inputs or persist decoded claims.
- The connection editor supplies provider and client settings; scopes, nonce, prompt, extra parameters and pasted tokens stay flow-specific.
- Authorization options (protocol, PKCE, scopes, nonce, prompt and extras) are experiment inputs, never saved profile fields. Snapshot them for callbacks and responses. PKCE off omits challenge/method/verifier; state validation remains mandatory.
- Discovery is the default connection mode; manual endpoint entry remains available as an advanced mode.
- Loading a saved profile uses its saved endpoint snapshot and must never automatically refresh discovery.
- Changed metadata endpoints/issuer require explicit review and acceptance. Changing the metadata URL requires successfully loading it before saving or executing a flow.
- In-flight discovery must not overwrite a different connection selected while the request was pending.

- Token responses are scoped to a flow key in `tokenResultsByFlow`; never reuse a token from another tab.
- Switching tabs must immediately re-render the response panel for the selected flow. Hide it when that flow has no result.
- An exchange records the flow that initiated it before the network request, so changing tabs during an in-flight request cannot misfile its response.
- The latest Authorization Code result's protocol snapshot controls its cards: OIDC keeps both; OAuth hides the ID-token card. Changing controls must not relabel an earlier result. Device Authorization shows an ID-token card only when the current response contains one. Every other flow hides the ID-token card. The `idjag` flow relabels the `access_token` card to **ID-JAG token**.
- A returned refresh token adds a masked card and manual refresh action. Bind refresh to the issuing connection snapshot, never current editor values. Keep refresh tokens/credentials in page memory only, outside profiles and browser persistence.
- Refresh uses the standard refresh_token grant with the original client authentication and no authorization code or PKCE verifier. Rotate on replacement; retain the old refresh token when omitted. Do not carry an absent ID token forward as newly issued.
- Refresh failures preserve prior tokens; invalid_grant or a malformed successful response requires new authorization. Suppress concurrent refresh clicks; clear/new results must not be overwritten by a late refresh. Append refresh attempts to the originating trace group.
- Test an API is a collapsed GET-only section below token results, available only for bearer access tokens, never ID tokens or intermediate ID-JAG tokens. Use the active flow's latest access token at dispatch, including after refresh.
- API URL, response and expansion state are scoped to each flow in page memory. Clear tokens also clears that flow's API test; a late API response must not revive it. API responses never overwrite token responses.
- The /api/test-api relay requires HTTPS and sends only a Bearer header plus normal Accept headers; it never loads saved credentials or follows redirects. Bound response reads and sanitize token echoes, sensitive query values and private headers. Record the actual API hop in the originating trace group, labelled API rather than IdP.
- Token display/copy controls operate on the active flow's latest result. JWT decoding is local only and does not verify a signature.
- Trace persistence is redacted regardless of the reveal control, including legacy sessions loaded from storage. Retain at most 100 flow/event entries, 20 exchanges per authorization attempt and 512 KiB of serialized history; trim large response bodies first, then evict older completed exchanges where possible. Preserve newest exchange correlations and normal request details; bound individual structured values only for exceptionally large remaining requests/context. Keep each group within 64,000 serialized characters and show an exchange-eviction notice. Never replace every request payload because the group exceeds its budget.
- The explicit reveal control may show browser-side transient values and returned OAuth token fields in page memory only. Client secrets, private keys and real Authorization headers always stay masked. Backend IdP request secrets/assertions and other sanitized provider detail are never restored from raw payloads.
- Trace redaction matches on key name (`secret`, `token`, `authorization`, `verifier`, `code`, `nonce`). Keys ending in `Endpoint` (e.g. `tokenEndpoint`, `authorizationEndpoint`) are configuration URLs, not secret values, and must stay visible in the trace even though their names contain a matched substring.

## Profile-storage requirements

- `profiles.json` stores metadata only: profile ID, display name, and update timestamp.
- The saved connection fields—connection mode, metadata URL, issuer, discovery timestamp, authorization endpoint, device authorization endpoint, token endpoint, client ID, client secret, client authentication method, and redirect URI—are an OCI KMS-encrypted JSON blob in `appconfig` under `oauth-profile:<profile-id>`.
- Never return a client secret from the profiles API. A blank secret in the edit form means retain the saved secret.
- AgentSafe configuration is project-local at `.agentsafe/config` and requires `profile`, `crypto_endpoint`, and `key_id`. Do not add a `compartment` or application-name requirement; the pinned AgentSafe CLI does not support them.
- If configured AgentSafe has no `appconfig`, `ProfileStore.safe()` must create a secure empty store before reads. Do not treat an absent store as uninitialized.
- Preserve the legacy migration guarantee: encrypt every legacy profile configuration successfully before removing its plaintext fields from `profiles.json`.
- When AgentSafe itself is unconfigured or unavailable, unsaved one-time flows remain usable; saved-profile endpoints return their clear failure response and must not fall back to plaintext storage.

## Safety and implementation rules

- Keep the server bound to `127.0.0.1` and require `https://` token endpoints. Token redirects must be reported as responses rather than silently followed.
- The HTTP server serves only the app shell (`/`, `/index.html`), individually named public CSS/JavaScript assets in `backend/http/routes.py`, and the defined `/api/*` routes. Every new public module must be added to that allowlist. Never let static-file serving fall through to other project files (`server.py`, `profiles.json`, `appconfig`, `.agentsafe/`, `requirements.txt`, `venv/`, docs) — those must 404.
- Use test credentials only. Do not log decrypted values or tokens.
- Preserve callback state validation and the rule that an authorization error is never exchangeable.
- Keep response error bodies visible only in the response panel/trace, subject to existing redaction behavior.

## Verification

Run the isolated regression checks (synthetic provider responses and an in-memory profile store; no OCI credentials):

    .venv-oauthplayground/bin/python -m unittest discover -s tests -v
    node tests/test_frontend.cjs

Use the configured virtual environment if it has a different name. Frontend tests load the actual ES module graph in isolated Node VMs; they do not concatenate or rewrite browser source. Node is relaunched with its VM-module flag by the test runner (verified on Node 24). After frontend edits, the frontend regression suite checks module parsing/imports. Also check the browser entry point:

```sh
node --input-type=module --check < frontend/js/main.js
```

After server edits, run:

```sh
.venv-oauthplayground/bin/python -m py_compile server.py
.venv-oauthplayground/bin/python -m compileall -q backend
```

After server edits, also confirm the static-file allowlist holds — each of these must print `404`:

```sh
for f in server.py profiles.json appconfig .agentsafe/config requirements.txt; do
  curl -s -o /dev/null -w "%{http_code} $f\n" "http://127.0.0.1:5177/$f"
done
```

For AgentSafe bootstrap changes, verify a missing store is created in a disposable directory and has `0600` permissions. `tests/test_storage.py` exercises this with the real AgentSafe file bootstrap and synthetic settings, without KMS access.
