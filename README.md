# OAuth Playground

OAuth Playground is a loopback-only developer utility for exercising OAuth and OpenID Connect token flows against an authorization server. It serves one local HTML page and relays token requests; it is intended for test credentials only.

## Features

- One Authorization Code screen with OAuth 2.0/OpenID Connect and PKCE on/off options, state validation, and an OIDC nonce.
- RFC 8628 Device Authorization with verification instructions, timed polling, stop/restart and grouped traces.
- OAuth 2.0 Client Credentials (2-legged).
- RFC 8693 ID token → ID-JAG token exchange.
- JWT-bearer ID-JAG token → Access token exchange.
- Collapsible GET API testing with the latest bearer access token and grouped request/response traces.
- Manual access-token refresh with a masked refresh-token card, issuing-connection binding and refresh-token rotation.
- Per-flow token responses: switching tabs shows only that tab's most recent response.
- Local encoded-token copy and optional JWT payload/header decoding. Decoding does not verify signatures.
- Grouped execution traces with browser-to-relay and actual relay-to-IdP observations, redacted by default.
- Encrypted saved connection profiles using OCI KMS through AgentSafe.
- Capability-specific OCI Trust Configuration with transient admin-token handoffs and reviewed create/update/delete operations.

## Run locally

Python 3.11+ is required.

```sh
python3 -m venv venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python server.py
```

Open [http://localhost:5177](http://localhost:5177). For authorization-code flows, register that exact URL as a redirect URI with the test identity provider. The server listens only on `127.0.0.1`; token endpoints must use HTTPS.

## Code organization

The app uses separate backend and frontend modules without a framework or build step:

| Location | Responsibility |
| --- | --- |
| `server.py` | Start the loopback HTTP server; `PORT` still overrides port 5177. |
| `backend/http/` | Existing API routes, response serialization and explicit public-asset allowlist. |
| `backend/oauth/` | Provider discovery, grant/exchange request construction and client authentication. |
| `backend/connections/` | AgentSafe storage, existing profile schema, migration and profile lifecycle. |
| `backend/shared/` | HTTPS validation, timestamps, errors, provider token transport and sanitized IdP observations. |
| `frontend/index.html`, `frontend/styles/` | Existing page markup and styling. |
| `frontend/js/` | Native JavaScript modules for startup, connections, flows, callbacks, token results and traces. |
| `tests/` | Isolated HTTP/storage checks and a frontend harness that loads the real ES modules. |

For a file-by-file explanation, request walkthroughs and the cleanup audit, see [FILE_GUIDE.md](FILE_GUIDE.md).

Start the app with the same command above; do not open the HTML directly from disk. Only individually listed frontend assets are public. Add a new browser module to `backend/http/routes.py` when it needs to be served; backend modules, configuration, tests, docs and mockups remain inaccessible.

The profile file format and encrypted keys are unchanged. Provider adapters and new storage models remain later phases described in [ARCHITECTURE.md](ARCHITECTURE.md).

## Workspace navigation

- **Playground** contains Authorization Code, Device Authorization and Client Credentials. Authorization Code has OAuth/OIDC and PKCE controls; each grant keeps its own inputs/results.
- **Token Exchanges** contains ID token to ID-JAG and ID-JAG to access token. Select source and target connections independently; provider support and trust configuration are still required.
- **Trust Configuration** manages paired, Source-only and Target-only OCI IAM ID-JAG trusts through create/read → prepare → review → apply, with independent Source allow-lists and optional Target catalog browsing. Other provider adapters can be installed later.

Each protocol workspace remembers its last selected flow while the page is open. Switching areas preserves the Playground connection, independent source/target connection drafts, unsaved flow inputs and flow-specific results. Authorization callbacks reopen their originating grant flow.

The compact connection bar stays above the request form. **Edit connection** opens the shared editor; **Done** closes it without discarding edits or saving them. **New connection** resets the connection and opens the editor. Use **Save profile** to persist connection settings.

Results appear below the request form. **Clear tokens** removes the active flow's response, without clearing another flow's result or revoking tokens. Expand **Execution trace** at the bottom to inspect a compact row for each attempt. IdP details come first; browser relay details and setup/navigation events stay collapsed until needed.

## Configure a connection

Choose **Edit connection** in Playground, or **Edit source** / **Edit target** in Token Exchanges. Each opens the same editor for the indicated connection. A profile
represents one authorization server and one registered client.

1. Paste the full HTTPS OpenID configuration URL, for example
   https://issuer.example.com/.well-known/openid-configuration.
2. Click **Load configuration**. The issuer, authorization endpoint and token
   endpoint are displayed as read-only fields.
3. Enter your client ID, optional client secret, client authentication method and
   registered redirect URI.
4. Optionally name and save the profile, then choose a flow and its scopes.

Choose **Manual endpoints (Advanced)** for providers without discovery or for
custom endpoint testing. Token-only flows do not require an authorization
endpoint. Authorization endpoint and redirect URI are greyed out and disabled in
Client Credentials and both ID-JAG exchange screens; their values remain in the
connection and saved profile. The authorization-code screens enable them again.
Discovery-loaded endpoints stay read-only in every tab.
In Token Exchanges, select a source profile (the IdP issuing the ID-JAG) and a target profile (the authorization server redeeming it). Each side also supports an unsaved connection, and either step works independently. Both selectors use the same saved-profile collection; the profiles themselves have no permanent source/target role. Playground retains its own connection.

The first exchange accepts an optional **Audience — target authorization server**, distinct from the recommended **Resource** API URL. Blank audience is omitted; the provider enforces its own requirements. Audience is suggested from the target issuer when available, accepts configured identifiers such as URNs, and stays unchanged after manual edits, including an explicitly cleared value. **Use target issuer** explicitly replaces it with the target's current issuer. Audience, resource, scopes and pasted tokens are experiment inputs, not profile fields.

**Get ID token via Playground** on the first exchange prepares Authorization Code in OIDC mode using Source. It confirms replacement of different existing Playground connection settings, retains PKCE and other authorization options, and adds the openid scope. Target and exchange inputs stay unchanged. Review the prepared settings and start sign-in yourself; this action makes no request and saves no profile.

A successful Playground OIDC response (or Device Authorization response with an ID token) offers **Use for ID-JAG exchange** on the ID-token card. It carries the encoded ID token and its issuing connection snapshot into Source, including a saved-profile reference when applicable. Different existing Source settings or unsaved edits require confirmation before replacement; cancelling leaves everything unchanged. Target is preserved. This action prepares the form without sending a request or saving a profile.

Both pasted-token inputs offer a **Show decoded** checkbox and a **Clear** button. Clear removes only that input and its decoded preview; connection settings, scopes, other inputs, token results and traces remain intact. Decoding is local, never verifies the signature, and leaves the encoded input used for requests unchanged. The existing response-card decode controls remain available.

After a successful ID-JAG response, **Continue to ID-JAG → Access token** copies the latest ID-JAG into the redemption form and selects that step. It does not send a request or copy source credentials to the target. Review the target and its scopes, then execute the exchange. Connection drafts and tokens stay in page memory; reload clears these selections and drafts.

These screens implement the ID-token subset of the evolving [ID-JAG draft](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html), using RFC 8693 and the RFC 7523 JWT bearer grant. They do not establish provider trust or guarantee support; configure trust and client authentication in your providers first. OCI trust setup is available in Provider Configuration; other provider administration capabilities remain future work.

Profiles store the metadata URL, issuer, resolved endpoints, fetch timestamp,
client ID, client secret, client authentication method and redirect URI. Scopes,
nonce, prompt, extra authorization parameters and pasted tokens are not saved.
Loading a profile uses its saved endpoints without contacting the metadata URL.
Use **Refresh provider configuration** to fetch again; changed issuer/endpoints
must be reviewed and explicitly applied, then saved to persist.

Changing the metadata URL requires loading that URL before saving or running a
flow. Failed discovery preserves the previous endpoints. Unsaved connection
edits are used for token requests; when changing a saved connection's client ID
or token endpoint, re-enter its secret or explicitly save the edited connection
before reusing its stored secret. Saved secrets are never returned to the browser.

Discovery uses a local relay, requires HTTPS (including redirects), limits
responses to 1 MiB and does not depend on AgentSafe. It resolves connection
settings; it does not verify token signatures or validate the ID-token nonce.
An explicit metadata URL may have a different hostname from the returned issuer,
as in [Oracle IDCS metadata](https://docs.oracle.com/en/cloud/paas/identity-cloud/idcsa/op-well-known-openid-configuration-get.html).
Root-relative endpoint paths are resolved against the fetched document URL.

## Flows and response display

| Tab | Flow | Response shown |
| --- | --- | --- |
| Authorization Code — OIDC | PKCE on (S256) or off | ID token and Access token |
| Device Authorization | RFC 8628 | Access token, ID token when returned, optional refresh token |
| 2-legged | Client Credentials | Access token |
| Authorization Code — OAuth | PKCE on (S256) or off | Access token |
| ID token → ID-JAG token | RFC 8693 token exchange | ID-JAG token |
| ID-JAG token → Access token | JWT bearer grant | Access token |

Authorization Code defaults to **OpenID Connect** with **PKCE on (S256)**. Choose OAuth for API authorization without requesting an ID token. OIDC adds the `openid` scope and shows nonce/prompt settings. Custom scopes and additional authorization parameters are available in the same form.

PKCE and client authentication are separate: choose Basic, request body, or public client in **Edit connection**, according to your client registration. PKCE off sends neither a challenge nor a verifier; your provider may reject that combination. Protocol and PKCE choices stay with the pending authorization and its result even if controls change during a request. They are not saved in connection profiles. Device Authorization is available as a separate grant flow.

The ID-JAG token exchange receives its result in the OAuth `access_token` field, but the UI correctly labels that result **ID-JAG token**. Each tab retains its own latest exchange result; tokens are never displayed in another tab's response panel.

## Device Authorization

Select **Device Authorization** and configure the shared provider/client. Discovery loads `device_authorization_endpoint` when advertised; refresh an older saved snapshot explicitly to discover it and review changes. If it is absent, enter the provider's documented HTTPS device authorization endpoint directly in **Edit connection**, keeping discovery selected. This optional manual value does not invalidate loaded metadata for the other endpoints. When changing this destination for a saved confidential client, re-enter its secret and save the updated connection. Missing device metadata does not block other flows. Enable the device grant on the provider's client registration.

Enter scopes and select **Request device code**. Visit the displayed verification URL on another device/browser and enter the user code, or use **Open verification page** when the provider supplies a complete link. Confirm the code on the provider page matches. The playground does not automatically open links or approve consent. The device code itself is not displayed.

Expand **Additional device authorization parameters** for optional provider-specific fields. Enter one `key=value` per line; for OCI IAM Domains, enter:

```text
response_type=device_code
```

The section is empty by default. Extras are form-encoded only into the initial device-code request and captured as structured fields in its grouped trace. They do not enter token polling, refresh requests or saved profiles. Scope, client credentials, grants and polling fields are protected; duplicate names and malformed lines are rejected before dispatch. Sensitive extra values follow existing trace redaction rules.

Polling starts after the provider's interval (5 seconds when omitted). Pending responses continue polling; `slow_down` adds 5 seconds to subsequent intervals; connection failures double the interval. Denial, expiry and other errors stop polling. **Stop polling** cancels local polling; it does not revoke the provider's pending code. Restart explicitly with a new device code.

The initiating connection/scopes stay fixed even if you switch profiles or workspaces. Sessions/codes are in page memory only; reloading stops polling. Success publishes tokens only to the device flow and enables refresh/API testing when the returned token types permit them. An ID-token card appears only if returned.

Device requests and token polls share one trace group with actual IdP observations. Device/user codes and complete verification links stay redacted in persisted history; the existing bounded retention policy applies to long polling sessions. Client authentication follows the shared connection setting independently of this grant; no redirect URI or PKCE verifier is sent. The initial device request also includes the registered client ID in its form body, including when HTTP Basic is selected; it does not add a body client secret for Basic authentication. Token polling retains the selected authentication method.

## Refreshing access tokens

When the provider returns a refresh token, the response includes a **Refresh token** card. It is hidden until you select **Reveal refresh token**; **Copy encoded token** copies the original value. **Refresh access token** sends the standard refresh-token grant manually, using the original provider/client connection even if you change the connection editor. No automatic refresh or background retry runs.

A replacement refresh token becomes the token used for subsequent refreshes. If the provider omits a replacement, the existing one is retained. Each refresh appears in the originating execution trace. Failed refreshes preserve the previous tokens and show the error; `invalid_grant` or a successful response without an access token requires new authorization. A refreshed response without an ID token shows it as not returned, rather than reusing an earlier ID token.

Tokens and the issuing connection snapshot stay in page memory, outside saved profiles. **Clear tokens** or reloading removes the flow result and usable refresh credential. Clear tokens keeps trace history under its existing reveal/session rules; persisted traces stay redacted. Client Credentials normally does not issue refresh tokens; the card appears only if the provider actually returns one.

Refresh-token issuance is provider-specific. OCI IAM Domains, Okta and Microsoft Entra commonly use `offline_access` with the necessary application grants/policies and consent. Google uses the additional authorization parameter `access_type=offline`. Enter the scopes/parameters appropriate for your provider; the playground does not silently add them.

## Test an API

After receiving a bearer access token, expand **Test an API** below the token results. Enter an HTTPS API URL and select **Send GET request**. The local relay sends `Authorization: Bearer <latest access token>`, including a newly refreshed token when available. This does not use an ID token or an intermediate ID-JAG token, and no saved client secret is loaded or sent to the API.

API status, relay-to-API duration, selected response headers and JSON/plain-text body appear in their own response area. Errors such as 401/403 and redirects are shown as API responses; redirects are never followed. Bodies are read up to 64 KiB and sanitized using the existing bounded trace policy, including token echoes and sensitive fields. Headers such as Set-Cookie and Authorization are excluded.

The request and actual API response join the originating execution trace under **API GET**, without replacing token results. Each flow remembers its URL, expansion and response for this page. **Clear tokens** also clears its API test; switching to another flow or Provider Configuration preserves the other flows' state. URLs and API responses are not saved in connection profiles. Persisted trace data remains redacted.

## Encrypted profiles

Profiles are optional. Without AgentSafe, one-time unsaved flows still work, but saving, loading, and deleting profiles is unavailable.

Configure AgentSafe once from the project directory with an OCI Vault key your local OCI profile can use:

```sh
agentsafe init --profile DEFAULT \
  --crypto-endpoint <vault-crypto-url> \
  --key-id <key-ocid>
```

This writes the project-local KMS configuration to `.agentsafe/config`. The playground validates `profile`, `crypto_endpoint`, and `key_id`. When this configuration is valid and `appconfig` does not exist yet, the server automatically creates an empty encrypted-store file with owner-only permissions.

`profiles.json` contains only profile metadata (ID, name, and timestamp). The connection fields described above are stored together as an OCI KMS-encrypted blob in `appconfig`, keyed as `oauth-profile:<profile-id>`. Client secrets are never returned to the browser. Existing plaintext legacy profile data is migrated only after encryption succeeds.

## Security notes

- Use test credentials only.
- Keep the server loopback-only.
- The browser keeps pending PKCE state and request traces in session storage.
- Traces redact tokens, authorization codes, assertions, PKCE verifiers and nonces by default. **Reveal tokens & codes** can reveal browser-side transient values and returned OAuth token fields for the current page. Client secrets, private keys and real Authorization headers stay masked.
- Token responses are shown separately from traces so they can be copied or decoded locally.


## Grouped execution trace

Each token exchange has a unique execution ID connecting two observed hops:

1. **Local relay → IdP:** the method, endpoint, final form parameters and relevant headers from the Python request after client authentication was applied; provider response status, selected headers, sanitized body and hop duration.
2. **Browser → Local relay:** the JSON request, local response status and browser-observed round-trip duration. When no provider response exists, local error details appear here.

The **Show browser ↔ relay details** checkbox is unchecked by default and controls display only. Both hops remain captured and included in **Copy trace**, using the separate reveal/redaction settings. Selecting it shows the browser section within each exchange; hiding it preserves expanded details.

The flow summary shows its local timestamp, flow name, provider hostname, outcome and browser round-trip duration. Expanding it reveals the IdP hop; request, response and browser details have their own disclosure controls. Expanded detail stays open when another request completes. The optional flow guide and setup/navigation events are collapsed to avoid clutter.

Authorization redirects, callbacks and subsequent code exchanges stay under one sign-in attempt across the callback reload. Repeated code-exchange attempts are nested within that flow. A callback error or invalid state remains non-exchangeable. Other token requests each get their own flow row, including concurrent requests and requests completing after a workspace switch.

Outcomes distinguish an IdP HTTP rejection, a provider connection/timeout failure, an unreadable provider response, local validation/storage failure before dispatch, and a browser-to-relay failure. If the browser loses the relay connection, the UI does not claim whether the IdP received the request. A legacy relay without observations remains usable and is labeled **IdP trace unavailable**.

Token endpoints no longer silently follow redirects. The redirect status and sanitized Location header appear as the provider response, keeping additional requests and credential forwarding out of the exchange.

### Retention and reveal

Trace history stays in browser session storage, separate from profiles and token cards. It retains at most 100 flow/event entries, up to 20 exchanges within an authorization attempt, and 512 KiB of serialized session data. Each flow group is bounded to 64,000 serialized characters. Large response bodies are trimmed first, preserving response status/headers/timing and normal request details. If it is still too large, older completed exchanges are removed first, preserving the newest exchange; the group shows an eviction notice. Only an exceptionally large individual request/context needs structured value-level truncation. Oldest flow/event entries are evicted at the overall history limit. Existing details already omitted by older versions cannot be recovered.

Persisted traces are always redacted, even if reveal is enabled. Legacy traces are redacted on load. Browser-side tokens/codes/verifiers may be revealed only while they remain in the current page's memory; reloading restores the redacted history. IdP request secrets/assertions and client authentication credentials always stay masked. Returned OAuth token fields may be revealed from the token response already available to the page; other IdP response details retain backend sanitization.

**Copy trace** follows the current reveal setting. **Clear trace** removes history without revoking tokens or clearing token cards; an in-flight request does not recreate a cleared trace when it completes. **Clear tokens** remains scoped to the active flow's response and does not clear its trace.

### Local API compatibility

The UI opts into the trace envelope with `X-Playground-Trace: 1` and an `X-Playground-Execution` correlation ID. Token routes keep their HTTP status and return:

```json
{
  "playgroundTrace": {"version": 1, "id": "execution-id", "provider": {}},
  "result": {"status": 200, "body": {"access_token": "..."}}
}
```

Trace metadata stays outside provider JSON, including when a provider uses similarly named fields. Callers without the opt-in header keep the original response-body shape. The frontend validates correlation before associating a traced result with its initiating request.

## Verification

The regression checks use synthetic provider responses and an in-memory profile
store; they do not call OCI KMS or use real credentials:

    .venv-oauthplayground/bin/python -m unittest discover -s tests -v
    node tests/test_frontend.cjs

If your environment is named venv, use venv/bin/python instead. The frontend runner uses Node's VM-module support (verified on Node 24) and enables the required flag itself. No npm install is needed. For a real
provider test, run the server using your configured environment and load the
provider's metadata URL in the shared connection panel.

## Trust Configuration

Select a provider in the left sidebar, then a capability. The OCI IAM Domains
adapter supports ID-JAG inbound, ID-JAG outbound, combined JWT → OAuth / UPST,
and JWT → RPST configuration. Only installed provider adapters appear;
the runtime Token Exchanges workspace still has its existing ID-JAG flows.

### Use an access token from Playground

Obtain a bearer token in **Playground → Client Credentials** using an administrative
client with the required privileges. On its access-token card, **Use token ▾** offers
each trust capability explicitly. Choosing one opens that page using the issuing
connection snapshot's HTTPS origin and token; no management request is sent.
Confirm before replacing a different token already cached for that origin.

**Get admin token via Playground →** selects Client Credentials while retaining
Playground settings/results and trust drafts. Review the connection and scopes,
request the token yourself, then use its destination menu to return. Manual token
paste remains available. Trust setup never acquires or refreshes tokens itself.
Administrative tokens stay in page memory, separate from saved profiles, server
plans, administrative history and protocol traces. Retired encrypted admin records
remain untouched and unused; no separate admin-connection setup is active.

### Browse and edit trusts

1. Select a cached domain, or enter its HTTPS origin and admin access token.
   **Load trusts** activates that address and reads its trusts. **Create new trust**
   activates it and opens a local form without a request. Typing never sends a
   request or transfers a cached token to another domain.
2. Each capability filters the loaded table by compatible configuration.
   **Include all trusts** reveals other records locally, preserving the draft.
   A record can appear under several capabilities. OAuth access-token and UPST
   trusts share schema attributes, so matching user trusts appear in both views;
   these labels do not guarantee a successful exchange.
3. Selecting a trust populates read-only fields. **Edit selected trust** unlocks
   the capability-specific form. Common fields remain inline; unrelated settings
   are preserved. **Duplicate as new** requires a new name and starts inactive.
4. Review the authoritative JSON and field changes, acknowledge their shared-trust
   impact, then Apply. No runtime clients, users, resources or scopes are created.

Domain switching keeps the capability page you are viewing and restores that
origin/capability's own draft, selection and filter. **Cancel** restores the loaded
snapshot or closes a new draft. **Clear selection / Clear form** closes only the
current selection/form, confirming before discarding unsaved changes. It keeps the
domain, token, loaded table, filters, other drafts and any required post-Apply read.
Neither action can undo a submitted Apply.

Inbound ID-JAG requires nested target/source client bindings, signature verification
and subjectMappingAttribute; subjectClaimName normally uses sub. subjectType is not
shown or added on inbound creation. Inbound edits preserve existing subjectType
values or absence, including User required by shared OAuth/UPST trusts. Outbound uses per-client scope/resource
allow-lists and requires a key source for new JWT trust creation even though
issuance does not read that key. Source allow-lists do not grant target permissions.

JWT OAuth/UPST forms expose explicit service-user impersonation rules. RPST exposes
resource impersonation, workload claim validations and claim propagations. Their
settings are reviewed; no principal is silently created or impersonation silently
enabled. See [TRUST_CONFIGURATION.md](TRUST_CONFIGURATION.md) for required,
conditional and optional fields, classification rules, API details and Oracle sources.

### Review, deletion and failure handling

Preparation reads only and retains an authoritative, expiring plan for 15 minutes.
Apply accepts its ID and explicit domain-bound credentials, rechecks trust/template
snapshots and uses If-Match when available. Narrow uppercase SCIM PATCH operations
preserve unrelated settings. Client and policy removals target original values or
row identities; read-back verification detects ignored or merged updates.

The previously observed live OCI ID-JAG policy-removal issue is not presumed fixed.
An accepted write with a mismatched or unreadable saved result is uncertain, never
reported as successful or automatically retried. Load trusts and reconcile before
preparing again. There is no automatic rollback or cross-domain transaction.

**Delete selected trust** prepares whole-record deletion, including every capability
and other use. Review names the issuer/domain and detected capabilities, warns of
other uses and requires acknowledgement. It never force-deletes references.

Administrative history is credential-free and page-memory-only. Plans disappear
on relay restart; trust drafts and admin tokens disappear on page reload.

### Token and connection navigation

Token-card **Use token** menus retain separate copy/decode/clear controls. ID tokens
can be handed to ID-JAG issuance, Client Credentials bearer tokens to the four trust
pages, and ID-JAG tokens to access-token redemption. Handoffs fill forms only.

Get ID token via Playground and the return handoff preserve Source/Target drafts
during page navigation. OIDC sign-in leaves the page, so pending authorization
carries only their saved profile IDs. After a state-valid callback and the normal
profile load, saved selections are restored without additional credential
persistence or discovery. Newer edits take precedence. Unsaved secrets remain in
page memory and do not survive a full reload.

Saved connections can be deleted beside the Playground selector or inside Edit
connection. Source/Target selectors offer editing only. Confirmed deletion removes
the shared saved reference/secret while retaining endpoint/client drafts as unsaved
values. Other connections and token results remain intact.

Legacy paired/source request shapes remain internal compatibility paths, not extra
operational screens. The public test certificate in tests/fixtures/source-public.pem
is synthetic; no private key is retained or used for live configuration.

### JWT → UPST

In **Token exchange → JWT → UPST**, Source and Target use the existing independent
connection drafts. Get a source JWT via Playground (OIDC or Client Credentials),
then explicitly choose **Use token → JWT → UPST**, or paste a signed JWT directly.
Only Target supplies the receiving OCI domain and exchange-client authentication.

After returning from sign-in, generate a browser RSA 2048 key pair or paste an RSA
public key (PUBLIC KEY PEM/base64 SPKI). The private key stays in browser memory;
**Download private key** explicitly exports it locally. Reload loses the generated
key. Replacing/clearing the key clears its UPST result; Clear tokens forgets the
key. Pasted keys require you to retain their matching private key outside the app.

The relay accepts PEM or base64 SPKI public keys and sends `public_key` to OCI as
one base64 SPKI string without PEM headers or line breaks, matching the OCI SDK
wire format. Token acquisition still uses direct HTTP APIs, not an SDK signer.
The grouped trace records both hops and the actual public key sent. Private keys
never enter requests, profiles or traces. The returned UPST is shown encoded by
default and can be copied or decoded locally, matching the other token screens.
UPST is not offered to the Bearer API tester or admin-token handoff.

**Test an OCI API** is a separate collapsed GET-only section under the UPST result.
It requires the matching browser-generated key; pasted public keys cannot sign.
Enter an HTTPS OCI API URL and click **Send signed GET**. WebCrypto signs date,
request target (including query order) and host with RSA-SHA256; the local relay
forwards only the signed GET, never the private key, and does not follow redirects.
Responses are bounded and sanitized; the API hop joins the originating UPST trace.
UPST and signature stay masked in traces even though the token card shows the UPST.
Clearing/replacing the key or clearing tokens also clears the API test and ignores
late responses. No SDK or private-key import is used.

Request reference: [Oracle JWT-to-UPST exchange](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/json_web_token_exchange.htm).

### JWT → RPST

Configure the target trust in **Trust configuration → JWT → RPST** using fixed
`subjectType=Resource`, explicit `allowImpersonation`, an `impersonatingResource`
subtype, trusted issuer verification key, allowed OAuth clients and optional
workload claim validations/propagations. This is independent of UPST user/service-
user configuration. A User trust cannot be silently converted to a Resource trust.

In **Token exchange → JWT → RPST**, obtain a JWT from the Source IdP via Playground
where applicable, or paste a JWT acquired elsewhere. Target supplies the receiving
OCI domain and OAuth client authentication. Set **res_type** to match the target
trust's `impersonatingResource`, or leave it blank when the JWT already has that
claim. Optional **rpst_exp** is a lifetime of 20–720 minutes; blank omits it and
uses Oracle's default (20 minutes).

Generate a browser RSA key after returning from sign-in or paste a public key.
Copy/Decode/Clear, explicit private-key download, grouped trace and GET-only
**Test an OCI API** work like UPST, with independent keys, token results, API URLs,
responses and request state. Clearing RPST does not clear UPST. Private keys stay
in browser memory; pasted public keys cannot sign API calls. Only Target
credentials are used for exchange, and no SDK is used.

[Oracle JWT-to-RPST request and trust requirements](https://docs.oracle.com/en-us/iaas/Content/Identity/api-getstarted/token_exchange_grant_type_workload_id-federation.htm).

Use token menus distinguish **Token exchange**, **Trust configuration** and
**Service users**, in that order. Only eligible groups appear. Trust destinations
are labelled for OCI IAM Domains; service-user management has its own group.
Handoffs still only fill the selected destination and never send automatically.


## MVP request and review behavior

Token submissions are guarded per flow. Repeated clicks do not dispatch a second
request; Clear tokens and newer results invalidate older replies while retaining
actual trace outcomes. Bearer API tests belong to the exact token used to send
them. Replacing or refreshing that token clears the previous API response while
keeping the URL and drawer preference.

Manually entered Authorization Code client secrets are retained only in expiring
relay memory. Before redirecting, the browser stores an opaque context reference,
state and the required callback/PKCE settings, never the secret. Pending contexts
expire after 15 minutes. A successful token request retains the bound credentials
for refresh and explicit same-connection handoffs for up to 12 hours of inactivity.
They cannot be retargeted to another token endpoint/client or recovered through a
read API. Relay restart or expiry requires new sign-in. Saving a connection with
temporary credentials requires explicit secret reentry; opaque references are not
saved in profiles. Saved-profile sign-in without a typed override continues to use
the encrypted profile. Old pending browser secrets are discarded on callback and
require explicit reentry.

Trust review separates **Full JSON request** (the authoritative payload),
**Expected trust configuration JSON**, **Provider write response JSON · trust
fields**, and **Saved trust JSON · read back**. The request remains unchanged
after Apply. Provider IDs, metadata, defaults and unchanged settings make the
saved representation different from a PATCH body. Successful writes are read
back and compared with the reviewed fields. Mismatches or failed reads remain
uncertain, include available observations, and never trigger automatic retries.
Load trusts explicitly refreshes the editor snapshot.

Generic JSON relay requests are limited to 256 KiB; token responses to 1 MiB.
Oversized, malformed and incomplete requests fail clearly without dispatching.
The application remains local and loopback-only. RPST/ID-JAG coexistence policy
has not changed; the earlier live policy-removal issue remains unresolved.

### JWT → OAuth access token

Use **Token exchange → JWT → OAuth access token**. Obtain a source JWT through
Playground or paste it directly; only Target supplies the exchange credentials.
Set target scopes and, if needed, choose the standard JWT subject-token URN in
advanced settings. OCI defaults to subject_token_type=jwt. The request asks for
an OAuth access token, uses no workload key, and supports the normal Bearer GET
API tester. Its runtime screen stays separate from UPST even though their User
trust configuration is combined.


## Interface readability

The navy/blue theme uses system sans-serif UI text and monospace technical values,
with larger hints and readable disabled fields. Forms stack according to available
content width so sidebar layouts do not squeeze labels or controls. Long tables
scroll inside their own panels. Status colors accompany text: blue for neutral
activity, green for success, amber for warnings/uncertain outcomes and red for
failures. Outcome colors do not imply token signature verification.
