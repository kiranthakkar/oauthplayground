# OAuth Playground contributor guide

## Project shape

This is a local, loopback-only OAuth test utility. It has no build step:

- `server.py` is the startup entry point; `backend/http/` handles HTTP and lists every public asset explicitly.
- `backend/oauth/` owns discovery, token request construction and client authentication.
- `backend/connections/` owns the existing encrypted profile schema, storage and profile service.
- `backend/providers/` owns trusted provider adapters, bounded administrative transport, expiring plans and review/apply outcomes; `backend/http/provider_routes.py` enforces the management Host/Origin/CSRF boundary.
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
| `upst` | JWT → UPST (OCI token exchange) | UPST from token field; no Bearer API test |
| `rpst` | JWT → RPST (OCI token exchange) | RPST from token field; separate signed OCI API test state |
| `jwtoauth` | JWT → OAuth access token | Bearer access token; normal GET API tester |

## Browser-state requirements

- Main navigation has Playground, Token Exchanges and Provider Configuration. Provider Configuration supports OCI IAM ID-JAG trusts one domain at a time, with independent inbound/outbound editing and outbound allow-lists independent of catalog browsing. Other administration capabilities must not appear operational.
- Bind flow navigation only through `[data-flow]`, and workspace navigation through `[data-workspace]`. Never bind all `nav button` elements as flows.
- Keep the eight live flow keys, including upst, rpst and jwtoauth. Authorization Code defaults to OIDC with S256 PKCE; protocol and PKCE are independent from client authentication. Accept legacy `oidc`/`threeleg` pending callbacks by restoring them into `authcode`. Workspace changes preserve each area's last selected flow, DOM inputs, shared connection and flow-specific results.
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

- Playground has one shared connection. Token Exchanges has independent source and target selections/drafts using the same saved-profile collection and a context-labelled editor. ID-JAG issuance uses source; redemption uses target. Preserve all three drafts across navigation; never transfer credentials during token handoff. Audience is optional in the playground and distinct from resource; omit it from requests when blank and let the provider enforce its own requirements. Suggest the target issuer without overwriting manual audience edits, including an explicitly cleared value. Flow-input validation must stay inline and must not open the connection editor; real connection errors still open it. Handoff is an explicit user action and never dispatches a request. Playground ID-token handoff uses the issuing-result connection snapshot, confirms replacement of different populated Source settings, preserves Target, and cancels without changing inputs/navigation. Get ID token via Playground copies Source into the Playground draft only after confirming replacement of different populated settings, prepares OIDC without starting sign-in, and preserves Target and exchange inputs. Retain the Source draft’s actual loaded-metadata state so changed metadata URLs still require discovery. Pasted-token decode controls are local text previews and must not change encoded inputs or persist decoded claims.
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

## Provider administration requirements

- Keep administrative tokens separate from runtime connection profiles, page/session storage and protocol traces. Admin bearer tokens are transient and bound to their explicitly entered HTTPS domain origin. One explicit Playground Client Credentials handoff activates the issuing domain from its result connection snapshot; confirm replacement of a different token cached for that origin, preserve all other sessions and never dispatch automatically. Never put them in a plan, error, result or log.
- Provider descriptors are loaded from trusted local modules in backend/providers/adapters, exporting ADAPTER with contractVersion 1. Registry/adapter failures must not disable generic OAuth flows. Every new public frontend module must enter the explicit asset allowlist.
- The active UI supports single-domain inbound/outbound ID-JAG setup, trust reads, preparation and reviewed application. Paired/standalone request contracts remain internal compatibility paths. Do not imply arbitrary provider management or resource creation exists.
- Administrative POSTs require exact loopback Host/Origin, application/json and the local CSRF header. Keep this boundary independent of existing protocol routes and never add permissive CORS.
- Preparation performs reads only and retains authoritative operations/version snapshots in an expiring memory-only server plan. Apply accepts its ID and explicit domain-bound bearer credentials, never browser-supplied operations. Bind the selected origins and setup mode to review; never retain bearer tokens in plans.
- Before the first write, recheck selected trust/template snapshots. Source outbound scope/resource allow-lists are independent of Target catalog contents in every mode; do not validate them against that catalog. Review discloses independent Target scope enforcement. Target-only inbound policy needs no outbound scope/resource values. Use reviewed full-resource PUT for ID-JAG updates and narrow SCIM PATCH for runtime-capability updates, with If-Match when available. Preserve unrelated settings and clients; reject ambiguous/shared entries and conflicting active issuer trusts.
- Do not create runtime clients, users, resources or scopes. Do not enable impersonation or silently repurpose an unrelated trust. Source outbound and target inbound client-ID lists have different roles.
- Acknowledgement gates Apply in the UI. Any edited configuration invalidates review. Keep late reads/preparations from overwriting newer inputs; suppress duplicate apply clicks and retain separate outcomes.
- There is no cross-domain transaction or automatic rollback. Cache completed apply results, stop after a failed/unknown write, and require read/reprepare for reconciliation. Never automatically retry uncertain writes.
- Administrative history is separate, credential-free and page-memory-only. Do not call live management APIs in normal tests.

- Trust tables and selected details are read-only until explicit Edit/Duplicate/Create. Duplicates require a new name, start inactive and retain original trusts. Bind duplicate template fingerprints into preparation/preflight.
- Single-domain navigation preserves each provider/origin session's token, list, filter, draft and direction in page memory. Typing another URL clears the visible token; Load trusts or Create new trust activates the entered origin. Typing never sends requests; never retarget a cached token. Switching or replacing a token invalidates review. Explicit management requests contact only the active origin.
- Separate saved-admin setup and APIs are retired. Leave previously encrypted admin records untouched and unused. Trust setup never acquires or refreshes access tokens; users obtain them through Playground or manual paste. Tokens remain page-memory-only, with per-side clearing; do not persist handoffs or add them to protocol trace history.

- The single-domain workspace offers Get admin token via Playground: select twoleg without changing Playground settings/results or any trust draft/review; do not request a token or read management APIs. Token-card Use token disclosures expose only eligible destinations, close on selection/navigation/result changes, and retain independent copy/decode/clear controls. Handoffs remain explicit and never dispatch automatically.

- The unified Source form has general fields, up to 20 native outbound policy rows with multiple clients, and optional independent Source OAuth-client/key/subject settings. Each client appears in one row (case-insensitive matching); scopes/resources preserve case and each row is validated in Python. Never enable impersonation. Optional certificates are public-only.
- Source Create/View/Edit/Duplicate use the same complete multi-row form. Selecting a Source trust populates read-only controls; explicit Edit unlocks them. Structured edits/duplicates require a loaded policy baseline and unique original row indices, validated against fresh authoritative policies. Merge known fields while preserving unknown row fields, unrepresented policies and unrelated top-level settings; reject stale/ambiguous bindings. Explicit removal is reviewed. New Source advanced fields must never be substituted for Target signature verification or subject mapping. Full JSON review uses the server-retained body, not frontend request construction.
- Helper modules under backend/providers/adapters beginning with underscore are not adapters. Keep the Source policy editor's explicit public asset allowlist entry; helper Python, test fixtures and docs remain private.
- Keep Source fields in the same containers and control sizes for Create, View, Edit and Duplicate. Clear absent optional values when changing selections; do not substitute Target fields for Source values. View mode must not prepare or apply. Source inputs become editable only after explicit Edit/Duplicate/Create.


## Direction-aware ID-JAG trust editor

- The OCI adapter's directionalTrustForm capability uses one form for either management domain. A single domain session selects the origin; inbound/outbound selects the fields being configured independently. Do not expose Source/Target setup modes.
- Default trust lists show idJagEnabled === true. Show all trusts is local visibility only, reveals unflagged inbound/other records, and never rereads, clears a selection or discards edits. The flag is mandatory for outbound, recommended by Oracle for inbound, and not an exclusive purpose classification.
- Keep shared fields inline, with stable positions and sizes. Grey out unrelated fields rather than hiding or clearing them. Direction changes preserve both drafts and send no requests. Selecting records is read-only until Edit/Duplicate/Create.
- Directional trustEdits include an authoritative loaded snapshot and original row bindings. Validate them in Python. Outbound operations must ignore incoming subject-mapping/inbound-policy edits. Trust public-key configuration is shared and editable in either direction; validate it for new trusts and explicit key changes, and preserve unchanged saved key sources; inbound operations must preserve outbound policy values. New trusts create the selected direction only.
- Removing a direction from a shared row preserves the other direction and unknown row fields. Changing shared client lists or common fields may affect other uses and must be disclosed in review. Top-level OAuth clients do not replace nested ID-JAG policy clients. Never enable impersonation or silently repurpose unrelated trust types.
- The current UI uses directional-trust.js; older Source form/legacy request paths remain compatibility code and are not extra operational forms. Keep the new public module allowlisted and _directional_trust.py private. Review/apply and generic OAuth flow requirements remain unchanged.
- Display exact API names for idJagClients and all four nested policy fields; keep inboundIdJagCrossDomainClientId visible but disabled in outbound mode. Explain that Custom list refers to the separately entered top-level oauthClients array and does not create applications.

## Single-domain trust workspace

- domain-workspace.js owns provider/origin sessions in page memory only; never persist admin tokens or drafts. Keep this public module explicitly allowlisted.
- The OCI singleDomainTrustForm capability reuses the existing mode=source, environments.source and trustEdits.source envelope internally for either direction. Do not treat that wire alias as outbound semantics or expose it as a second operational setup path.
- Cancel Edit/Duplicate restores the loaded snapshot read-only; Cancel Create closes the new draft. Invalidate pending preparations and review; cancelled late responses cannot reopen them. Cancel sends no request.
- A submitted Apply cannot be cancelled or undone. Record outcomes against the initiating origin despite navigation; disable stale list selection and require an explicit reread after success/uncertainty before further changes.

- Inbound requires idJagClients entries with both idJagOauthClientIds (target clients) and inboundIdJagCrossDomainClientId (source clients). Never grey out the shared client-ID control solely because a loaded row has outbound-only values. Preserve untouched opposite-direction rows; changed shared client IDs require a complete selected-direction policy and must not be silently ignored.

Reviewed trust deletion: select a loaded trust in read-only View, then Delete selected trust. Preparation reads and compares the loaded snapshot; it sends no DELETE. Review identifies the domain, trust and whole-record removal, including all inbound/outbound and other uses. Acknowledgement enables Delete reviewed trust. Apply uses the retained plan, fresh preflight and If-Match when available, accepts an empty successful response, and never force-deletes references or automatically retries uncertain writes. Cancel leaves the trust untouched; a fresh explicit read reconciles completed or uncertain deletion.

- New ID-JAG trust creation, including duplicates and legacy request paths, must omit allowImpersonation from the actual POST body and authoritative preview. Edits preserve its existing value or absence without adding/removing it. Keep existing rejection of impersonation-enabled trusts; never enable impersonation.

ID-JAG updates use reviewed full-resource PUT, superseding the previous PATCH
REPLACE and filtered-removal approaches. Read attributeSets=all and declared
Schemas during preparation; preserve every unedited writable setting and policy,
including unknown fields and other capability settings, and recursively exclude
read-only fields. Fail closed when a returned writable setting cannot safely be
represented. Keep the complete request in the retained plan and authoritative
preview. Preflight the complete trust and schema, and use If-Match when available.

After PUT, perform a bounded GET of the same retained trust ID and verify the full
reviewed writable configuration. Ignore policy list order and client-ID casing
but preserve scope/resource case and unknown ordered settings. Mismatches or
failed read-back are uncertain, never applied, and never automatically retried.
Require explicit read/reprepare for reconciliation.

OCI PATCH operation values must use the Oracle Operations model enum ADD, REMOVE and REPLACE in both the authoritative preview and dispatched body. Do not assume acceptance of lowercase SCIM examples. The synthetic management transport rejects unsupported operation casing so tests enforce this documented vendor contract. Keep post-PATCH saved-policy verification and never retry uncertain writes automatically.

## Capability-specific trust UI (current behavior)

The latest approved Trust Configuration UI supersedes the older single ID-JAG
form/grey-field presentation above. Put the provider selector in the left sidebar
and show provider-declared capability views. OCI exposes ID-JAG inbound/outbound,
JWT → OAuth access token, JWT → UPST and JWT → RPST. Show only relevant controls;
retain shared fields inline and preserve hidden settings. Include all trusts is
a local visibility toggle. Compatible trusts may appear in multiple views;
OAuth/UPST share schema fields and must not be falsely distinguished.

The user's explicit clarification permits displaying and configuring documented
impersonation settings: service-user rules for OAuth/UPST, resource impersonation
for RPST. They must be explicit and reviewed, never silently enabled. ID-JAG POSTs
still omit allowImpersonation; edits retain existing values. Reject shared User
versus Resource subject-type conflicts. Keep separate per-capability drafts in
each origin session, and the existing review/apply, token and uncertainty rules.
Whole-trust deletion review lists detected capabilities and warns of other uses.

Runtime OAuth-client and rule removals use filtered uppercase SCIM operations;
ID-JAG updates use complete reviewed writable trust PUT as described below.
Runtime-capability PATCHes require bounded read-back verification. The user has
confirmed live ID-JAG inbound/outbound PUT updates; keep read-back safeguards. See
TRUST_CONFIGURATION.md for verified sources, fields and endpoint behavior.

Inbound ID-JAG does not expose, require or manage subjectType. Omit it from new
inbound trust requests (including duplicate creation and legacy target paths),
and preserve every saved subjectType value or its absence on inbound edits,
including User required by shared OAuth/UPST trusts. Never infer deletion from a
hidden field or attempt legacy subjectType cleanup. Keep read-back verification
of preserved User values after updates. Accept but
ignore legacy directional subjectType inputs. Keep subjectMappingAttribute
validation and runtime OAuth/UPST/RPST subject-type behavior intact.

Client Credentials Use token lists explicit ID-JAG inbound/outbound, JWT OAuth,
UPST and RPST destinations for the installed OCI trust UI. Handoff is still
explicit, domain-bound, replacement-confirmed and never dispatches management
requests. Selecting a cached domain keeps the current capability, restoring only
its origin/capability draft. Late rereads must not reopen a different view.

Carry only saved Source/Target profile IDs through pending authorization state.
Restore those selections after state-valid callbacks using the normal saved
profile load; never persist extra exchange credentials or override newer edits.

UPST does not expose accountId or clockSkewSeconds; preserve existing saved
values when editing. Other runtime trust forms place them under collapsed Optional
advanced settings, preserving values and per-draft expansion across rerenders.
UPST hides the unrelated ID-JAG-enabled display without modifying the saved flag.
Display runtime subjectType as a fixed value instead of a disabled dropdown;
keep inbound ID-JAG's subjectType control hidden and existing request semantics.

## Separate OCI service-user management

Explicitly authorized service-user creation is separate from trust application.
The Service users section lists only serviceUser=true users and prepares a minimal
username-only POST to /admin/v1/Users. Require review and acknowledgement, retain
the authoritative expiring plan, bind domain/operation, recheck username uniqueness
before dispatch, and never retry uncertain writes. No memberships, credentials,
permissions, ordinary-user conversion or inline creation in trust forms.
User-impersonation rows in OAuth/UPST select from an explicitly loaded
service-user list for the active domain. Preserve saved IDs outside the loaded
list. RPST keeps resource impersonation. Lists, drafts, tokens and outcomes remain
page-memory-only; navigating or selecting a user sends no request.

Service-user creation opens only after Create new service user. Keep its username
in a fields grid and actions in a separate row. Cancel confirms discarding a
populated draft and invalidates late preparation. Playground Use token includes
Service users: bind to the issuing domain, confirm token replacement, preserve
trust and creation drafts, and never read or write automatically.

JWT trust layout keeps the impersonation checkbox on a full-width row and the
client claim name/values together in a two-column group (stacked on small screens).
Impersonation rules have a compact explicit Load / refresh users action in their
heading and compact per-row Remove rule buttons. Use a native service-user dropdown
without a search input; show the selected ID below it and preserve unloaded saved IDs.

## JWT to UPST runtime exchange

The main tab name is Token exchange. upst uses Target for exchange credentials;
Source only prepares Playground authorization-code/OIDC or client-credentials
acquisition. Explicit JWT handoff confirms Source replacement and preserves Target,
JWT/key drafts and other flows; pasted JWT requires no Source configuration.
OCI parameters are fixed: token-exchange grant, requested_token_type=urn:oci:token-type:oci-upst,
subject_token_type=jwt, subject_token and public_key. Backend validates RSA SPKI
public keys and rejects private-key input; no private key may enter request config,
profiles, pending authorization state, traces, results or storage. Browser WebCrypto
generates RSA 2048 keys; only explicit Download private key exports PKCS8 locally.
Pasted public keys require the user to retain their matching private key externally.
Reload loses keys; prepare keys after returning from source sign-in. Replacing or
clearing a key clears its UPST result, and Clear tokens forgets the generated key.
Keep UPST results flow-scoped using the provider's token field, encoded by default
with decode/copy/clear controls and no extra reveal checkbox. No refresh, Bearer Test an API or
admin-token handoff for UPST. Capture both hops with existing grouped trace
correlation/redaction. Suppress overlap and stale completions after clearing.

JWT-to-UPST public_key wire format is canonical base64 SPKI without PEM headers,
footers or whitespace, matching OCI TokenExchangeSigner. Accept PEM/base64 inputs
and validate before encoding. Keep browser display/generation/private-key handling
unchanged, and keep using direct HTTP APIs rather than the SDK signer. The actual
upstream trace must show this normalized wire value.

## UPST-signed OCI API tester

The separate collapsed OCI API tester is GET-only and requires the matching
browser-generated private key bound to the issuing UPST result. Never import or
send private keys to the relay. Pasted-public-key UPST results show a disabled test
with an explanation. WebCrypto RSA-SHA256 signs date, (request-target), host, using
keyId ST$<UPST>. Preserve encoded path and query order in the actual dispatched URL.
/api/test-oci-api accepts only url/date/authorization, validates HTTPS and a fresh
OCI signature envelope, constructs its own Host/Accept headers and never reads
profiles, follows redirects, or accepts arbitrary methods/headers. Reuse bounded
API response handling and sanitize token/signature echoes. Append to the issuing
UPST grouped trace as operation api; Authorization stays permanently masked.
Keep state in page memory. Clear/new UPST/key invalidates old API results and late
responses. Show encoded UPST by default; trace reveal/redaction remains independent.

## JWT to RPST

RPST is a separate Resource trust configuration and runtime flow. Keep its form
focused on resource impersonation, impersonatingResource, workload claim validation
and propagation; hide User subject mapping, service-user rules and the ID-JAG flag.
For an issuer in a target domain, User and Resource subject types are alternatives,
not a combined UPST/RPST configuration. Never silently convert an existing trust.

oci-exchange.js reuses orchestration/key/signing behavior through independent
closure instances owned by upst.js and rpst.js. UPST and RPST must not share JWT
inputs, parameters, generated private keys, results, request guards or API test
state. Source/Target use the existing connection drafts. RPST supports explicit
Playground JWT handoffs or manual paste; Target alone supplies exchange credentials.

RPST sends requested_token_type=urn:oci:token-type:oci-rpst, subject_token_type=jwt,
subject_token, base64 SPKI public_key, optional res_type and optional rpst_exp.
Require res_type when absent from the JWT; local decode is only a presence check,
never signature/trust verification. Preserve resource subtype case and leave
omitted values out of the actual request. Explicit rpst_exp is an integer from
20 to 720 minutes; blank uses the provider default. Keep these fields out of
profiles. This iteration uses OAuth client authentication; no new principal
signer or SDK integration. OCI API tests and traces retain all existing redaction,
key/result binding, clearing and stale-response guarantees independently per flow.

Use token menus group eligible destinations in this order: Token exchange, Trust
configuration, Service users. Keep service-user management outside the trust group,
hide empty groups, label each group accessibly and preserve existing button IDs,
eligibility, replacement confirmations, menu closing and no-auto-dispatch behavior.

Trace requested_token_type and subject_token_type are public protocol metadata only
for explicitly allowlisted JWT/OAuth/OCI type labels. Preserve known scalar values
in backend observations and frontend persisted/copied traces. Unknown values,
arrays, actual tokens, credentials and Authorization stay redacted; explicitly
protected credential values still take precedence over the public label exception.

RPST does not expose clientClaimName/clientClaimValues. Omit them from new RPST
POST bodies, including duplicates, while keeping claimValidations. RPST edits
must not modify or remove previously saved client-claim restrictions merely because
they are absent from the form. OAuth/UPST retain their paired client-claim controls
and existing validation/request behavior.

## JWT to OAuth access-token runtime exchange

The eighth live flow is jwtoauth under Token exchange. Target alone authenticates
/api/jwt-to-oauth; optional Source prepares explicit Playground JWT acquisition.
Keep scope and subject_token_type flow-specific and page-memory-only. Default
subject_token_type to jwt for OCI, with the standard JWT URN as an explicit option.
Fix the token-exchange grant and requested access-token type in Python. No workload
keys, res_type or RPST lifetime parameters belong in this request. Reuse normal
access-token copy/decode/clear, grouped traces and Bearer GET testing. Clear tokens
suppresses late results; duplicate dispatch is blocked. Keep existing trust views
separate pending live verification of a shared UPST trust with this runtime flow.

## Combined OAuth / UPST trust configuration

After successful live JWT-to-OAuth testing against the existing UPST trust, the
Trust configuration UI exposes one JWT → OAuth / UPST capability (jwt-oauth).
The legacy jwt-upst management identifier remains an internal compatibility alias,
not a separate sidebar entry, handoff destination, classification badge or draft.
Use one per-domain User trust draft, shared verification, clients, claim restrictions,
user mapping and explicit service-user impersonation. Hide accountId/clockSkewSeconds
and the unrelated ID-JAG flag on this combined User form; preserve saved values.
RPST remains separate with its own Resource settings and optional advanced controls.
Token exchange retains separate jwtoauth and upst screens, requests, results and
API testers. Trust edits remain reviewed; merging the UI sends no management writes.

## MVP lifecycle and observed trust results

The generic token executor deduplicates per-flow requests, disables the actual
initiating action, and publishes only if that flow's result generation is still
current. Clear/new results invalidate late completions without losing trace
correlation. API tests bind to result identity and token value, including refresh
rotation. Never let a refresh join an already pending grant request.

Typed sign-in client secrets stay in backend/oauth/authorization_context.py's
bounded relay memory. /api/authorization-context requires exact local Host/Origin,
JSON and same-origin fetch metadata. Persist only opaque references/state and
callback settings in pending browser state. Retained credentials expire after
15 minutes pending or 12 hours inactive after success, and are strictly bound to
the original connection. Page-memory references may support explicit handoffs;
never save them in encrypted profiles or expose a secret-read API. Clear old
plaintext pending secrets on callback. Missing/expired contexts require new sign-in.

Trust Apply retains the original request/expected configuration and adds a
separate credential-free writeResult with providerResponse, savedTrust when read,
and verification state/fields. All create/update writes get a bounded read-back;
report mismatches/read failures as unknown, retain available observations and
never retry. Keep provider-assigned defaults/meta separate from reviewed changes.
Generic JSON request bodies are capped at 256 KiB and token responses at 1 MiB.
RPST coexistence remains deferred. The user confirmed live ID-JAG inbound/outbound
updates after switching those updates to PUT; retain read-back safeguards.

## ID-JAG PUT updates (latest approved behavior)

The user verified PUT on a disposable trust and approved it for existing ID-JAG
trust updates, including adding clients within a row, adding policies, editing
and deleting policies. This supersedes earlier ID-JAG PATCH replacement rules.
_idjag_put.py owns complete trust/schema reads, writable preservation and fresh
preflight; it remains private. Never send a projected form as a whole trust.
Retain unknown writable fields, shared capability settings and original row
bindings. Exclude read-only metadata recursively. Missing schema definitions,
write-only returned values or schema changes must stop preparation/application.
PUT uses the IdentityPropagationTrust schema and no Operations wrapper.

Loaded overlapping client bindings may be retained through original row bindings;
new or reassigned overlapping bindings remain rejected. Adding a distinct new
client to an existing overlapping row must preserve the old overlaps.

Keep full JSON review, If-Match, complete saved read-back and no automatic retries.
Other capability updates stay PATCH, creation POST and whole-trust deletion DELETE.
On 2026-12-12 the user confirmed that ID-JAG inbound and outbound updates work
through Playground after the successful standalone PUT test. Keep JWT OAuth/UPST
and RPST trust updates unchanged. Final UPST/RPST testing and enabling OAuth/UPST
on an existing ID-JAG trust are follow-up validation, not part of this checkpoint.

## Release hardening

Every HTTP request must have one exact loopback Host matching the server port.
API reads reject foreign Origin/cross-site metadata. All POST/DELETE requests
require the exact local Origin; POST requires application/json. Provider CSRF
checks remain independent. Allow cross-site top-level GET callback navigation,
without weakening API checks. Request/error logs must never include raw query
strings or unparsed request lines containing callback credentials.

Local .agentsafe/config and appconfig are ignored and untracked; preserve working
copies. Only .agentsafe/config.example is a publishable setup example. Do not
reintroduce machine configuration or encrypted stores to Git. Removing tracking
does not remove previous history; never rewrite shared history automatically.

Runtime trust rule updates/duplicates omit the read-only $ref from outgoing
impersonationServiceUsers entries, preserving writable OCIDs/unknown data. Ignore
only that derived reference in read-back, keep first-match ordering and compare
all other reviewed writable settings. No-op rules with $ref must not cause writes.
