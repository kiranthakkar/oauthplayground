# OAuth Playground architecture

Status: Modular workspace UI and grouped execution tracing implemented locally
Date: 25 November 2026

## Purpose and scope

OAuth Playground will remain a local application for configuring identity providers, exercising OAuth and OpenID Connect flows, and inspecting requests and responses. It will use one modular Python backend and a browser frontend. Standard protocol operations will work independently of provider administration integrations.

This document records the agreed direction and the target architecture. The behavior-preserving module extraction and core three-area workspace UI have been implemented and verified locally. Grouped execution tracing now observes both relay hops. Provider integrations and storage model migrations remain later phases. Proposed contracts and open decisions below describe those later phases rather than existing features.

### Agreed direction

- Run locally, bound to `127.0.0.1`. Each developer runs their own instance.
- Provide three main UI areas: Playground, Token Exchanges and Provider Configuration.
- Keep protocol execution vendor agnostic; isolate provider administration and explicit protocol deviations.
- Add providers through a stable extension contract rather than edits throughout the application.
- Keep administrative access separate from OAuth client credentials.
- Review this architecture before starting the refactor.

### Outside the current scope

Shared hosting, customer tenancy, remote access, centralized user accounts and team authorization are outside this design. A hosted version requires a separate security and isolation design. “Local” does not mean offline: identity-provider APIs and the configured OCI KMS service still require network access. Microservices, a database migration and a frontend framework are not prerequisites.

## Current baseline

`server.py` starts the server. `backend/http/` handles API routing and explicitly allowed public assets; `backend/oauth/` handles discovery and request construction; `backend/connections/` handles the existing profile schema and storage; `backend/shared/` handles transport and common helpers. `frontend/index.html`, `frontend/styles/app.css` and native modules under `frontend/js/` contain the existing UI and browser behavior. The app currently supports one Authorization Code flow with OAuth/OIDC and optional S256 PKCE, Device Authorization, Client Credentials, ID token to ID-JAG and ID-JAG to access token.

AgentSafe stores encrypted connection configuration in `appconfig`; `profiles.json` contains profile metadata only. The application already has isolated backend and frontend regression checks. Preserve the current behavior during module extraction, including the Clear tokens action, callback validation, per-flow results and discovery review rules in `AGENTS.md`.

The initial standalone UI mockup was removed after the workspace UI was implemented. The running frontend is now the UI reference. Provider Configuration remains a placeholder; its planned categories are not implemented API contracts or evidence of vendor capabilities.

## UI responsibilities

| Area | Responsibilities |
| --- | --- |
| Playground | Select a grant flow, choose a connection, configure request inputs, execute, inspect and clear results. |
| Token Exchanges | Run independent exchanges, select the connection for each step and explicitly pass tokens between steps. |
| Provider Configuration | Select a provider environment, browse supported resources, prepare changes, review and apply them. |

Playground and Token Exchanges share a compact connection selector and connection editor. Full endpoint and credential forms should not permanently dominate the workspace. Relevant fields depend on the selected operation; inactive fields retain their values. Discovery endpoints remain read-only unless manual mode is selected.

The workspace uses one `authcode` screen with explicit OAuth/OIDC and PKCE on/off controls, defaulting to OIDC with S256. Client authentication remains a shared connection setting. Authorization options are experiment state, not profile data. Pending callbacks and results retain the original protocol/PKCE snapshot; legacy `oidc`/`threeleg` callbacks restore into this screen. OIDC results show both token cards; OAuth results show the access-token card. Device Authorization is now implemented as a separate standard grant.

Provider environments and OAuth clients are managed through the shared connection editor and the environment context in Provider Configuration. A separate top-level Connections area can be reconsidered if these controls become crowded; it is not part of the initial three-area shell.

Provider Configuration exposes capabilities the selected adapter implements. Similar tasks may share forms; genuinely different provider concepts retain provider-specific labels and fields. “Test in Playground” populates generic connection settings and never makes protocol execution depend on that adapter.

Request results sit below the request form. A collapsible bottom panel groups actual browser/relay and relay/IdP observations, with provider detail first and setup events collapsed. Show working features; planned or unsupported operations must not appear runnable.

## Module boundaries

Keep one process and the current simple startup command. Use native browser ES modules and separate CSS initially, retaining no build step. Reconsider frameworks only if concrete needs justify them.

```text
server.py                         Startup entry point
backend/
  http/
    handler.py                    HTTP request and response handling
    routes.py                     Explicit API and static asset routing
  oauth/
    discovery.py                  Metadata fetching and validation
    grants.py                     Grant request construction
    exchanges.py                  Token exchange request construction
    client_auth.py                Client authentication strategies
    profiles.py                   Protocol revisions and explicit deviations
  configuration/
    service.py                    Read, prepare, review and apply operations
    registry.py                   Installed provider adapter discovery
    providers/
      base.py                     Adapter contract
      oci_domains/
        manifest.py
        adapter.py
      okta/
        manifest.py
        adapter.py
  connections/
    models.py                     Environment, client and credential references
    service.py                    Connection lifecycle and snapshot resolution
    storage.py                    AgentSafe access and versioned migrations
  shared/
    transport.py                  Outbound HTTPS requests and measurements
    tracing.py                    Structured trace events and redaction
    errors.py                     Consistent error categories
frontend/
  index.html                      Application shell
  styles/
  js/
    app.js                        Startup and navigation
    api.js                        Local backend API calls
    state.js                      Explicit application state
    playground/
    exchanges/
    configuration/
    components/                   Connection editor, token cards, trace
    security/                     PKCE, callback state and display redaction
tests/
  backend/
  frontend/
  contracts/                      Shared provider and protocol contract checks
```

This is a target responsibility map, not a requirement to create empty files. Keep modules together until a split improves ownership or testing. The first provider may be a single module; larger adapters may be packages.

HTTP handlers parse requests and serialize results. Services own application rules. Protocol builders construct outgoing requests without performing network I/O. Transport sends those requests. Storage owns encryption and persistence. Frontend components render state and dispatch actions rather than reading storage or implementing provider management APIs.

The protocol engine must not import provider administration adapters. Shared components must not depend on individual screen modules. Provider adapters use shared storage references, errors and transport rather than duplicating infrastructure. These dependency rules should be verified in review and tests.

## Extension model

### Protocols, profiles and administration

| Extension | Owner | Example |
| --- | --- | --- |
| Standard protocol behavior | Shared OAuth engine | Client Credentials or RFC 8693 request construction |
| Protocol profile or deviation | Explicit protocol profile | Additional parameters or a documented provider variation |
| Provider administration | Provider adapter | Create an application or configure trust through a management API |

Generic token exchange is protocol-based too. RFC 8693 defines the exchange mechanism while leaving deployment trust and token-policy choices open. ID-JAG uses token exchange to obtain a grant and JWT authorization grant processing to redeem it. Support requires compatible implementations and provider-side trust; choosing a provider name cannot guarantee success. See [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) and the [ID-JAG draft revision 06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06).

The ID-JAG reference above is work in progress, reviewed on this document's date. Record the revision actually implemented and tested. Do not claim current request builders conform to a newer revision without a field-by-field assessment. That assessment is a separate behavior change, not part of moving code into modules.

Prefer common fields and visible advanced parameters before writing special cases. Profiles must identify deviations explicitly and must not silently replace protected parameters such as callback state or PKCE values. Repeated parameter values must survive request construction; avoid assuming every OAuth request is a simple string-to-string dictionary.

### Provider package contract

A provider package supplies:

- A stable provider ID, display name, adapter version and contract version.
- Supported administrative credential methods and required environment settings.
- Capabilities, supported resource types and operation descriptors.
- Declarative forms for supported operations, including labels, types, required fields and sensitive-field markers.
- Operations to list/read resources, prepare changes and apply reviewed changes.
- Translation of provider failures into common errors, preserving useful sanitized detail.

The backend registry loads trusted packages installed in the project's provider directory using a documented naming convention. Reject duplicate IDs and incompatible contracts. An unavailable adapter should report a clear error without disabling the generic playground. Loading does not automatically contact a provider or perform writes.

The frontend renders backend-provided operation and form descriptions. Adding an ordinary provider should require its package and contract tests, without edits to generic navigation, protocol builders or frontend screens. Server restart is sufficient initially; hot reload is not required.

Provider code is trusted local Python code, not an uploaded or sandboxed plugin. Credentials and metadata responses cannot specify executable modules. Rare workflows may need an explicitly reviewed UI component; document that exception instead of forcing every provider into an unsuitable generic form. An unknown provider remains usable through discovery/manual protocol connections without an administration adapter.

### Capabilities

Represent support as supported, unsupported or unknown, with provenance such as discovery, adapter declaration or explicit user override. Keep environment/protocol support separate from client-specific enablement and administrative permissions. Missing discovery fields mean unknown; advertised support does not establish that the selected client is authorized.

Overrides stay visible and do not bypass server validation or security invariants. An operation with unknown protocol support may be attempted explicitly; unimplemented administrative operations cannot be enabled by an override.

## Data and state model

| Record | Meaning and lifetime |
| --- | --- |
| Environment | Stable local ID, provider/organization context, discovery snapshot and capability information. Persisted connection configuration. |
| OAuth client | Environment reference, client ID, authentication strategy, credential references and redirect settings. Persisted configuration. |
| Administrative connection | Environment reference, management API settings and separate encrypted administrative credentials. |
| Experiment | Flow/protocol profile, source/target client references and non-secret request settings. Temporary initially. |
| Execution | Unique attempt ID, originating flow, timestamps, resolved settings snapshot, outcome and trace events. Temporary browser session. |
| Token result | Response associated with an execution and its originating flow. Browser memory; never saved with profiles. |
| Administrative operation record | Sanitized target, proposed/applied changes and outcome. Retention and storage to be settled before administration is implemented. |

Separate internal IDs from display names and provider resource IDs. Store credential references rather than copying secret values across records. Source and target connections are explicit for cross-domain exchanges. Passing a token into another step is a user action, not implicit reuse of another flow's result.

Snapshot the effective connection and operation when execution starts. Non-secret snapshot fields may be traced; credentials are resolved separately for the request and must not be copied into durable execution records. Edits, profile switches and tab changes cannot change an in-flight request's identity or destination.

Keep distinct IDs for the overall authorization attempt and individual network exchanges so redirect/callback/token events can be grouped. Capture the originating flow before awaiting network calls. Concurrent attempts retain independent outcomes; a late response must not overwrite a newer result merely because it arrived last. The active flow's selected/latest-started execution owns its displayed result.

Clear tokens removes that flow's response and token-bearing DOM content; it does not revoke tokens, cancel an in-flight request or erase request traces. Make those boundaries explicit. Preserve per-flow copy/decode behavior and local-only decoding with no signature-verification claim.

### Persistence and migration

Preserve the current AgentSafe integration and project-local bootstrap requirements. Keep non-sensitive indexes minimal and connection configuration encrypted. Administrative secrets use separate records from OAuth client secrets. Saved secrets are never returned to the browser; blank secret edits retain the saved value, and intentional removal must be explicit.

Introduce versioned record schemas and migration functions when the new data model is implemented. First extract the current storage behavior unchanged. Later migrate existing profiles into environment/client records with stable mappings, locking, atomic index writes and recoverable failure handling. Encrypt and verify all replacement records before stripping any legacy plaintext or replacing the old index. Test partial failures and restart recovery; never fall back to plaintext.

Do not change, delete or regenerate local `appconfig` or AgentSafe configuration as part of refactoring. Keep unsaved one-time flows usable when storage is unavailable. Persisted experiments, import/export and a database are deferred; any future export excludes secrets by default.

## Request execution and tracing

Use a prepared request representation containing method, endpoint, relevant headers and ordered form parameters. Authentication is applied in the backend immediately before dispatch. Generate sanitized trace data from the same request representation used by transport; do not reconstruct the provider request independently in JavaScript. The implemented opt-in version-1 local API envelope separates `playgroundTrace` observations from `result.status/body`. Existing callers without the trace header retain the original provider response shape.

One exchange groups browser-to-relay and relay-to-provider observations under an execution ID. Record method, destination, sanitized request details, response status, start time, duration and outcome. Distinguish total browser-observed duration from provider-hop duration. For authorization flows, group redirect, callback and token exchange under the parent attempt. The application observes those boundaries; it does not capture the provider's internal login screens or processing.

The collapsed UI shows flow, destination, outcome and duration. Expanded detail prioritizes the provider hop, with local relay detail collapsed. Distinguish not-dispatched requests, network failures, provider rejections and successful responses. Preserve provider status separately from local relay status so local errors cannot masquerade as provider responses.

Default traces redact secrets, tokens, authorization codes, assertions, PKCE verifiers and nonces, including nested data and URL parameters. Endpoint configuration URLs remain visible, while sensitive query values are masked. Saved secrets, private keys and real Basic Authorization values are never returned to the browser, including when reveal is enabled. Mark injected credentials as present/redacted instead.

Implemented retention is 100 flow/event entries, 20 exchanges within an authorization attempt and 512 KiB of redacted serialized session history. Each flow group has a 64,000-character serialized budget. Trim large response bodies before evicting older exchanges; prefer older completed exchanges, retaining the newest correlation. Preserve normal request metadata/payloads, and bound individual structured values only for an exceptionally large remaining request/context. Surface exchange eviction in the flow UI. Compaction retains structured sensitive keys so reveal/redaction rules remain effective. Persisted history and legacy sessions are redacted. The page may explicitly reveal browser-side transient values and allowlisted returned OAuth token fields in memory; provider request secrets/assertions and authentication credentials remain masked. Server-side administration records must always be sanitized. Clear tokens and Clear trace remain separate controls; neither promises cryptographic memory erasure.

Transport has explicit timeouts, response-size limits and structured failures. Redirect policy is operation-specific: discovery preserves HTTPS validation, and credential-bearing management/token requests must not forward credentials to another origin through automatic redirects. Do not retry token redemptions or configuration writes by default. Read retries may be bounded; write retries require an operation-specific idempotency or reconciliation strategy. Treat rate limits and provider request identifiers as structured diagnostics.

## Administrative change lifecycle

Use an explicit lifecycle:

```text
Read current state → Prepare change → Review target and diff → Apply → Report outcome
```

Preparation validates inputs and produces a change plan; it does not mutate the provider. Plans identify provider, environment, target resource, intended operations and relevant current version. The backend retains or verifies the plan rather than trusting an arbitrary browser-supplied request. Applying it revalidates the target and checks for changed state using provider version/ETag support where available, or a fresh read and comparison where needed.

Show a precise preview before writes, with sensitive values represented as present/changed rather than revealed. Multi-step plans report completed, failed and unresolved operations. Do not claim a cross-provider transaction or automatic rollback. After a timeout, reconcile whether creation succeeded before repeating it. Administrative history is distinct from the temporary protocol trace and excludes credentials and token material.

## Local security and API boundaries

- Bind to `127.0.0.1`; require HTTPS for outbound token and management endpoints. Preserve HTTPS-only discovery and certificate validation. Local callback URLs remain loopback HTTP where currently supported.
- Serve only the app shell, individually allowed public assets and defined APIs. Never expose project files, credentials, docs, mockups, tests or dependency directories through directory serving. Test traversal, unknown assets and HEAD as well as GET.
- Before enabling administrative writes, require same-origin browser protections, validate Host/Origin where applicable and use an anti-CSRF mechanism. No permissive CORS or assumption that loopback binding alone prevents unwanted browser requests.
- Backend-validate requests regardless of frontend forms: expected fields, lengths, types, endpoint constraints and protected protocol parameters. Adapter forms are descriptions, not trusted input validation.
- Keep OAuth client and administrative credentials separate in storage, outbound authentication, UI and traces. Restrict management credentials to the explicitly selected environment and management endpoint.
- Render provider content as text. Do not evaluate scripts from metadata, schema descriptions or provider errors. Do not log decrypted credentials or tokens.
- Define stable errors with category, safe message, execution ID and optional sanitized provider detail. Full provider errors belong only in the response/trace context under the relevant redaction policy.
- Treat malformed JSON, non-JSON responses, HTTP errors and network failures distinctly. Preserve useful response content without merging trace fields into provider data.

## Verification and delivery

### Test strategy

Keep existing regression checks working throughout extraction, adapting the harness to modules when needed. Use synthetic responses, an in-memory secret store and a fake management provider. Normal tests must not need OCI or Okta credentials.

Add meaningful coverage for provider contract compatibility, duplicate IDs, unsupported operations, parameter construction, metadata capabilities, credential redaction, change previews, stale plans, partial writes, migration recovery and concurrent execution isolation as those features land. Verify the protocol engine works without management adapters. Real-provider checks use explicitly selected test environments and remain separate from default tests.

### Phases and review gates

Phases 1 and 2 are complete locally. Verification for extraction passed 29 backend/storage tests and 22 frontend checks, Python compilation, exact shell/CSS comparison against the previous checkpoint, HTTP asset restrictions and browser checks using synthetic provider responses. The core workspace UI was subsequently implemented before the new data-model phase, preserving the existing profile/API format. It passed 29 backend/storage tests and 29 frontend checks, desktop/narrow-screen browser checks using synthetic responses, JavaScript/Python checks and live asset restrictions. Provider Configuration remains a placeholder. Grouped tracing was subsequently implemented independently of the shared-model migration; provider writes have not started.

1. **Architecture review:** resolve the first implementation choices below. No application changes in this phase.
2. **Behavior-preserving extraction:** split modules/assets, preserve startup, routes, profile format and UI behavior; update asset allowlists and test harnesses. Create a local checkpoint after verification.
3. **Core workspace UI:** implement the three-area layout, compact connection editor and collapsible trace using existing flow and storage behavior. This is implemented; provider administration remains unavailable and connections are selected for each exchange step using existing profiles.
4. **Shared models and contracts:** introduce IDs, versioned connection records, explicit source/target references, provider registry, declarative forms, common errors and a fake adapter. Review and test migration separately from extraction.
5. **Execution and tracing:** implemented with per-exchange correlation, authorization parent groups, actual provider observations, explicit failure states, permanent credential masking, bounded redacted persistence and an opt-in versioned API envelope. Existing API consumers remain compatible.
6. **First provider journey:** implement list/read and then reviewed creation/editing of an OAuth application for the selected provider; support Test in Playground.
7. **Second provider:** implement the same journey with another adapter to prove extension boundaries. Expand trust/policy management and additional protocols incrementally.

Each phase ends with working checks and a reviewable change. Do not combine migration, protocol corrections and UI redesign into one behavior-preserving refactor. Update `AGENTS.md`, `CLAUDE.md` and README when implementation changes their current instructions, not merely because this target architecture exists.

## Decisions still requiring review

| Decision | Proposed default or timing |
| --- | --- |
| First provider and administrative journey | OCI IAM Domains application/client list, read, create/edit, then Test in Playground; confirm before provider work. |
| First provider credential methods and scopes | Verify against the selected management APIs before finalizing credential forms. |
| ID-JAG compatibility target | Assess current builders against an explicitly selected draft revision; document deviations before changing behavior. |
| Trace retention and reveal policy | Implemented: 100 entries, 20 exchanges per authorization attempt, 512 KiB persisted history, always-redacted persistence and explicit in-memory transient reveal; token clearing stays separate. |
| Administrative operation history | Decide metadata fields, local retention and encryption before any administration writes ship. |
| Exact schemas and routes | Define versioned request/response and form contracts during the shared-contract phase. |
| Custom provider UI escape hatch | Begin with declarative forms; add a reviewed extension only for a demonstrated need. |

## Acceptance criteria

- A standard OAuth connection can execute without selecting a vendor or installing its administration adapter.
- A new ordinary provider integration is added as a trusted package with contract tests, without modifying shared protocol code or generic screens.
- Provider-specific behavior is visible and isolated; unsupported and unknown capabilities are distinguishable.
- Source and target domains, OAuth clients and administrative identities cannot be silently confused.
- Every provider request can be tied to the initiating execution and traced without exposing stored credentials.
- Configuration writes have a concrete target, reviewable plan and accurate outcome, including partial/ambiguous results.
- Existing local profiles and current security invariants survive refactoring and later migrations.
- The application remains straightforward to run locally and its implementation files remain inaccessible through the HTTP server.


## Implemented manual refresh

Refresh is a standard protocol operation rather than a provider adapter. `playground/refresh.js` coordinates the refresh grant through the existing relay/trace transport; the result component owns its masked token card. Tokens and an allowlisted issuing-connection snapshot live only in the per-flow page-memory result, never in connection profiles or browser persistence. The original client authentication is used independently of PKCE.

A refresh response replaces the current token response, retaining the previous refresh token only when no replacement is returned. An absent ID token is not carried forward. Failure preserves prior tokens; invalid_grant or a malformed success disables reuse until a new authorization. Identity guards prevent late refresh responses from reviving cleared tokens or replacing a newer authorization result. Refreshes have individual execution IDs within the originating trace group, including both observed hops. Provider-specific offline-access requirements remain explicit scopes/advanced authorization parameters.


## Implemented protected resource testing

The collapsed Test an API panel is a separate response area below token results. `components/api-tester.js` owns per-flow URLs, expansion, API responses and in-flight guards; application wiring supplies lookup of the latest token result. The panel accepts only GET and bearer access tokens, including refreshed tokens; ID tokens and intermediate ID-JAG tokens are excluded. API responses never replace token results. Clearing a flow's tokens clears its API state and prevents late responses from reviving it.

The `/api/test-api` route delegates to `backend/resources/service.py`. It validates HTTPS URLs, constructs a GET with only the supplied bearer token and Accept header, and reuses the no-redirect transport. No profile/KMS credentials are resolved. Reads are bounded at 64 KiB; returned body and selected headers use the existing bounded sanitizer, including literal bearer echoes. API HTTP status is carried inside the result while a successful relay operation uses HTTP 200. Validation and network failures use relay error statuses.

API calls have individual execution IDs within the token's trace group. Shared trace observations handle bodyless GETs and API-specific error wording. Browser and actual relay-to-API details remain distinct from token/IdP exchanges, and an API destination never overwrites the group's original token endpoint.


## Implemented Device Authorization

RFC 8628 is a standard grant, without a provider adapter. The encrypted connection blob gains the optional additive `deviceAuthorizationEndpoint` field; profiles lacking it remain readable and are never refreshed automatically. Discovery reads `device_authorization_endpoint` when advertised. This optional device endpoint can be entered manually while retaining discovery for the core endpoints; editing it must not invalidate their loaded snapshot. Manual edits to authorization/token endpoints still invalidate discovery. Device endpoint changes enter the same explicit review process. Device requests using a saved secret additionally validate this destination before secret reuse.

`backend/oauth/device.py` constructs the device authorization POST through `/api/device-authorization`; polls use the existing token relay and standard `urn:ietf:params:oauth:grant-type:device_code` grant. Both use the registered client authentication, HTTPS validation, no redirects and actual-hop tracing. The initial device request always includes the configured client ID in its body for interoperability, matching any Basic authentication identity without duplicating the client secret; token polling authentication remains unchanged. A collapsed additional-parameters editor supplies optional structured deviceParameters only to the initial POST. Frontend and backend validation protect scope, client credentials, grant and polling fields; duplicate/malformed lines are rejected. Extras remain per-flow inputs, outside encrypted profiles and polling snapshots, and are captured with normal trace redaction. Device/user codes embedded in complete verification links are sanitized alongside credential values.

`playground/device.js` owns one page-memory session and timers. It captures connection/scopes once, validates device response fields and HTTPS verification URLs, displays the user code, waits the initial/minimum interval (default five seconds), increases it by five on slow_down, backs off on transport failures and stops on terminal errors/expiry/cancellation. Identity guards discard stopped/replaced-session responses. Workspaces/profiles do not retarget a running session; reload ends it. Successful results use the existing per-flow token, refresh and API components; device ID-token cards appear only when returned. The initial request and every poll have separate execution IDs in one bounded trace group.

## Implemented source and target exchange connections

Token Exchanges now selects source and target profiles independently from the existing shared profile collection. Profiles are reusable connection records, not permanently assigned roles. One labelled editor operates on three isolated page-memory drafts: Playground, source and target. Switching context snapshots edits and cancels pending discovery; loading profiles retains saved endpoint snapshots. Profile storage and encryption are unchanged.

The ID-token exchange posts to the source connection; JWT bearer redemption posts to the target. Each request snapshots only its own credentials and profile ID. Audience identifies the target authorization server and is required by the backend and UI; resource identifies the protected API. Target issuer suggestions never replace a manually edited audience, and an explicit action restores the issuer suggestion. Audience, scopes, resource and pasted tokens remain outside profiles.

A successful ID-JAG result offers an explicit handoff to the redemption form. Handoff neither executes redemption nor changes target credentials. The implementation follows the ID-token subset of draft-ietf-oauth-identity-assertion-authz-grant-06; provider support, trust and registration remain prerequisites. Provider Configuration is still a placeholder.

Playground ID-token results with an issuing connection snapshot can explicitly prepare the first exchange. Source replacement compares allowlisted connection settings and requires confirmation for a different populated source; cancellation leaves navigation and inputs untouched. Target and Playground drafts are preserved. The snapshot, including any typed secret, stays in page memory; saved secrets remain server-side via the original profile reference. Local decoding beside either pasted-token input renders text without modifying the encoded value or verifying its signature.

The reverse convenience action, Get ID token via Playground, prepares the existing Authorization Code screen in OIDC mode from Source. It confirms replacement of different populated Playground connection settings before mutating navigation or options. The transferred draft retains actual discovery-validation state, saved-secret references and unsaved credentials in memory; changed metadata URLs cannot become implicitly loaded. Target and exchange inputs are preserved. PKCE and other existing authorization options remain available for review; sign-in never starts automatically.
