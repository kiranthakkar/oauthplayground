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

The initial standalone UI mockup was removed after the workspace UI was implemented. The running frontend is now the UI reference. Provider Configuration now implements OCI IAM ID-JAG trust pairs. Other planned categories are not evidence of implemented provider capabilities.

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
| Administrative connection | Explicit management domain origin and transient bearer token, separate from saved runtime connections. |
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

Phases 1 and 2 are complete locally. Verification for extraction passed 29 backend/storage tests and 22 frontend checks, Python compilation, exact shell/CSS comparison against the previous checkpoint, HTTP asset restrictions and browser checks using synthetic provider responses. The core workspace UI was subsequently implemented before the new data-model phase, preserving the existing profile/API format. It passed 29 backend/storage tests and 29 frontend checks, desktop/narrow-screen browser checks using synthetic responses, JavaScript/Python checks and live asset restrictions. At that UI checkpoint Provider Configuration was a placeholder. Grouped tracing was subsequently implemented independently of the shared-model migration; reviewed OCI trust administration is described below.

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

The ID-token exchange posts to the source connection; JWT bearer redemption posts to the target. Each request snapshots only its own credentials and profile ID. Audience optionally identifies the target authorization server and is omitted from requests when blank; the provider enforces its own audience requirements. Resource identifies the protected API. Target issuer suggestions never replace a manually edited or explicitly cleared audience, and an explicit action restores the issuer suggestion. Audience, scopes, resource and pasted tokens remain outside profiles.

A successful ID-JAG result offers an explicit handoff to the redemption form. Handoff neither executes redemption nor changes target credentials. The implementation follows the ID-token subset of draft-ietf-oauth-identity-assertion-authz-grant-06; provider support, trust and registration remain prerequisites. OCI trust configuration was subsequently implemented as described below.

Playground ID-token results with an issuing connection snapshot can explicitly prepare the first exchange. Source replacement compares allowlisted connection settings and requires confirmation for a different populated source; cancellation leaves navigation and inputs untouched. Target and Playground drafts are preserved. The snapshot, including any typed secret, stays in page memory; saved secrets remain server-side via the original profile reference. Local decoding beside either pasted-token input renders text without modifying the encoded value or verifying its signature.

The reverse convenience action, Get ID token via Playground, prepares the existing Authorization Code screen in OIDC mode from Source. It confirms replacement of different populated Playground connection settings before mutating navigation or options. The transferred draft retains actual discovery-validation state, saved-secret references and unsaved credentials in memory; changed metadata URLs cannot become implicitly loaded. Target and exchange inputs are preserved. PKCE and other existing authorization options remain available for review; sign-in never starts automatically.

## Implemented OCI trust administration

The initial operation is an ID-JAG source/target trust pair with independently configured outbound policies. Provider Configuration configures one domain at a time with inbound/outbound editing, independent of runtime profiles and protocol state. Legacy paired API modes remain supported internally.

- backend/providers/registry.py discovers trusted local adapter modules exporting ADAPTER; contractVersion 1 supplies provider metadata, operation field descriptors, reads, preparation, preflight and apply behavior. The current UI uses the first operation and its declarative fields within the active single-domain workflow; general resource-management workflows remain future work.
- backend/providers/adapters/oci_iam.py owns Oracle schema fields, bounded trust/API catalog reads, client-pair policy construction and narrow SCIM PATCH/POST construction. It maps source caller IDs and target redemption IDs to their distinct ID-JAG policy lists.
- backend/providers/client.py owns domain-bound bearer authentication, no-redirect HTTPS requests, bounded response reads, credential-echo removal and bounded SCIM pagination. Provider error bodies are not echoed; safe provider status/request IDs identify failures.
- backend/providers/service.py retains up to 50 plans for 15 minutes in memory, without administrative credentials. The plan contains the exact operations, snapshots and domain origins; the browser supplies only its ID, mode and explicit domain-bound bearer credentials on apply. Per-plan locks suppress concurrent/repeated writes.
- backend/http/provider_routes.py exposes GET /api/providers and POST /api/providers/read, /prepare and /apply. Administration enforces exact loopback Host and Origin, JSON content type, Sec-Fetch-Site where supplied and a random per-process CSRF header. Request bodies are bounded separately from protocol routes.
- frontend/js/provider-configuration.js coordinates descriptors and the single-domain workspace, authoritative JSON review, acknowledgement and a page-only administrative history. providers/domain-workspace.js owns transient domain sessions, read/prepare/apply correlation and cancellation. Runtime flows do not import or depend on provider adapters.

Preparation validates policy structure and identifiers, detects conflicting active issuer trusts and rejects unrelated/impersonating trusts and shared/ambiguous client-policy entries. Existing trust updates preserve unrelated top-level attributes and other policy entries. Shared client entries require explicit splitting outside this first UI.

Apply rechecks the selected trusts and duplicate templates before writing. Fingerprints catch changes since prepare; updates also carry If-Match if an ETag was available. Without ETag the fallback is a fresh comparison followed by a narrow patch, not a promise of atomic concurrency control. Creates cannot be atomic with changes by external administrators; provider constraints and fresh issuer checks still apply.

Source and target operations are separate. A failure stops later work and reports completed/failed/unknown/not-started outcomes without claiming rollback. A retry of the retained plan returns its result. After uncertainty or conflict, read current provider state and prepare a new reviewed plan. Server restart drops plans; reload provider tools to refresh the CSRF session.

Existing users, runtime client grant permissions and the domains' ID-JAG feature support are prerequisites. This version does not create API resources/scopes, users or runtime clients, manage SSO federation, or automatically configure the Token Exchanges workspace. Administrative tokens come from explicit Playground Client Credentials handoffs or manual paste. Source allow-lists are not constrained by catalog visibility.

Verification uses a synthetic management transport and in-memory profile store; real OCI trust writes are explicitly performed by the user through the review screen. See README for the usage sequence and links to the Oracle management/ID-JAG contracts.

## Playground token handoff and guided trust editing

Trust administration uses transient domain-bound bearer credentials. There is no separate saved-admin connection service or token cache. Client Credentials tokens are obtained through the existing Playground flow and explicitly handed to the issuing domain's trust setup; manual paste remains available. Retired encrypted admin records are not read, migrated or deleted.

The token component exposes an eligible Client Credentials result and a callback for handoff buttons. The provider coordinator uses the issuing connection snapshot's HTTPS token endpoint origin, confirms replacement of different populated destination credentials, loads only local adapter descriptors, then fills the selected side. It never dispatches a management request during handoff. Async handoffs check that the result and destination credential revision still match; late reads/preparations are similarly ignored after edits.

ProviderService accepts explicit bearer environments. Server-retained plans contain no tokens, bind reviewed origins and setup mode, and retain trust/template snapshots for preflight checks. Reads, preparation and application retain the exact loopback Host/Origin/CSRF boundary and bounded management transport. No admin storage bootstrap or token acquisition is performed.

The active frontend delegates to providers/domain-workspace.js for per-domain credentials, trust tables and explicit draft actions. providers/trust-wizard.js retains the legacy descriptor/API compatibility path. Adapter-described fields move between step containers without cloning inputs, so navigation retains edits. Switching domains caches the old draft/token/list/direction in page memory and restores the destination session without requests; manual URL edits cannot retarget a cached token. A same-domain token replacement preserves drafts while invalidating review. JSON stays collapsed.

Source outbound scope/resource allow-lists are independent of the Target catalog in every setup mode. Catalog browsing is optional assistance, never a requirement or proof of a resulting token's permissions. Target-only needs no Source credentials or outbound resource/scope values.

Duplicate plans use POST with a new name and an inactive default, copy supported fields/client policies, retain their template fingerprint, and leave the original untouched. Edits use PATCH; Create has no template. Existing active issuer conflicts are checked only for active proposed trusts. The initial restrictions on shared/ambiguous client policies and impersonating trusts remain.

Trust setup offers navigation-only Get admin token via Playground a shortcut for the active domain. They select Client Credentials while retaining the Playground connection, scopes and results, plus all trust drafts and review. Token cards group existing handoffs in native keyboard-accessible Use token disclosures; callbacks retain their existing eligibility, replacement confirmation and result-snapshot rules. The menus close on actions, navigation, response rendering or Escape.


## Complete new Source trust creation

backend/providers/adapters/_oci_source.py owns new-Source field descriptors, bounded policy validation and optional Source configuration. The underscore keeps this helper out of trusted adapter discovery; oci_iam.py remains the installed adapter. Source policies use the native nested ID-JAG field names and allow multiple clients per row. Each client is confined to one row, with case-insensitive duplicate handling; scopes/resources retain exact case. Blank or malformed rows are rejected before management reads.

The unified Source form serializes structured sourcePolicies for Create, Edit and Duplicate. Existing selections add the loaded policy baseline and original row indices; the backend compares that baseline with fresh authoritative values before merging. Legacy clients without structured rows retain their old request contract. Source and Target verification/subject settings have independent field names. Source schema/type/ID-JAG flag are server-owned; new ID-JAG requests omit allowImpersonation, while updates preserve its existing value; arbitrary browser request bodies remain prohibited.

frontend/js/providers/source-trust.js owns page-memory row inputs and bounded add/remove controls. The generic coordinator serializes these rows and conditional advanced fields; the wizard preserves them across steps, mode changes and Playground navigation. The server produces the complete create body. Review displays that authoritative body and Apply uses the retained plan, never a browser-supplied replacement.

No Target catalog validation is performed during prepare or apply. Source governs what may enter an ID-JAG; Target independently applies redemption and access-token policy. In paired setup, the existing inbound form retains one explicit source-client binding, with a first-policy-client suggestion only when blank.

Regression coverage includes synthetic management POSTs matching the reviewed JSON, independent paired settings, PEM/base64 certificate handling, invalid/ambiguous policy rejection, transient credentials, review invalidation and unchanged protocol flows.


## Unified Source form population and updates

Source trust selection populates the same controls used by Create in read-only view mode. Edit unlocks those controls; Duplicate populates them with a new name and inactive state. Full optional-field initialization clears stale values between selections, and Source advanced settings remain independent from Target controls. The same containers and CSS sizes are retained across modes.

The row editor retains a page-memory copy of the original policies plus each represented row's original index. Only known outbound fields are editable. Python rejects stale baselines, duplicate or invalid bindings, merges updated known fields into original managed rows and preserves unrepresented inbound-only rows and unknown row attributes. Explicitly removed outbound rows are omitted; new rows append. Clearing optional supported fields produces reviewed SCIM remove operations, not a whole-trust replacement. Existing trust/template preflight, ETags and reviewed-apply boundaries still apply.


## Active direction-aware trust editor

The OCI operation advertises directionalTrustForm. frontend/js/providers/directional-trust.js owns one DOM form in a single-domain workspace, with independent page-memory drafts per domain. Direction is an editing mode and does not move the trust or classify it exclusively. Both existing and new trusts use this form. Shared controls remain inline; unrelated policy/mapping controls are disabled, stay in position and retain their values.

The default local trust-list filter requires idJagEnabled === true. Show all trusts reveals unflagged inbound and other records without rereading, deselecting a trust or discarding its draft. The flag is not an exclusive purpose discriminator. Selection is read-only until explicit Edit/Duplicate/Create.

The frontend submits trustEdits with each selected domain's direction, common fields, all visible row values, original indices and loaded snapshot. backend/providers/adapters/_directional_trust.py validates this bounded shape and compares a fresh authoritative snapshot before constructing operations. It reads only active-direction fields from browser rows, preserves inactive and unknown row data, and changes shared fields explicitly. Row removal strips only the selected direction when another direction remains. Outbound ignores subject-mapping changes; inbound ignores outbound allow-list changes. Public-key configuration is shared: new JWT trusts need an HTTPS endpoint or public certificate for schema validation even though outbound issuance does not read it. Explicit key changes are reviewed; unchanged saved key sources are preserved. New records contain the selected direction only.

Apply remains plan-ID based, with domain/mode binding, fresh preflight, ETags, per-domain outcomes and no automatic write retry. Review labels operations by management domain and selected direction and displays the exact authoritative JSON. Shared-field changes can affect other trust uses; they are not isolated by the direction selector.

Legacy descriptor forms and Source-only request shapes remain compatibility paths for existing API callers and regressions. They are hidden when the current OCI descriptor opts into the directional editor. The new public module is explicitly allowlisted; the backend helper is private and excluded from adapter discovery.

## Single-domain trust sessions and cancellation

The OCI descriptor opts into singleDomainTrustForm. The active UI has no Source/Target setup selector; the selected HTTPS origin identifies the management domain, and direction identifies inbound/outbound fields. domain-workspace.js caches each provider/origin session in page memory only. Each holds its token, list, selection, filter, direction and draft. Switching preserves these values and invalidates review without network traffic. The existing source-keyed API envelope and mode remain an internal compatibility alias for one domain; inbound/outbound is carried separately in trustEdits.

One Client Credentials Use token destination activates the result's issuing origin and explicitly confirms replacing a different cached token for that origin. Get admin token via Playground selects Client Credentials without replacing its connection or requesting tokens. Runtime Source/Target exchange connections are unchanged.

Cancel restores Edit/Duplicate to the original loaded read-only snapshot, or closes a new draft. It invalidates pending review correlations so late preparations cannot reopen it. Reads may populate only their initiating session; preparation must still match domain, credential and UI revisions. Apply is never cancelled or rolled back: outcomes remain attributed to the initiating origin even after navigation, and a fresh explicit read is required before further changes.

Reviewed trust deletion: select a loaded trust in read-only View, then Delete selected trust. Preparation reads and compares the loaded snapshot; it sends no DELETE. Review identifies the domain, trust and whole-record removal, including all inbound/outbound and other uses. Acknowledgement enables Delete reviewed trust. Apply uses the retained plan, fresh preflight and If-Match when available, accepts an empty successful response, and never force-deletes references or automatically retries uncertain writes. Cancel leaves the trust untouched; a fresh explicit read reconciles completed or uncertain deletion.

Domain activation is implicit in explicit Load trusts and Create new trust actions; there is no separate Use domain button. Load restores any cached draft before reading, while Create opens a fresh local form. URL typing never sends requests, transfers credentials or replaces the active cached draft.

Policy changes use filtered SCIM remove paths targeting changed/deleted rows by original idJagOauthClientIds, followed by adding only changed/new reviewed rows in the same atomic PATCH. Do not clear the whole idJagClients attribute or rely on omitted complex replace values being deleted. Reject filters that could match multiple original rows, JSON-escape client IDs, preserve unchanged rows and retained inbound/unknown data, and verify the saved policy set after PATCH. Retain snapshot/If-Match preflight and reviewed-plan dispatch. Synthetic tests include providers that merge values or ignore whole-attribute removal.

After an ID-JAG policy PATCH, perform a bounded GET of the same retained trust ID and verify saved idJagClients against the reviewed policy set. Ignore list order and client-ID casing but preserve scope/resource case and detect retained inactive fields or missing expected unknown values. A successful HTTP write followed by mismatch or read-back failure is uncertain, never applied, and must not trigger automatic write retries. Require explicit read/reprepare for reconciliation.

OCI PATCH operation values must use the Oracle Operations model enum ADD, REMOVE and REPLACE in both the authoritative preview and dispatched body. Do not assume acceptance of lowercase SCIM examples. The synthetic management transport rejects unsupported operation casing so tests enforce this documented vendor contract. Keep post-PATCH saved-policy verification and never retry uncertain writes automatically.

## Capability-specific Trust Configuration

The provider picker lives in the sidebar above provider-declared capabilities.
OCI's ID-JAG inbound/outbound and JWT OAuth/UPST/RPST editors share the existing
single-domain session and reviewed-plan boundary. Each origin retains separate
capability drafts, selected snapshots and local visibility filters in memory.
Only the selected capability's known fields are managed; PATCH preserves other
settings. Compatible capabilities are nonexclusive. OAuth and UPST are reported
as compatible rather than artificially assigned an exclusive purpose.

The OCI runtime trust helper validates explicit user/resource impersonation,
SCIM row bindings, shared subject-type conflicts and narrow array removals.
Administrative tokens never enter plans, histories, profiles or protocol traces.
The existing ID-JAG policy verification remains in place; its reported live
removal issue is not presumed fixed by the UI work. See TRUST_CONFIGURATION.md.

### Implemented JWT → UPST exchange

The Token exchange area additionally supports OCI JWT → UPST as flow upst. It
reuses Source/Target drafts: Source prepares explicit Playground JWT acquisition,
Target supplies token exchange endpoint/client authentication. Browser key state
is module-local to upst.js and never enters the connection model or generic request
context. Only a validated public SPKI key is dispatched by backend/oauth/upst.py.
A distinct UPST result reads the provider token field; Bearer API testing, refresh
and administrative handoffs remain unavailable. Private-key export is an explicit
local download, and source authorization reloads deliberately do not preserve keys.

### UPST-signed OCI GET testing

components/oci-api-tester.js owns the separate collapsed UPST tester and its
page-memory request/result state. upst.js signs using its module-local CryptoKey,
bound to the exact issued result. No key crosses into a request payload or result.
resources/oci.py accepts only browser-signed GET fields and forwards using the
shared bounded API-response transport. OAuth Bearer testing remains independent.
Both hops join the UPST trace; token/signature echoes and Authorization are masked.
Request-signature references: [Oracle signing requirements](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm)
and [SDK security-token key identifier](https://github.com/oracle/oci-python-sdk/blob/master/src/oci/auth/signers/security_token_signer.py).

### Separate RPST runtime

UPST/RPST orchestration is shared by oci-exchange.js, instantiated separately in
upst.js and rpst.js. Each closure owns its key pair, request guards and exact
issued-result binding. The OCI API tester keeps a map of independent flow states
and signer callbacks. Token displays read the token field for both flows and
never expose either to bearer API testing or refresh. RPST-only parameters are
validated in rpst.js and backend/oauth/rpst.py; shared public-key/JWT validation
is in backend/oauth/oci_tokens.py. No runtime provider administration is invoked.
The RPST trust form remains resource-specific with reviewed administration.
