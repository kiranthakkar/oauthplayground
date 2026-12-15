# OAuth Playground file guide

This guide explains the current modular application and identifies optional cleanup items. Use it to find the right file before making a change. The application runs locally with no frontend build step; Provider Configuration supports reviewed OCI IAM ID-JAG trust changes.

## Where to start reading

Follow these paths to understand one complete request:

- **Browser startup:** `frontend/index.html` → `frontend/js/main.js` → `frontend/js/app.js`.
- **Connection setup:** `frontend/js/connections.js` → `/api/discovery` or `/api/profiles` → `backend/http/handler.py` → discovery or profile services.
- **Token request:** `frontend/js/playground/requests.js` → token API → `backend/http/handler.py` → connection resolution → grant construction/client authentication → provider transport.
- **Trace:** browser execution ID and request → backend `TokenTrace` observations → versioned response envelope → grouped browser trace. OAuth token results are handled separately.
- **Authorization callback:** browser pending state → `frontend/js/playground/authorization.js` → state validation → original flow/workspace → code exchange.

## Root files and documentation

| File | Purpose |
| --- | --- |
| `server.py` | Small startup entry point. Starts the loopback HTTP server, selects the port and handles shutdown. Its name is retained; it no longer contains the whole backend. |
| `requirements.txt` | Pins the AgentSafe dependency, including its OCI support, for encrypted saved profiles. |
| `.gitignore` | Excludes virtual environments, bytecode, machine-local AgentSafe configuration, the encrypted store, profile index and lock/temp files. Local config/store files are untracked; historical commits are unchanged. |
| `README.md` | How to run and use the app, its supported flows, workspace navigation, encrypted profiles, tracing and verification commands. |
| `ARCHITECTURE.md` | Architecture decisions, module boundaries, extension strategy, data model, completed phases and work still planned. It is broader than this current-file inventory. |
| `FILE_GUIDE.md` | This file: what each project file does and which local items are optional or generated. |
| `AGENTS.md` | Repository instructions for coding agents: ownership, behavior invariants, storage/security rules and required checks. |
| `CLAUDE.md` | The corresponding contributor instructions for Claude-based tooling. It is not an application dependency or an old implementation. |

## Backend

### HTTP and paths

| File | Purpose |
| --- | --- |
| `backend/settings.py` | Anchors the frontend directory and local profile/store file paths to the project directory. |
| `backend/http/handler.py` | Receives HTTP requests, routes existing APIs, delegates application work and serializes responses/errors. It serves only allowlisted public assets. For token requests, it optionally returns trace metadata separately from provider JSON. |
| `backend/http/routes.py` | Explicit mapping of public URLs to the app shell, CSS and JavaScript files with their content types. Add a new browser module here if it must be served. It is not a directory-wide static-file rule. |

### OAuth and exchanges

| File | Purpose |
| --- | --- |
| `backend/oauth/discovery.py` | Fetches and validates HTTPS OpenID provider metadata. Enforces discovery redirect/size rules and resolves supported root-relative endpoint paths. Does not access encrypted profile storage. |
| `backend/oauth/device.py` | Builds the RFC 8628 device authorization POST using the configured HTTPS device endpoint and shared client authentication; validates optional extra parameters and protects protocol/authentication fields; token polling uses the normal grant builder. |
| `backend/oauth/grants.py` | Builds the final token request from the endpoint, flow parameters and client authentication. Constructs a request without sending it. |
| `backend/oauth/exchanges.py` | Builds the existing ID token → ID-JAG and ID-JAG → access token parameter sets. These are current protocol implementations, not provider administration adapters. |
| `backend/oauth/client_auth.py` | Applies HTTP Basic, request-body or public-client authentication to the outgoing token request. |

### Protected resource testing

| File | Purpose |
| --- | --- |
| `backend/resources/service.py` | Validates HTTPS API URLs and bearer tokens, executes GET through the no-redirect transport, bounds/sanitizes responses and reports actual API observations without profile access. |

### Connections and encrypted profiles

| File | Purpose |
| --- | --- |
| `backend/connections/schema.py` | Defines the existing profile schema version, public metadata fields, encrypted connection fields and required AgentSafe settings. |
| `backend/connections/storage.py` | Reads/writes the local profile index, opens AgentSafe, validates initialization and securely bootstraps an absent store. Also handles the supported legacy empty-store shape. |
| `backend/connections/service.py` | Lists, saves and deletes profiles; retains saved secrets when edits leave them blank; resolves effective token connection settings; and performs the existing safe migration of legacy profiles. HTTP details do not belong here. |

### Shared backend services

| File | Purpose |
| --- | --- |
| `backend/shared/transport.py` | Sends the constructed token request, reads provider responses and preserves their HTTP status/body. Supplies actual request/response observations when tracing is requested. Token redirects are reported rather than followed. |
| `backend/shared/tracing.py` | Holds one request's IdP observation: correlation ID, sanitized request/response, timing and outcome. Masks credentials, assertions and sensitive URL values. Does not persist a server-side trace history. |
| `backend/shared/urls.py` | Shared HTTPS URL validation for discovery, profile settings and token endpoints. |
| `backend/shared/clock.py` | Produces consistent UTC timestamps for profile updates and discovery snapshots. |
| `backend/shared/errors.py` | Defines the shared uninitialized-secret-store error used by storage and HTTP handling. |

### Python package markers

Each of the following is a small `__init__.py` package marker, not a duplicate implementation:

| File | Package |
| --- | --- |
| `backend/__init__.py` | Backend application package. |
| `backend/http/__init__.py` | HTTP handling package. |
| `backend/resources/__init__.py` | Protected resource testing package. |
| `backend/oauth/__init__.py` | OAuth/discovery/request-building package. |
| `backend/connections/__init__.py` | Profile and storage package. |
| `backend/shared/__init__.py` | Shared backend services package. |

Keep these markers as part of the chosen package structure.

## Frontend

### Shell and application wiring

| File | Purpose |
| --- | --- |
| `frontend/index.html` | The actual app shell: three-area navigation, shared connection editor, five operation forms, including unified OAuth/OIDC Authorization Code, OCI trust administration and collapsible trace container. |
| `frontend/styles/app.css` | Application styling: desktop/mobile layout, navigation, forms, disabled connection fields, token cards and grouped trace disclosures. |
| `frontend/js/main.js` | Browser entry point. Imports and calls application initialization. |
| `frontend/js/app.js` | Wires user controls to their owning modules, initializes the page, restores callbacks and starts profile/storage-status loading. |
| `frontend/js/workspace.js` | Renders workspace selection, sidebar groups and visibility of protocol/provider/trace areas. Defines which workspace contains each existing flow. |
| `frontend/js/state.js` | Shared navigation state: current workspace, current flow and the last selected flow in each protocol workspace. It is not a secret store. |

### Connection and browser helpers

| File | Purpose |
| --- | --- |
| `frontend/js/exchanges.js` | Wires source/target exchange requests, audience suggestions, Source-to-Playground OIDC preparation, Playground ID-token and ID-JAG handoffs, and local pasted-token decoding/clearing; independent of provider administration. |
| `frontend/js/connections.js` | Owns independent Playground/source/target connection drafts through one context-labelled editor, profile selection/save/delete, discovery loading/review, stale-response protection, applicability rules and compact connection summary. |
| `frontend/js/api.js` | Sends JSON POST requests to the local API and supports optional headers such as trace version/correlation. Callers handle response parsing and operation-specific errors. |
| `frontend/js/dom.js` | Shared element-selection, HTML-escaping and status-display helpers. |
| `frontend/js/session.js` | Reads JSON values from browser session storage with a fallback for absent/invalid data. |

### Flow execution and security

| File | Purpose |
| --- | --- |
| `frontend/js/playground/flows.js` | Reads active flow inputs, selects flows/workspaces, restores each area's selection and renders the flow guide and current result. Keeps the five operation keys separate. |
| `frontend/js/playground/authorization-options.js` | Owns OAuth/OIDC and optional S256 PKCE controls, scope normalization, callback option restoration and legacy pending-flow conversion. Client authentication stays in the connection module. |
| `frontend/js/playground/authorization.js` | Builds authorization redirects, saves pending PKCE/state/nonce settings, validates callbacks and initiates code exchange. Connects redirect/callback events to their parent trace. |
| `frontend/js/playground/device.js` | Owns page-memory device sessions, visible connection-validation feedback, optional initial-request parameters, safe verification links/user codes, interval/slowdown/backoff, expiry, cancellation, snapshot-based polling and per-flow token publication. |
| `frontend/js/playground/refresh.js` | Executes manual refresh against the issuing connection snapshot; handles rotation, omitted refresh tokens, failures, duplicate clicks and late-result guards. |
| `frontend/js/playground/requests.js` | Sends token/exchange requests through the relay, captures their originating flow and execution ID, unwraps the optional trace envelope and routes results to the proper flow. Only allowlisted returned token fields can be overlaid for explicit trace reveal. |
| `frontend/js/security/pkce.js` | Generates random values and the local S256 PKCE challenge. |
| `frontend/js/security/redaction.js` | Redacts trace/error display values and sensitive URL parameters. Credentials remain masked even when transient-value reveal is enabled. HTML escaping is handled separately by `dom.js`. |

### Results and trace components

| File | Purpose |
| --- | --- |
| `frontend/js/components/api-tester.js` | Owns the collapsed Test an API panel, per-flow URLs/responses, latest-token GET requests, async/clear guards and grouped API trace correlation. Receives token lookup through app wiring. |
| `frontend/js/components/tokens.js` | Owns per-flow token responses, token-card layouts, encoded-token copying, local JWT decoding, masked refresh-token display/reveal/copy, issuing connection snapshots and Clear tokens. Decoding does not verify a signature. |
| `frontend/js/components/trace.js` | Owns grouped trace history, authorization parents/exchange attempts, response-first size limits, oldest-exchange eviction, bounded redacted session persistence, expansion-state preservation, rendering, copying, reveal and Clear trace. Setup/navigation events are kept separate from the main flow rows. |

## Regression checks

These files are active tests for the new implementation. Old-looking names do not mean they test a discarded server or UI.

| File | Purpose |
| --- | --- |
| `tests/test_server.py` | Isolated HTTP/API regression checks for discovery, profiles, authentication, flows and static-file protection. Also supplies the synthetic provider, in-memory store and shared relay test helpers used by other test files. |
| `tests/test_device.py` | Covers optional discovery endpoints, encrypted endpoint storage, standard device requests/polls, authentication, saved-secret destination protection and device-code trace redaction. |
| `tests/test_resources.py` | Exercises API GET authentication, validation, JSON/text errors, redirects, redaction, response limits and independence from encrypted profiles. |
| `tests/test_storage.py` | Uses disposable files to verify AgentSafe bootstrap, private file permissions, legacy empty-store repair and migration failure/retry guarantees. |
| `tests/test_tracing.py` | Tests actual-hop trace observations, safe credentials, correlation, redirects, compatibility and distinct provider/local/network failures. Uses synthetic responses and the shared relay helpers. |
| `tests/test_frontend.cjs` | Loads the actual browser ES modules in isolated Node VMs and checks connection, flow, callback, token, navigation and trace behavior with a small DOM adapter. No build or npm dependency is required. |

## Local runtime and development files

The following files/directories are not obsolete source code. Their contents are intentionally not reproduced here.

| Item | Purpose and treatment |
| --- | --- |
| `.agentsafe/config` | Project-local AgentSafe/OCI KMS configuration. Keep it to retain the current encrypted-store connection. It is ignored and untracked; a sanitized config.example is provided. |
| `appconfig` | AgentSafe encrypted profile configuration. Keep it to retain saved connection details. It is ignored and untracked; do not overwrite it during source cleanup. |
| `profiles.json` | Local metadata/index for saved profiles. Connection details are in encrypted `appconfig`. It is ignored by Git but is still needed for existing saved profiles. |
| `.agentsafe/config.lock` | AgentSafe configuration coordination/locking file. This is generated runtime infrastructure, not old code. Leave it alone, especially while the app or AgentSafe CLI is running. |
| `appconfig.lock` | Encrypted-store coordination/locking file. A present lock file does not by itself prove an operation is active or stale. Leave it alone during normal cleanup. |
| `.venv-oauthplayground/` | Current Python environment with the pinned dependency. Keep it for local execution; deleting it requires recreating the environment and reinstalling dependencies. |
| `.git/` | Repository history, branches, index and local checkpoint commits. Keep it. |
| `__pycache__/` and nested backend/test `__pycache__/` directories | Generated Python bytecode, removed during this cleanup. Python recreates these directories when needed. They are already ignored and are not additional source implementations. |

Browser trace history and pending authorization state live in the browser's session storage, not in extra project files. Clearing source files does not clear those browser records.

## Cleanup audit

The audit found no unused application source files from the original single-file implementation:

- All 19 current browser JavaScript modules are reachable from `frontend/js/main.js`.
- All backend implementation modules are reachable from `server.py`; package markers support that structure.
- The old root-level `index.html` was already removed during extraction. The active shell is `frontend/index.html`.
- Root-level `server.py` is intentionally retained as the small entry point, not as a second backend.
- Legacy profile migration and empty-store compatibility code are deliberately retained to protect existing saved data. They are required by the contributor guide and covered by tests.
- Provider Configuration uses the active OCI IAM adapter and generic frontend administration module; retain these files.

Cleanup completed after the audit: the obsolete standalone mockup (`work/mockups/oauth-workspace.html`) and generated project bytecode caches were removed. The empty mockup/work directories were removed as well. The implemented frontend is now the UI reference. No active application source, configuration, saved profiles, lock files, virtual environment or Git history was removed. Python may recreate ignored bytecode caches during normal execution.

## Finding the right place for the next change

| Change | Start here |
| --- | --- |
| Navigation or workspace visibility | `frontend/js/workspace.js`, `frontend/js/playground/flows.js`, then shell/styles. |
| Connection/discovery/profile editor behavior | `frontend/js/connections.js`; backend discovery or profile service for server rules. |
| Token request parameters or authentication | `backend/oauth/device.py` | Builds the RFC 8628 device authorization POST using the configured HTTPS device endpoint and shared client authentication; validates optional extra parameters and protects protocol/authentication fields; token polling uses the normal grant builder. |
| `backend/oauth/grants.py`, `exchanges.py`, `client_auth.py`. Preserve browser payload/callback compatibility. |
| Trace request capture or credential protection | `backend/shared/tracing.py`, `transport.py`; keep observations tied to the actual request. |
| Trace presentation or retention | `frontend/js/components/trace.js`, `security/redaction.js`, styles. |
| Token cards, copying, decoding or clearing | `frontend/js/components/api-tester.js` | Owns the collapsed Test an API panel, per-flow URLs/responses, latest-token GET requests, async/clear guards and grouped API trace correlation. Receives token lookup through app wiring. |
| `frontend/js/components/tokens.js`. |
| A new public JavaScript module | Its owning frontend folder, imports, and the explicit allowlist in `backend/http/routes.py`. |
| Provider administration | Review `ARCHITECTURE.md` first. Its initial ID-JAG trust-pair adapter contract is implemented in backend/providers; broader management workflows remain planned. |

When adding, moving or removing project files, update this guide and README as appropriate. Follow `AGENTS.md` for verification and preservation rules.

## Provider administration files

| File | Purpose |
| --- | --- |
| `backend/providers/__init__.py` | Administration package boundary, independent from OAuth execution. |
| `backend/providers/registry.py` | Discovers trusted installed adapter files and validates contract versions/duplicate IDs. |
| `backend/providers/errors.py` | Safe management errors and provider status/request-ID diagnostics. |
| `backend/providers/client.py` | HTTPS management transport, domain-bound bearer credentials, bounded reads/pagination and credential-echo removal. |
| `backend/providers/service.py` | Expiring server-retained plans, current-state checks, duplicate/concurrent apply guards and per-domain outcomes. |
| `backend/providers/adapters/__init__.py` | Trusted adapter package discovery location. |
| `backend/providers/adapters/oci_iam.py` | OCI ID-JAG source/target trust schema, optional catalog reads and SCIM create/update operations. |
| `backend/http/provider_routes.py` | Administrative route dispatcher and exact Host/Origin/CSRF/request-size boundary. |
| `frontend/js/provider-configuration.js` | Provider descriptors, single-domain integration, Playground token handoff, authoritative review and legacy API/descriptor compatibility. |
| `tests/test_providers.py` | Synthetic management API, plan/concurrency/failure/credential tests and real local HTTP boundary checks. |
| `frontend/js/providers/trust-wizard.js` | Legacy Source/Target descriptor workflow compatibility; active OCI UI delegates domain sessions to domain-workspace.js. |
| `tests/test_trust_credentials.py` | Transient bearer plan isolation, retired saved-admin endpoint rejection and private-module boundaries. |

| New file | Purpose |
| --- | --- |
| backend/providers/adapters/_oci_source.py | Unified outbound Source field descriptors, bounded multi-client policies, optional settings, certificate normalization and guarded policy merging. Private helper excluded from adapter discovery. |
| frontend/js/providers/source-trust.js | Page-memory outbound policy editor, read-only population, original-row bindings and add/remove controls. |
| tests/test_source_creation.py | Synthetic complete Source creation, reviewed JSON/write equivalence, independent paired settings, certificate and validation regressions. |
| tests/fixtures/source-public.pem | Synthetic public-only test certificate for PEM/base64 input checks; no private key is retained. |


| Direction-aware editor file | Purpose |
| --- | --- |
| frontend/js/providers/directional-trust.js | One stable inbound/outbound form, independent management-domain drafts, disabled-field preservation and snapshot serialization. |
| backend/providers/adapters/_directional_trust.py | Bounded direction-specific request validation, authoritative snapshot checks, preservation of inactive settings and narrow reviewed operations. |
| tests/test_directional_trust.py | Synthetic inbound/outbound creates and edits, preservation of shared rows, snapshots, issuer changes and duplicate/preflight guards. |

The current OCI capability selects the direction-aware editor; older Source-form modules remain API/UI compatibility paths, hidden for this capability.

| Single-domain workflow file | Purpose |
| --- | --- |
| frontend/js/providers/domain-workspace.js | Page-memory provider/origin sessions, draft/token/list restoration, explicit reads and review/apply, cancellation and late-response guards. Uses the existing single-domain API envelope internally. |

The active OCI UI has one domain session selector and four explicit Playground trust token destinations. Cached-domain switching keeps the current capability and restores its own draft; legacy paired UI paths are hidden. Cancel restores loaded values or closes Create and cannot roll back Apply.

## Trust capability workspace

- `TRUST_CONFIGURATION.md`: field applicability, shared-record classification, management API semantics and documentation sources.
- `frontend/js/providers/trust-capabilities.js`: capability labels and compatible-configuration classification for OCI trust records.
- `frontend/js/providers/jwt-trust.js`: focused OAuth/UPST/RPST settings and structured impersonation/claim-rule controls.
- `backend/providers/adapters/_trust_capabilities.py`: trusted capability descriptors, validated JWT trust plans, precise client/rule removals and read-back matching.
- `tests/test_trust_capabilities.py`: synthetic capability, shared-setting preservation and uncertain-write regressions.

- `frontend/js/providers/service-users.js`: separate page-memory service-user list,
  creation review/outcome and impersonation policy dropdowns.
- `backend/providers/adapters/_service_users.py`: OCI-only filtered user reads,
  minimal reviewed creation, uniqueness preflight and response verification.
- `tests/test_service_users.py`: isolated service-user management regression tests.

- `frontend/js/upst.js`: Target-bound JWT-to-UPST requests, explicit Source/Playground
  handoffs and module-local WebCrypto keys with explicit private-key download.
- `backend/oauth/upst.py`: OCI exchange parameters and RSA public-key validation;
  never accepts a private workload key.
- `tests/test_upst.py` and `tests/fixtures/upst-public.pem`: synthetic protocol,
  tracing, validation and flow placement checks; fixture contains only a public key.

- `frontend/js/components/oci-api-tester.js`: collapsed UPST GET tester, request
  state, grouped API trace and stale-response suppression; holds no private key.
- `backend/resources/oci.py`: validates and forwards browser-signed HTTPS GETs,
  protecting signature/token values and reusing bounded API response handling.
- `tests/test_oci_api.py`: synthetic signed-GET forwarding, envelope validation,
  redaction, redirects, connection failures and response-size regression coverage.

- `frontend/js/oci-exchange.js`: common OCI token exchange, WebCrypto key and signing
  behavior; factory instances retain independent private state for each flow.
- `frontend/js/upst.js`: UPST-specific instance and compatibility exports.
- `frontend/js/rpst.js`: separate RPST instance and res_type/rpst_exp validation.
- `backend/oauth/oci_tokens.py`: common JWT and public SPKI validation/parameters.
- `backend/oauth/rpst.py`: RPST-only subtype, conditional JWT claim and lifetime
  checks; fixed RPST requested token type. UPST parameters stay independent.
- `tests/test_rpst.py`: synthetic RPST request construction, validation, tracing,
  conditional omission, UPST isolation and public/private asset checks.

- `frontend/js/jwt-oauth.js`: Target-bound JWT-to-OAuth exchange, Source/Playground handoffs, local decode and stale-response guards; reuses Bearer API testing.
- `backend/oauth/jwt_oauth.py`: fixed access-token exchange parameters, JWT/type/scope validation; no workload keys or trust mutations.
- `tests/test_jwt_oauth.py`: synthetic exchange, authentication, validation, trace and asset-boundary checks.

- `backend/oauth/authorization_context.py`: bounded expiring relay-memory credentials for sign-in, refresh and explicitly handed-off requests bound to the original connection; browser references contain no secret.
- `backend/providers/adapters/_trust_results.py`: separates reviewed trust requests from provider responses and saved read-back projections; verifies reviewed fields and retains uncertain outcomes.
- `tests/test_authorization_context.py`, `tests/test_relay_limits.py`, `tests/test_trust_results.py`: synthetic credential lifecycle, local-origin, size-limit and review/response/read-back consistency regressions.

- `backend/providers/adapters/_idjag_put.py`: complete ID-JAG trust/schema reads, recursive writable-field preservation, reviewed PUT construction and full preflight checks; private backend helper.
- `tests/test_idjag_put.py`: synthetic client additions, complete request preservation, schema/version conflicts and PUT read-back/uncertainty regressions.

- `.agentsafe/config.example`: placeholder-only INI example; actual local configuration is initialized separately and stays ignored.
- `tests/test_http_security.py`: foreign/malformed Host and Origin rejection, JSON-only POSTs, protected profile deletion, allowed IdP callback navigation and query-safe request/error logging.
