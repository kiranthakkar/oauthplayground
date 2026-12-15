# OAuth Playground

A local developer tool for testing OAuth/OpenID Connect grants, token exchanges and OCI IAM Domain trust configuration. The browser talks to a Python relay bound to `127.0.0.1`; the relay calls HTTPS provider APIs. There is no frontend build step, and token acquisition uses direct HTTP APIs rather than the OCI SDK.

Use test clients and credentials. This MVP is a local development utility, not a hosted or multi-user service.

## Start here

- [Setup and first run](#setup-and-first-run)
- [Configure a connection](#configure-a-connection)
- [Supported flows](#supported-flows)
- [Token exchange walkthroughs](#token-exchange-walkthroughs)
- [Trust Configuration](#trust-configuration)
- [Optional encrypted saved profiles](#optional-encrypted-saved-profiles)
- [Traces and token handling](#traces-and-token-handling)
- [Known limitations](#known-limitations)
- [Troubleshooting](#troubleshooting)
- [Development and tests](#development-and-tests)

## Setup and first run

### Prerequisites

- Python **3.11 or newer** and a current browser with JavaScript and WebCrypto enabled.
- Network access to your test identity provider and APIs. VPN/proxy requirements depend on your environment.
- A registered test client with the grants, scopes, redirect URI and client authentication appropriate to your test.
- **Optional:** an OCI configuration profile, Vault crypto endpoint, KMS key and permission to use that key for encrypted saved connections.
- **For frontend regression tests only:** Node.js; the runner is verified on Node 24. No npm install is needed.

### Install and start

```sh
git clone https://github.com/kiranthakkar/oauthplayground.git
cd oauthplayground
python3 -m venv .venv-oauthplayground
.venv-oauthplayground/bin/python -m pip install -r requirements.txt
.venv-oauthplayground/bin/python server.py
```

If you already have a checkout, start from its directory and skip cloning. The pinned dependency is `agentconfigsafe[oci]==0.2.0`. Installing it is required; configuring OCI storage is optional for unsaved flows.

Open [http://localhost:5177](http://localhost:5177). Keep the server terminal open; press **Ctrl+C** to stop it. These commands use the virtual environment directly, so activation is unnecessary.

For Authorization Code, register `http://localhost:5177` as a redirect URI on the provider's client and use that exact value in the connection editor. Hostname, port and path must match; do not switch between `localhost` and `127.0.0.1` during sign-in.

To use another local port:

```sh
PORT=5178 .venv-oauthplayground/bin/python server.py
```

Then open [http://localhost:5178](http://localhost:5178) and register/use the corresponding redirect URI. Do not open `frontend/index.html` directly from disk.

### First token without saved profiles

1. Open **Playground → Client Credentials** and **Edit connection**.
2. Load your provider's full HTTPS OpenID configuration URL, or choose **Manual endpoints (Advanced)** and enter the HTTPS token endpoint.
3. Enter the registered client ID, client secret and client authentication method. Choose the method your provider/client supports.
4. Close the editor with **Done**, enter the required scopes and request a token.
5. Inspect the result and **Execution trace**. With a bearer access token, expand **Test an API** to send an HTTPS GET.

Saving a profile is not required for this walkthrough. Provider errors remain visible in the response and trace.

## Configure a connection

A connection represents one authorization server and one registered client. **Playground** has one connection; **Token exchange** has independent **Source** and **Target** connections. All use the same optional saved-profile collection. A saved profile has no permanent source/target role.

1. Open **Edit connection**, **Edit source** or **Edit target**.
2. In discovery mode, enter a full HTTPS metadata URL, such as `https://issuer.example.com/.well-known/openid-configuration`, then select **Load configuration**.
3. Check the issuer and discovered endpoints. Enter the client ID, authentication method, secret when required, and redirect URI for Authorization Code.
4. Optionally name and **Save profile** after configuring encrypted storage. **Done** closes the editor without saving or discarding edits.

Client authentication supports **HTTP Basic**, **request body**, or **public client/no secret**. It is independent of PKCE: a confidential client can use both a secret and PKCE. Register the same combination with your provider.

Discovery is the default; manual endpoints remain available for advanced tests. Unneeded authorization/redirect fields are disabled for token-only flows. Their values remain available for other flows. Discovered core endpoints stay read-only.

Loading a saved profile uses its saved endpoint snapshot without refreshing discovery. **Refresh provider configuration** fetches metadata again; changed issuer/endpoints require explicit acceptance and saving. Changing the metadata URL requires successfully loading it before saving or running a flow. If a saved connection's destination/client changes, re-enter its secret or explicitly save the edited connection before reusing its stored secret.

Profiles save provider/client settings, not scopes, prompt, nonce, PKCE options, additional parameters or pasted tokens. Saved connections can be deleted in Playground or the connection editor; deletion affects the shared saved reference, not the remote client or issued tokens.

## Supported flows

| Workspace | Flow | Required inputs beyond connection settings | Result |
| --- | --- | --- | --- |
| Playground | Authorization Code — OAuth or OIDC | Redirect URI, scopes; optional PKCE and authorization options | Access token; ID token for OIDC when returned |
| Playground | Client Credentials | Scopes required by the provider | Access token |
| Playground | Device Authorization (RFC 8628) | Device authorization endpoint; scopes and optional extra parameters | Access token; ID/refresh tokens when returned |
| Token exchange | ID token → ID-JAG | Source ID token, scopes/resource as configured; optional audience | ID-JAG returned in `access_token` |
| Token exchange | ID-JAG → Access token | ID-JAG, Target connection, target scopes | Access token |
| Token exchange | JWT → OAuth access token | Source JWT, Target connection, target scopes | Bearer access token |
| Token exchange | JWT → UPST | Source JWT, Target connection, workload public key | OCI User Principal Session Token |
| Token exchange | JWT → RPST | Source JWT, Target connection, workload public key; `res_type` in request or JWT | OCI Resource Principal Session Token |

The OAuth/OIDC grants use protocol-based requests; actual support and policies vary by provider. ID-JAG needs provider support and trust. JWT → OAuth, UPST and RPST currently use OCI-specific exchange contracts; they are not advertised as universal IdP features.

### Authorization Code

Defaults to **OIDC with S256 PKCE**. OAuth/OIDC and PKCE on/off are separate from client authentication. Public client with PKCE disabled is available for testing and displays a warning. State is validated on callback. OIDC adds `openid` and exposes nonce/prompt options; provider support determines accepted values.

### Device Authorization

Discovery loads `device_authorization_endpoint` when advertised. Otherwise enter the documented HTTPS device endpoint in the connection editor, without switching away from discovery. This optional endpoint does not invalidate discovery for the other endpoints. Re-enter the secret before sending it to a changed saved destination.

Select **Request device code**, visit the displayed verification page and enter the user code. Polling waits for the provider interval (5 seconds by default), adds 5 seconds on `slow_down`, and backs off on connection failures. It stops on success, denial, expiry, other errors or **Stop polling**. Switching tabs does not retarget the session; reload stops it.

For OCI IAM Domains, the optional **Additional device authorization parameters** section can contain:

```text
response_type=device_code
```

Extras are `key=value` lines applied only to the initial device request, not polling, refresh or profiles. Duplicate/malformed fields and authentication/grant overrides are rejected.

### Refresh and API testing

A returned refresh token enables **Refresh access token**. Refresh uses the issuing connection snapshot and original client authentication, handles rotation, and joins the originating trace. Failed refreshes preserve prior tokens; `invalid_grant` requires new authorization. Refresh-token issuance and consent are provider-specific; `offline_access` alone does not guarantee a refresh token.

**Test an API** sends GET with the active flow's latest bearer access token. **Test an OCI API**, available for UPST/RPST, signs GET in the browser with the matching generated private key. Both use an HTTPS relay, show bounded sanitized responses, do not follow redirects, and append to the originating trace. ID tokens and intermediate ID-JAG tokens are not bearer API credentials.

## Token exchange walkthroughs

### ID token → ID-JAG → access token

1. Save/select two connections, or enter unsaved drafts: **Source** issues the ID-JAG; **Target** redeems it.
2. Obtain an ID token through Playground OIDC. Use its token menu to hand it to ID-JAG exchange, or paste a token acquired elsewhere. **Get ID token via Playground** prepares Source settings without starting sign-in.
3. On **ID token → ID-JAG**, review Source, scopes and resource. Audience is optional, distinct from resource, and omitted when blank. **Use target issuer** fills it explicitly if appropriate for the provider.
4. Exchange, then use the continuation action to copy the ID-JAG into **ID-JAG → Access token**.
5. Review Target and its scopes before exchanging. Test the resulting bearer token against the intended API.

Provider trust and client permissions must already be configured. Source allow-lists do not grant Target permissions. Source and Target credentials are not copied between each other during token handoff.

### JWT → OAuth access token

Obtain a signed JWT using Source through Playground, or paste one directly. Only **Target** supplies receiving-domain credentials. Enter target scopes and exchange. The advanced subject-token setting supports OCI's `jwt` value or the standard JWT URN. This exchange needs no workload key and offers the bearer API tester.

### JWT → UPST / RPST

Use the matching exchange screen and Target OCI connection. Source is only for optional JWT acquisition; a pasted JWT needs no Source connection. The JWT's exact `iss` must match the target trust's issuer.

After returning from sign-in, generate an RSA 2048 key pair in the browser, or paste an RSA public key in PUBLIC KEY PEM/base64 SPKI format. The relay sends `public_key` as base64 SPKI without PEM headers or line breaks. The trust's issuer-verification key is separate from this workload key.

For RPST, set `res_type` to the trust's `impersonatingResource`, or leave it blank if present in the JWT. Optional `rpst_exp` accepts 20–720 minutes; blank omits it.

UPST and RPST have independent keys, results and API-test state. Their tokens are displayed by default. Private keys remain in page memory unless explicitly downloaded; they never enter profiles, relay requests or traces. Reload, clearing tokens or replacing the key loses the usable generated key/result. A pasted public key can obtain a token but cannot sign in-app API tests because private-key import is not supported. Configure OCI IAM authorization separately: obtaining a principal token does not itself grant resource access.

## Trust Configuration

Select **OCI IAM Domains** in the left provider selector, then choose a capability. Other provider administration adapters are not included in this MVP.

| Capability | Purpose and principal fields |
| --- | --- |
| ID-JAG outbound | Issue ID-JAG: `idJagEnabled`, client policy rows, permitted scopes/resources and optional audiences. New trusts also need a verification key source, even though outbound issuance does not use it. |
| ID-JAG inbound | Redeem ID-JAG: trusted issuer/key, target client IDs, accepted source cross-domain client IDs and subject mapping. New requests omit `subjectType`; edits preserve its saved value or absence. |
| JWT → OAuth / UPST | One combined User trust form: issuer/key, allowed OAuth clients, user mapping or explicitly enabled service-user impersonation. Runtime exchange screens remain separate. |
| JWT → RPST | Resource trust: issuer/key, explicit resource impersonation, resource subtype and optional workload claim validation/propagation. |

These are capability views of shared trust records. A compatible record can appear in multiple views. **Include all trusts** reveals other loaded records locally so you can select an existing issuer trust and add the intended capability instead of creating a duplicate. Common-field edits can affect every use of that record. User-based OAuth/UPST and Resource-based RPST are not interchangeable; conflicting subject types are rejected.

### Administrative token

The domain/access strip collapses after activation; expand **Change** to edit the domain or token. Closing it retains edits without dispatching requests. Connection errors reopen it when credentials are needed.

Enter the domain's HTTPS origin and paste an authorized admin access token, or choose **Get admin token via Playground**. That action selects Client Credentials without requesting a token or overwriting Playground settings. Review the client/scopes, obtain the token yourself, then choose its **Use token → Trust configuration** destination. **Service users** has its own destination.

Handoffs use the issuing connection's domain snapshot, confirm replacement of a different cached token, and never send management requests automatically. Trust setup neither acquires nor refreshes tokens. Required permissions depend on the requested operation; the application does not grant roles. Service-user creation follows the documented Identity Domain Administrator setup; see the detailed trust guide.

### Create, edit, review and apply

1. Enter the domain/token or select a cached domain. **Load trusts** explicitly reads the list; **Create new trust** opens a local draft. Typing or switching views sends no request.
2. Selecting a trust opens the same populated form used for editing, with controls read-only until you choose Edit. The trust table stays on the browse screen; saved JSON remains collapsed in the form. Choose **Edit selected trust**, **Duplicate as new** or **Create new trust**. Duplicates need a new name and start inactive.
3. Fill the capability-specific fields. **Back to trusts** keeps the draft; **Resume draft** restores it. Domain/capability switching preserves each draft and browse/detail view. Unrelated existing settings are preserved. Inbound ID-JAG edits preserve `subjectType=User` needed by shared OAuth/UPST trusts.
4. Prepare and review. Preparation performs reads only and retains an authoritative server plan for 15 minutes. Review the field-change summary first; expand **Technical details** for **Full JSON request** and **Expected trust configuration JSON**, then acknowledge before Apply.
5. Apply rechecks the loaded snapshot and uses version preconditions when available. It records the provider write response and reads back the saved trust to verify reviewed fields. **Load trusts** explicitly reconciles the editor afterward.

ID-JAG updates review a full writable PUT body, preserving unedited settings. OAuth/UPST and RPST use PATCH operation lists. These requests and the saved trust can differ: provider IDs, metadata, defaults and unchanged fields can appear in saved output. Review preserves the original request separately from **Provider write response JSON · trust fields** and **Saved trust JSON · read back**.

**Cancel** restores the loaded baseline or closes a new draft. **Clear selection / Clear form** closes only the current form, confirming before discarding changes; domain, token, other drafts and history remain. Neither can undo an already submitted Apply.

**Delete selected trust** deletes the entire record, including other capabilities. Its review identifies the issuer/domain and detected uses, warns of shared impact and requires acknowledgement. It does not force-delete references.

There is no cross-domain transaction, automatic rollback or automatic retry of uncertain writes. A mismatched/failed read-back is **unknown**, even after an accepted write. Explicitly reload and reconcile before preparing again.

### Service users

Service users are managed separately from trust editing. Explicitly load the active domain's service users, then **Create new service user** to enter a username and review creation. Browsing, creation, review and results occupy separate screens. **Back to service users** retains a creation draft or review; **Resume** returns to it. JSON stays under collapsed technical details. The application creates no password, memberships or permissions and does not convert ordinary users. OAuth/UPST impersonation rules select an explicitly loaded service user from a dropdown; creation does not automatically change any trust. RPST uses resource impersonation instead.

For required/optional fields, filtering rules, API operations and implementation source references, see [TRUST_CONFIGURATION.md](TRUST_CONFIGURATION.md).

## Optional encrypted saved profiles

Unsaved flows work without configured AgentSafe storage. Saving/loading/deleting profiles requires an OCI profile with access to your Vault crypto endpoint and KMS key. Run initialization **from this checkout's directory**:

```sh
.venv-oauthplayground/bin/agentsafe init --profile DEFAULT \
  --crypto-endpoint 'https://YOUR-VAULT-CRYPTO-ENDPOINT' \
  --key-id 'YOUR-KMS-KEY-OCID'
```

Replace the placeholders and use your actual OCI profile name. See [the sanitized configuration example](.agentsafe/config.example). Initialization writes your own `.agentsafe/config`. The app requires `profile`, `crypto_endpoint` and `key_id`; it creates a secure empty `appconfig` store when configuration is valid and the store is absent.

| Local data | Contents and lifetime |
| --- | --- |
| `profiles.json` | Saved profile IDs, names and timestamps; no connection secrets. |
| `appconfig` | OCI KMS-encrypted connection blobs, including client secrets. |
| `.agentsafe/config` | Project-local OCI profile, crypto endpoint and key configuration. |
| Browser page memory | Token results, admin tokens, trust drafts, Source/Target drafts and generated private keys. Reload loses these. |
| Browser session storage | Redacted trace history and pending authorization settings/opaque credential references; no typed client secret. |
| Relay memory | Expiring review plans and connection-bound authorization credential contexts; restart loses these. |

Treat the local storage files as machine-specific. `.agentsafe/config`, `appconfig`, `profiles.json` and their lock files are ignored by Git. Initialize your own configuration and let AgentSafe create the empty store; no actual profiles, secrets or encrypted connection blobs belong in a release. Removing previously tracked files preserves them on disk but does not remove old copies from Git history. Review historical copies before public sharing; coordinate any history rewrite with the repository owner. Lock files coordinate storage writes and are not connection profiles.

Typed Authorization Code secrets are retained in bounded relay memory for the redirect: pending contexts expire after 15 minutes, and successful contexts after 12 hours of inactivity. Only an opaque reference is stored with callback settings. Expiry/restart requires new sign-in; saving a temporarily retained secret requires explicit reentry. Saved-profile secrets are never returned to the browser.

## Local HTTP API boundary

Run the app through its exact localhost or 127.0.0.1 origin and port. Every request
requires a local Host header. API reads reject foreign origins and cross-site
fetches; POST/DELETE requests require the app's exact Origin, and POST requests
must use application/json. Provider administration additionally requires its CSRF
header. These checks do not add permissive CORS. IDP callback navigation to the
local app remains allowed. Manual curl/API callers must supply the matching
Origin header for POST and DELETE. Server request logs omit query strings,
including authorization codes and state.

## Traces and token handling

Each grouped exchange captures two request/response pairs:

1. **Browser ↔ local relay**: the local API request and reply.
2. **Local relay ↔ IdP/API**: the actual dispatched upstream request and response, observed in Python.

The upstream hop appears first for readability; expand **Show browser ↔ relay details** to inspect the other pair. This checkbox controls visibility only. **Reveal tokens & codes** is independent; secrets, private keys and real Authorization headers remain masked. Token navigation, refresh and API tests remain associated with their initiating flow even when you switch screens.

For `application/x-www-form-urlencoded`, trace `parameters` are decoded form-body key/value pairs, not URL query parameters. A copied trace is diagnostic JSON, not an executable curl/Postman request; reconstruct the method, headers and correctly encoded body, supplying your own credentials. The browser redirect's actual `/authorize` HTTP response is not intercepted by the local relay.

Persisted traces are always redacted. **Copy trace** follows the current reveal setting for values still available in page memory. Retention is bounded to 100 flow/event entries, 20 exchanges per group, 512 KiB total and 64,000 serialized characters per group. Large response bodies are trimmed first, then older completed exchanges; unusually large individual requests may also be bounded.

**Clear tokens** affects only the active flow and its API test; it does not revoke remote tokens. **Clear trace** removes history without clearing token cards. Local JWT decoding does not verify signatures or establish token validity. Callback state is validated; ID-token nonce validation and signature validation are not implemented.

## Known limitations

- **Local use only:** no remote hosting, multi-user isolation or shared-server deployment support.
- **Provider support varies:** grants, prompts, scopes, refresh issuance and trust schema fields depend on client registration and the deployed provider version. Protocol-shaped requests do not guarantee support.
- **OCI administration only:** no Okta/other-provider management adapter, automatic runtime-client creation, resource/scope creation or role assignment. Service-user creation is the separate reviewed exception.
- **ID-JAG update verification:** Updates now use full-resource PUT after a successful disposable-trust test, because OCI accepted earlier PATCH requests while retaining policies. ID-JAG inbound and outbound updates were confirmed working in live user testing. Preparation also requires full trust and schema reads to preserve settings safely. Read-back mismatches remain unknown and are never retried automatically.
- **Shared-trust boundaries:** inbound ID-JAG preserves existing OAuth/UPST subject settings. UPST/User and RPST/Resource cannot be configured together by changing one trust's subject type. Further ID-JAG/RPST coexistence work is deferred.
- **Temporary state:** full reload/sign-in navigation can lose unsaved drafts/results/admin tokens and browser keys. Pending authorization restores saved Source/Target profile selections after a valid callback; it does not persist every exchange draft. Generate workload keys after returning from sign-in.
- **Storage:** encrypted profiles currently depend on OCI KMS/AgentSafe; there is no alternate local encryption backend. Local config/store files are ignored and excluded from new commits; earlier Git history may still contain historical copies.
- **Authentication and testing:** no `private_key_jwt` client authentication yet; API testers are GET-only; no private-key import or SDK signer. External IAM permissions are still required for signed OCI API access.
- **Diagnostics:** traces are bounded, redacted and omit the actual `/authorize` request/response. Token decoding is inspection only, not cryptographic verification.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Address already in use / cannot bind | Stop the earlier server terminal with Ctrl+C, or choose another `PORT` and update the redirect URI. |
| Profiles unavailable / AgentSafe initialization error | Unsaved flows still work. Check project-local initialization, OCI profile credentials, KMS permissions and network access. |
| Load configuration fails | Use the full HTTPS metadata document URL; check VPN/proxy, certificate trust and provider reachability. If using manual endpoints, verify them against your provider. |
| Connection editor opens instead of running | Read its validation message. A changed metadata URL must be loaded; required endpoints/client settings must be present. |
| Device endpoint missing from metadata | Enter its documented HTTPS URL in Edit connection. For OCI, add `response_type=device_code` to initial device parameters. |
| `invalid_client` / provider 401 | Check the receiving client ID, secret, registered authentication method and enabled grant. Target credentials authenticate exchange requests. |
| ID-JAG rejects audience or prompt | Audience requirements and accepted prompt values are provider-specific. Blank audience is omitted; inspect the provider response rather than assuming a universal value. |
| Trust not listed in a capability | Select Include all trusts. Classification uses loaded fields and is not an exclusive trust-purpose label. |
| Exchange uses the wrong issuer | Decode the pasted source JWT locally and compare its exact `iss` with the target trust. Do not accidentally use a Target-domain admin token as the Source JWT. |
| Apply is unknown or conflicts with a changed trust | Do not retry blindly. Load trusts, inspect saved JSON, reconcile and prepare a fresh review. |
| Test API returns 401/403 | Check token audience/scopes and API authorization. For OCI, use the matching generated workload key and required tenancy policies. |
| Key/token/draft disappears after sign-in | Redirects reload the page. Use saved Source/Target connections for restoration; generate workload keys after returning. |

## Development and tests

The backend uses Python modules and the frontend native ES modules, without a framework/build step.

| Location | Responsibility |
| --- | --- |
| `server.py` | Loopback startup; default port 5177 with `PORT` override. |
| `backend/http/` | HTTP routes, management boundaries and explicit public-asset allowlist. |
| `backend/oauth/` | Discovery, grant/exchange construction, client authentication and temporary authorization contexts. |
| `backend/connections/` | Encrypted saved profiles and migration. |
| `backend/providers/` | Provider adapters, administrative reads, reviewed plans, apply and verification. |
| `backend/shared/` | URL validation, bounded transport, errors and trace sanitization. |
| `frontend/` | Workspace UI, connections, flow results, trust forms and traces. |
| `tests/` | Isolated backend and frontend regressions using synthetic provider responses. |

See [FILE_GUIDE.md](FILE_GUIDE.md) for individual files, [ARCHITECTURE.md](ARCHITECTURE.md) for design context, and [AGENTS.md](AGENTS.md) for contributor requirements. Only explicitly allowlisted frontend assets are served; backend code, docs and local storage are not public HTTP files.

Run from the repository root:

```sh
.venv-oauthplayground/bin/python -m unittest discover -s tests -v
node tests/test_frontend.cjs
node --input-type=module --check < frontend/js/main.js
.venv-oauthplayground/bin/python -m py_compile server.py
.venv-oauthplayground/bin/python -m compileall -q backend
```

Use your environment's actual path if named differently. The frontend runner enables Node's VM-module flag itself. Tests do not use real OCI credentials or contact live management APIs. The preceding MVP checkpoint passed **237 backend tests** and **289 frontend checks**; these counts describe that checkpoint, not a substitute for running the current suite. Live-provider smoke tests are separate from synthetic regression coverage.
