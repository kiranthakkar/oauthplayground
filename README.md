# OAuth Playground

OAuth Playground is a loopback-only developer utility for exercising OAuth and OpenID Connect token flows against an authorization server. It serves one local HTML page and relays token requests; it is intended for test credentials only.

## Features

- OIDC Authorization Code + PKCE, with state validation and a generated nonce.
- OAuth 2.0 Client Credentials (2-legged).
- Delegated Authorization Code + PKCE with custom scopes and additional authorization parameters (3-legged).
- RFC 8693 ID token → ID-JAG token exchange.
- JWT-bearer ID-JAG token → Access token exchange.
- Per-flow token responses: switching tabs shows only that tab's most recent response.
- Local encoded-token copy and optional JWT payload/header decoding. Decoding does not verify signatures.
- Session-only request trace with sensitive fields redacted by default.
- Encrypted saved connection profiles using OCI KMS through AgentSafe.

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
| `backend/shared/` | HTTPS validation, timestamps, errors and provider token transport. |
| `frontend/index.html`, `frontend/styles/` | Existing page markup and styling. |
| `frontend/js/` | Native JavaScript modules for startup, connections, flows, callbacks, token results and traces. |
| `tests/` | Isolated HTTP/storage checks and a frontend harness that loads the real ES modules. |

Start the app with the same command above; do not open the HTML directly from disk. Only individually listed frontend assets are public. Add a new browser module to `backend/http/routes.py` when it needs to be served; backend modules, configuration, tests, docs and mockups remain inaccessible.

The profile file format and encrypted keys are unchanged. Provider adapters, new storage models and provider-hop tracing remain later phases described in [ARCHITECTURE.md](ARCHITECTURE.md).

## Workspace navigation

- **Playground** contains OpenID Connect, Client Credentials and custom OAuth Authorization Code flows. They retain their existing request behavior and separate inputs/results.
- **Token Exchanges** contains ID token to ID-JAG and ID-JAG to access token. Select the connection for the current exchange step; provider support and trust configuration are still required.
- **Provider Configuration** is a placeholder for future provider administration. OCI IAM Domains and Okta are shown as planned integrations. This screen has no management connection, APIs or write actions.

Each protocol workspace remembers its last selected flow while the page is open. Switching areas preserves the shared connection, unsaved flow inputs and flow-specific results. Authorization callbacks reopen their originating grant flow.

The compact connection bar stays above the request form. **Edit connection** opens the shared editor; **Done** closes it without discarding edits or saving them. **New connection** resets the connection and opens the editor. Use **Save profile** to persist connection settings.

Results appear below the request form. **Clear tokens** removes the active flow's response, without clearing another flow's result or revoking tokens. Expand **Execution trace** at the bottom to inspect the existing browser requests and local relay responses. The trace is still session-only, separately clearable and redacted by default; provider-hop tracing has not been added.

## Configure a connection

Choose **Edit connection** in the connection bar to open settings shared by all five flows. A profile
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
Select the target domain's profile for an ID-JAG-to-access-token exchange.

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
| OIDC | Authorization Code + PKCE | ID token and Access token |
| 2-legged | Client Credentials | Access token |
| 3-legged | Custom Authorization Code + PKCE | Access token |
| ID token → ID-JAG token | RFC 8693 token exchange | ID-JAG token |
| ID-JAG token → Access token | JWT bearer grant | Access token |

The ID-JAG token exchange receives its result in the OAuth `access_token` field, but the UI correctly labels that result **ID-JAG token**. Each tab retains its own latest exchange result; tokens are never displayed in another tab's response panel.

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
- Traces redact secrets, tokens, authorization codes, PKCE verifiers, and nonces by default. The temporary **Show secrets** control overrides that redaction for the current browser session.
- Token responses are shown separately from traces so they can be copied or decoded locally.


## Verification

The regression checks use synthetic provider responses and an in-memory profile
store; they do not call OCI KMS or use real credentials:

    .venv-oauthplayground/bin/python -m unittest discover -s tests -v
    node tests/test_frontend.cjs

If your environment is named venv, use venv/bin/python instead. The frontend runner uses Node's VM-module support (verified on Node 24) and enables the required flag itself. No npm install is needed. For a real
provider test, run the server using your configured environment and load the
provider's metadata URL in the shared connection panel.
