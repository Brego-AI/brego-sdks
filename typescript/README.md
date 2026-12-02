# Brego SDK for TypeScript

```bash
npm install @brego-ai/sdk
```

The partner connect flow for Node.js 22.18 or later, with no dependencies:
PKCE and the authorise URL, code exchange, refresh shared between concurrent
calls, revoke, typed API calls and webhook signature checks. Types come from
the published OpenAPI file.

```ts
import { BregoPartnerClient, createPkce, createState } from "@brego-ai/sdk";

const brego = new BregoPartnerClient({
  clientId: process.env.BREGO_CLIENT_ID!,
  clientSecret: process.env.BREGO_CLIENT_SECRET!,
  tokenStore, // { get(connectionId), set(tokens), delete(connectionId) } backed by your database
});

const { verifier, challenge } = createPkce();
const state = createState();
// Store verifier and state against the user's session, then redirect:
const url = brego.authorizeUrl({
  redirectUri,
  scopes: ["api:vehicle:read"],
  state,
  codeChallenge: challenge,
});

// In your callback, after checking state:
const connection = await brego.exchangeCode({
  code,
  redirectUri,
  codeVerifier: verifier,
});
const info = await brego.getConnection(connection.connectionId);
const vehicle = await brego.request(
  connection.connectionId,
  "GET",
  "/v1/vehicles",
  { query: { vrm: "AB12CDE" } },
);
```

`request` refreshes the access token before it expires. A `403` comes back
as a `BregoApiError`: if `getConnection` also fails, refresh once, and ask the
organisation to connect again if that fails too. Persist the tokens the store receives: each refresh returns a new
refresh token. See `examples/partner-connect` for a runnable app.

Refresh tokens are single use. One client refreshes each connection once at
a time. If several processes share the token store, add
`withLock(connectionId, fn)` to it: run `fn` while holding a lock they all
respect (a database row lock, for example) and return its result. Without it,
two processes can refresh together and one can store a refresh token that no
longer works, which ends the connection's tokens when it is next used.

Pass API paths that start with a single `/` (for example `/v1/vehicles`); anything else is refused, so a connection's token is only ever sent to the configured API.

If two approvals of the same connection are exchanged at once, the later one replaces the earlier tokens. The SDK saves exchanged tokens one connection at a time and never over stored tokens that still work while the new ones are refused; the exchange then returns the stored tokens. If Brego can't be reached to check which tokens work, nothing is overwritten and the exchange raises `BregoTokenCheckError`, carrying the new tokens in `tokens` and the stored ones in `stored`. The code that produced the new tokens can't be used again, so keep whichever set works once you can check. If Brego refuses both sets, nothing is saved and the exchange raises `BregoTokensRefusedError`: the connection was approved again or revoked, so read its tokens from your store again.

If your token store cannot save tokens Brego has just issued, the SDK retries a few times and then raises `BregoTokenStoreError`, carrying the new tokens in `tokens`. The code or refresh token that produced them can't be used again, so save those tokens yourself.
