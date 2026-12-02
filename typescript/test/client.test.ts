import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { describe, it } from "node:test";
import {
  BregoApiError,
  BregoOAuthError,
  BregoPartnerClient,
  BregoTokenCheckError,
  BregoTokenStoreError,
  BregoTokensRefusedError,
  type ConnectionTokens,
  createPkce,
  verifyWebhookSignature,
} from "../src/index.ts";

const memoryStore = () => {
  const tokens = new Map<string, ConnectionTokens>();
  return {
    tokens,
    get: async (id: string) => tokens.get(id),
    set: async (value: ConnectionTokens) => {
      tokens.set(value.connectionId, value);
    },
    delete: async (id: string) => {
      tokens.delete(id);
    },
  };
};

const tokenBody = (n: number, expiresIn = 3600) => ({
  access_token: `bat_live_${n}`,
  refresh_token: `brt_live_${n}`,
  expires_in: expiresIn,
  scope: "api:vehicle:read",
  connection_id: "c1",
  organization_id: "o1",
});

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

describe("BregoPartnerClient", () => {
  it("builds the authorise URL with PKCE", () => {
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: memoryStore(),
    });
    const { verifier, challenge } = createPkce();
    assert.equal(
      challenge,
      createHash("sha256").update(verifier).digest("base64url"),
    );
    const url = new URL(
      client.authorizeUrl({
        redirectUri: "https://app.example.com/cb",
        scopes: ["api:vehicle:read"],
        state: "s",
        codeChallenge: challenge,
      }),
    );
    assert.equal(
      url.origin + url.pathname,
      "https://api.brego.io/v1/oauth/authorize",
    );
    assert.equal(url.searchParams.get("code_challenge_method"), "S256");
    assert.equal(url.searchParams.get("client_id"), "pca_x");
  });

  it("exchanges a code with Basic auth and stores the tokens", async () => {
    const store = memoryStore();
    const calls: RequestInit[] = [];
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (_url, init) => {
        calls.push(init!);
        return json(200, tokenBody(1));
      },
    });
    const tokens = await client.exchangeCode({
      code: "code",
      redirectUri: "https://app.example.com/cb",
      codeVerifier: "v",
    });
    assert.equal(tokens.accessToken, "bat_live_1");
    assert.equal(store.tokens.get("c1")?.refreshToken, "brt_live_1");
    assert.equal(
      (calls[0].headers as Record<string, string>).Authorization,
      `Basic ${Buffer.from("pca_x:pcs_x").toString("base64")}`,
    );
    assert.match(String(calls[0].body), /grant_type=authorization_code/);
  });

  it("does not let an older exchange overwrite newer tokens that work", async () => {
    const store = memoryStore();
    const newer = {
      accessToken: "bat_live_2",
      refreshToken: "brt_live_2",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    };
    await store.set(newer);
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url, init) => {
        if (String(url).endsWith("/v1/oauth/token")) {
          return json(200, tokenBody(1));
        }
        // The first exchange's tokens were replaced by the second approval.
        const auth = (init?.headers as Record<string, string>).Authorization;
        return auth === "Bearer bat_live_2"
          ? json(200, { connectionId: "c1" })
          : json(403, {
              message:
                "The access token is invalid, expired or revoked. Refresh it and try again.",
            });
      },
    });
    const result = await client.exchangeCode({
      code: "older",
      redirectUri: "https://app.example.com/cb",
      codeVerifier: "v",
    });
    assert.equal(result.accessToken, "bat_live_2");
    assert.equal(store.tokens.get("c1")?.accessToken, "bat_live_2");
  });

  it("overwrites nothing when it can't check which tokens work", async () => {
    const store = memoryStore();
    const stored = {
      accessToken: "bat_live_2",
      refreshToken: "brt_live_2",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    };
    await store.set(stored);
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url) => {
        if (String(url).endsWith("/v1/oauth/token")) {
          return json(200, tokenBody(1));
        }
        throw new Error("network down");
      },
    });
    await assert.rejects(
      client.exchangeCode({
        code: "older",
        redirectUri: "https://app.example.com/cb",
        codeVerifier: "v",
      }),
      (error: unknown) =>
        error instanceof BregoTokenCheckError &&
        error.tokens.accessToken === "bat_live_1" &&
        error.stored.accessToken === "bat_live_2",
    );
    assert.equal(store.tokens.get("c1")?.accessToken, "bat_live_2");
  });

  it("does not take a 403 for another reason as proof the stored tokens are old", async () => {
    const store = memoryStore();
    await store.set({
      accessToken: "bat_live_2",
      refreshToken: "brt_live_2",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url) =>
        String(url).endsWith("/v1/oauth/token")
          ? json(200, tokenBody(1))
          : json(403, {
              message:
                "This partner app is suspended, so its connections cannot call the API.",
            }),
    });
    await assert.rejects(
      client.exchangeCode({
        code: "older",
        redirectUri: "https://app.example.com/cb",
        codeVerifier: "v",
      }),
      BregoTokenCheckError,
    );
    assert.equal(store.tokens.get("c1")?.accessToken, "bat_live_2");
  });

  it("saves nothing when Brego refuses both the new and the stored tokens", async () => {
    const store = memoryStore();
    await store.set({
      accessToken: "bat_live_2",
      refreshToken: "brt_live_2",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url) =>
        String(url).endsWith("/v1/oauth/token")
          ? json(200, tokenBody(1))
          : json(401, { message: "Unauthorised" }),
    });
    await assert.rejects(
      client.exchangeCode({
        code: "older",
        redirectUri: "https://app.example.com/cb",
        codeVerifier: "v",
      }),
      BregoTokensRefusedError,
    );
    assert.equal(store.tokens.get("c1")?.accessToken, "bat_live_2");
  });

  it("keeps stored tokens it can't check when the new ones are refused", async () => {
    const store = memoryStore();
    await store.set({
      accessToken: "bat_live_2",
      refreshToken: "brt_live_2",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url, init) => {
        if (String(url).endsWith("/v1/oauth/token")) {
          return json(200, tokenBody(1));
        }
        const auth = (init?.headers as Record<string, string>).Authorization;
        return auth === "Bearer bat_live_2"
          ? json(503, { message: "Unavailable" })
          : json(401, { message: "The access token is invalid" });
      },
    });
    const result = await client.exchangeCode({
      code: "older",
      redirectUri: "https://app.example.com/cb",
      codeVerifier: "v",
    });
    assert.equal(result.accessToken, "bat_live_2");
  });

  it("removes a connection's tokens once it is revoked", async () => {
    const store = memoryStore();
    await store.set({
      accessToken: "bat_live_1",
      refreshToken: "brt_live_1",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async () => new Response(null, { status: 200 }),
    });
    await client.revoke("c1");
    assert.equal(store.tokens.has("c1"), false);
  });

  it("revokes after a refresh in progress, so the refreshed tokens are not kept", async () => {
    const store = memoryStore();
    await store.set({
      accessToken: "bat_live_1",
      refreshToken: "brt_live_1",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    let releaseRefresh: () => void = () => undefined;
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url) => {
        if (String(url).endsWith("/v1/oauth/token")) {
          await new Promise<void>((resolve) => (releaseRefresh = resolve));
          return json(200, tokenBody(2));
        }
        return new Response(null, { status: 200 });
      },
    });
    const refreshing = client.refresh("c1");
    const revoking = client.revoke("c1");
    await new Promise((resolve) => setTimeout(resolve, 0));
    releaseRefresh();
    await refreshing;
    await revoking;
    assert.equal(store.tokens.has("c1"), false);
  });

  it("refreshes an expiring token once, sharing it between concurrent calls", async () => {
    const store = memoryStore();
    await store.set({
      accessToken: "bat_live_old",
      refreshToken: "brt_live_old",
      expiresAt: Date.now(),
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    let refreshes = 0;
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url, init) => {
        if (String(url).endsWith("/v1/oauth/token")) {
          refreshes++;
          await new Promise((resolve) => setTimeout(resolve, 5));
          return json(200, tokenBody(2));
        }
        const auth = (init!.headers as Record<string, string>).Authorization;
        return auth === "Bearer bat_live_2"
          ? json(200, { connectionId: "c1" })
          : json(403, { message: "Forbidden" });
      },
    });
    const results = await Promise.all([
      client.getConnection("c1"),
      client.getConnection("c1"),
    ]);
    assert.deepEqual(results, [{ connectionId: "c1" }, { connectionId: "c1" }]);
    assert.equal(refreshes, 1);
    assert.equal(store.tokens.get("c1")?.refreshToken, "brt_live_2");
  });

  it("refreshes once across clients sharing a store with a lock", async () => {
    const store = memoryStore();
    let held = Promise.resolve();
    const shared = {
      ...store,
      // A lock every client respects, as a database row lock would be.
      withLock: async <T>(_id: string, fn: () => Promise<T>) => {
        const previous = held;
        let release!: () => void;
        held = new Promise<void>((resolve) => (release = resolve));
        await previous;
        try {
          return await fn();
        } finally {
          release();
        }
      },
    };
    await store.set({
      accessToken: "bat_live_old",
      refreshToken: "brt_live_old",
      expiresAt: Date.now(),
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    let refreshes = 0;
    const fetch = async () => {
      refreshes++;
      await new Promise((resolve) => setTimeout(resolve, 5));
      return json(200, tokenBody(refreshes + 1));
    };
    const client = () =>
      new BregoPartnerClient({
        clientId: "pca_x",
        clientSecret: "pcs_x",
        tokenStore: shared,
        fetch,
      });

    const [a, b] = await Promise.all([
      client().refresh("c1"),
      client().refresh("c1"),
    ]);
    assert.equal(refreshes, 1);
    assert.equal(a.refreshToken, "brt_live_2");
    assert.equal(b.refreshToken, "brt_live_2");
    assert.equal(store.tokens.get("c1")?.refreshToken, "brt_live_2");
  });

  it("refuses a path that would send the token to another host", async () => {
    const store = memoryStore();
    await store.set({
      accessToken: "bat_live_1",
      refreshToken: "brt_live_1",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    let calls = 0;
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async () => {
        calls++;
        return json(200, {});
      },
    });
    for (const path of [
      "https://evil.example.com/x",
      "//evil.example.com/x",
      "/\\evil.example.com/x",
      "v1/vehicles",
    ]) {
      await assert.rejects(client.request("c1", "GET", path));
    }
    assert.equal(calls, 0);
  });

  it("returns issued tokens on the error when the store cannot save them", async () => {
    let attempts = 0;
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: {
        get: async () => undefined,
        set: async () => {
          attempts++;
          throw new Error("database down");
        },
      },
      fetch: async () => json(200, tokenBody(1)),
    });
    const error = await client
      .exchangeCode({ code: "c", redirectUri: "r", codeVerifier: "v" })
      .catch((caught) => caught);
    assert.ok(error instanceof BregoTokenStoreError);
    assert.equal(error.tokens.refreshToken, "brt_live_1");
    assert.equal(attempts, 3);
  });

  it("surfaces OAuth and API errors", async () => {
    const store = memoryStore();
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url) =>
        String(url).endsWith("/v1/oauth/token")
          ? json(400, { error: "invalid_grant" })
          : json(403, { message: "Forbidden" }),
    });
    await assert.rejects(
      client.exchangeCode({ code: "x", redirectUri: "r", codeVerifier: "v" }),
      (error: unknown) =>
        error instanceof BregoOAuthError && error.code === "invalid_grant",
    );
    await store.set({
      accessToken: "a",
      refreshToken: "r",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    await assert.rejects(
      client.request("c1", "GET", "/v1/vehicles"),
      (error: unknown) =>
        error instanceof BregoApiError && error.status === 403,
    );
  });

  it("sends array query parameters as repeated fields", async () => {
    const store = memoryStore();
    const urls: string[] = [];
    const client = new BregoPartnerClient({
      clientId: "pca_x",
      clientSecret: "pcs_x",
      tokenStore: store,
      fetch: async (url) => {
        urls.push(String(url));
        return json(200, {});
      },
    });
    await store.set({
      accessToken: "a",
      refreshToken: "r",
      expiresAt: Date.now() + 3_600_000,
      scope: [],
      connectionId: "c1",
      organizationId: "o1",
    });
    await client.request("c1", "GET", "/v1/vehicles/vrm/DE21AAA", {
      query: {
        expand: ["metadata", "mots"],
        countryCode: "gb",
        skip: undefined,
      },
    });
    assert.equal(
      urls[0],
      "https://api.brego.io/v1/vehicles/vrm/DE21AAA?expand=metadata&expand=mots&countryCode=gb",
    );
  });
});

describe("verifyWebhookSignature", () => {
  it("accepts any matching v1 within the tolerance", () => {
    const body = '{"event":"connection.created"}';
    const t = 1_763_720_100_000;
    const sign = (secret: string) =>
      createHmac("sha256", secret).update(`${t}.${body}`).digest("hex");
    const header = `t=${t},v1=${sign("old")},v1=${sign("new")}`;
    assert.equal(verifyWebhookSignature(header, body, "new", { now: t }), true);
    assert.equal(
      verifyWebhookSignature(header, body, "nope", { now: t }),
      false,
    );
    assert.equal(
      verifyWebhookSignature(header, body, "new", { now: t + 600_000 }),
      false,
    );
  });
});
