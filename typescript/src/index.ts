import {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import type { components, paths } from "./schema.d.ts";

/**
 * Brego partner SDK: the OAuth 2.0 connect flow, token refresh and typed API
 * calls for partner apps, plus webhook signature checks. No dependencies.
 * Types are generated from the published OpenAPI file.
 */

export type { components, paths };

export interface ConnectionTokens {
  accessToken: string;
  refreshToken: string;
  /** Epoch milliseconds. */
  expiresAt: number;
  scope: string[];
  connectionId: string;
  organizationId: string;
}

/** Where the SDK keeps each connection's tokens. Persist them yourself. */
export interface TokenStore {
  get(connectionId: string): Promise<ConnectionTokens | undefined>;
  set(tokens: ConnectionTokens): Promise<void>;
  /** Removes a connection's tokens. Called once the connection is revoked. */
  delete(connectionId: string): Promise<void>;
  /**
   * When several processes share the store, runs `fn` while holding a lock
   * they all respect (a database row lock, say) and returns its result, so
   * only one of them refreshes a connection at a time. Refresh tokens are
   * single use, so without it two processes can refresh together and one
   * can store a token that no longer works.
   */
  withLock?<T>(connectionId: string, fn: () => Promise<T>): Promise<T>;
}

export interface BregoPartnerOptions {
  clientId: string;
  clientSecret: string;
  /** Defaults to https://api.brego.io. */
  apiBaseUrl?: string;
  tokenStore: TokenStore;
  fetch?: typeof fetch;
  /** Refresh this many milliseconds before expiry. Defaults to 60 seconds. */
  refreshMarginMs?: number;
}

export class BregoOAuthError extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, status: number, description?: string) {
    super(description ?? code);
    this.code = code;
    this.status = status;
  }
}

/**
 * The token store could not save tokens Brego has already issued. The code
 * or refresh token that produced them is spent, so save `tokens` yourself
 * (they are the only usable credentials for the connection) before retrying.
 */
export class BregoTokenStoreError extends Error {
  readonly tokens: ConnectionTokens;
  readonly cause: unknown;
  constructor(tokens: ConnectionTokens, cause: unknown) {
    super(
      "The token store could not save the new tokens; save error.tokens yourself.",
    );
    this.tokens = tokens;
    this.cause = cause;
  }
}

/**
 * An exchange returned tokens that differ from the stored ones, and Brego
 * could not be reached to tell which still work. Neither set was overwritten:
 * `tokens` are the new ones (their code is spent) and `stored` the old ones.
 * Check again later, or keep whichever works.
 */
/**
 * An exchange returned tokens that Brego already refuses, as it does the
 * stored ones: the connection was approved again (its newest tokens are still
 * on their way to the store) or revoked. Nothing was saved. Read the
 * connection's tokens from the store again, or ask the organisation to
 * connect again if there are none that work.
 */
export class BregoTokensRefusedError extends Error {
  readonly tokens: ConnectionTokens;
  constructor(tokens: ConnectionTokens) {
    super(
      "Brego refused both the new tokens and the stored ones; nothing was saved.",
    );
    this.tokens = tokens;
  }
}

export class BregoTokenCheckError extends Error {
  readonly tokens: ConnectionTokens;
  readonly stored: ConnectionTokens;
  constructor(tokens: ConnectionTokens, stored: ConnectionTokens) {
    super(
      "Could not check which of the connection's tokens still work; both are on the error.",
    );
    this.tokens = tokens;
    this.stored = stored;
  }
}

/** How Brego's refusal of an invalid, expired or revoked token begins. */
const INVALID_TOKEN_MESSAGE =
  "The access token is invalid, expired or revoked.";

export class BregoApiError extends Error {
  readonly status: number;
  readonly body: unknown;
  constructor(status: number, body: unknown) {
    super(`Brego API request failed with ${status}`);
    this.status = status;
    this.body = body;
  }
}

export const createPkce = (): { verifier: string; challenge: string } => {
  const verifier = randomBytes(32).toString("base64url");
  return {
    verifier,
    challenge: createHash("sha256").update(verifier).digest("base64url"),
  };
};

export const createState = (): string => randomBytes(24).toString("base64url");

/**
 * Checks `X-Signature: t={ms},v1={hex}[,v1=…]` against the raw body. Any
 * matching `v1` is valid, so secret rotation works.
 */
export const verifyWebhookSignature = (
  header: string | undefined | null,
  rawBody: string,
  secret: string,
  options: { now?: number; toleranceMs?: number } = {},
): boolean => {
  if (!header) return false;
  const now = options.now ?? Date.now();
  const toleranceMs = options.toleranceMs ?? 5 * 60 * 1000;
  const parts = header.split(",");
  const timestamp = Number(
    parts.find((part) => part.startsWith("t="))?.slice(2),
  );
  if (!Number.isFinite(timestamp) || Math.abs(now - timestamp) > toleranceMs) {
    return false;
  }
  const expected = createHmac("sha256", secret)
    .update(`${timestamp}.${rawBody}`)
    .digest();
  return parts
    .filter((part) => part.startsWith("v1="))
    .some((part) => {
      const given = Buffer.from(part.slice(3), "hex");
      return (
        given.length === expected.length && timingSafeEqual(given, expected)
      );
    });
};

type TokenResponse = {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  scope: string;
  connection_id: string;
  organization_id: string;
};

export class BregoPartnerClient {
  private readonly options: Required<Omit<BregoPartnerOptions, "fetch">> & {
    fetch: typeof fetch;
  };
  private readonly refreshing = new Map<string, Promise<ConnectionTokens>>();
  /** Per-connection queue: refreshes and revocations run one at a time. */
  private readonly queues = new Map<string, Promise<void>>();

  private exclusive<T>(connectionId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.queues.get(connectionId) ?? Promise.resolve();
    const result = previous.then(fn, fn);
    const tail = result.then(
      () => undefined,
      () => undefined,
    );
    this.queues.set(connectionId, tail);
    void tail.then(() => {
      if (this.queues.get(connectionId) === tail) {
        this.queues.delete(connectionId);
      }
    });
    return result;
  }

  constructor(options: BregoPartnerOptions) {
    this.options = {
      apiBaseUrl: "https://api.brego.io",
      refreshMarginMs: 60_000,
      ...options,
      fetch: options.fetch ?? fetch,
    };
  }

  /** The URL to send an organisation's admin to. */
  authorizeUrl(input: {
    redirectUri: string;
    scopes?: string[];
    state: string;
    codeChallenge: string;
  }): string {
    const url = new URL("/v1/oauth/authorize", this.options.apiBaseUrl);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: this.options.clientId,
      redirect_uri: input.redirectUri,
      scope: (input.scopes ?? []).join(" "),
      state: input.state,
      code_challenge: input.codeChallenge,
      code_challenge_method: "S256",
    }).toString();
    return url.toString();
  }

  /** Exchanges the callback's code and stores the connection's tokens. */
  async exchangeCode(input: {
    code: string;
    redirectUri: string;
    codeVerifier: string;
  }): Promise<ConnectionTokens> {
    const tokens = await this.tokenRequest({
      grant_type: "authorization_code",
      code: input.code,
      redirect_uri: input.redirectUri,
      code_verifier: input.codeVerifier,
    });
    // Two approvals for the same connection can be exchanged at once: the
    // later one replaces the earlier tokens. Saved one at a time per
    // connection, and never over newer tokens that still work.
    const store = this.options.tokenStore;
    return await this.exclusive(tokens.connectionId, async () => {
      const run = async () => {
        const kept = await this.newerStoredTokens(tokens);
        if (kept) return kept;
        await this.saveIssued(tokens);
        return tokens;
      };
      return store.withLock
        ? await store.withLock(tokens.connectionId, run)
        : await run();
    });
  }

  /**
   * The stored tokens, when they are newer than `issued`: `issued` is
   * refused while the different stored ones still work. Otherwise undefined.
   * Throws `BregoTokenCheckError` when neither can be shown to be refused,
   * and `BregoTokensRefusedError` when both are.
   */
  private async newerStoredTokens(
    issued: ConnectionTokens,
  ): Promise<ConnectionTokens | undefined> {
    const stored = await this.options.tokenStore.get(issued.connectionId);
    if (!stored || stored.accessToken === issued.accessToken) return undefined;
    const issuedWorks = await this.works(issued.accessToken);
    if (issuedWorks === true) return undefined;
    const storedWorks = await this.works(stored.accessToken);
    if (storedWorks === true) return stored;
    // Neither works: a later approval replaced both, or the connection was
    // revoked. Saving either would only store tokens known not to work.
    if (storedWorks === false && issuedWorks === false) {
      throw new BregoTokensRefusedError(issued);
    }
    // Replace the stored tokens only once they are known to be refused, and
    // keep them while the new ones are.
    if (storedWorks === false) return undefined;
    if (issuedWorks === false) return stored;
    throw new BregoTokenCheckError(issued, stored);
  }

  /**
   * Whether Brego accepts the token: true, false when it says the token
   * itself is invalid, or undefined when that is not clear. A 403 for any
   * other reason (the app suspended, say) applies to every token of the
   * connection, so it says nothing about which one is current.
   */
  private async works(accessToken: string): Promise<boolean | undefined> {
    try {
      const response = await this.options.fetch(
        new URL("/v1/oauth/connection", this.options.apiBaseUrl),
        { headers: { Authorization: `Bearer ${accessToken}` } },
      );
      if (response.ok) return true;
      if (response.status === 401) return false;
      if (response.status !== 403) return undefined;
      const body = (await response.json().catch(() => undefined)) as
        | { message?: unknown }
        | undefined;
      return typeof body?.message === "string" &&
        body.message.startsWith(INVALID_TOKEN_MESSAGE)
        ? false
        : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Saves tokens Brego has just issued, retrying a failing store a few times.
   * If it still fails, the tokens come back on a `BregoTokenStoreError`, as
   * the code or refresh token that produced them can't be used again.
   */
  private async saveIssued(tokens: ConnectionTokens): Promise<void> {
    let lastError: unknown;
    for (const delayMs of [0, 200, 1_000]) {
      if (delayMs) await new Promise((resolve) => setTimeout(resolve, delayMs));
      try {
        await this.options.tokenStore.set(tokens);
        return;
      } catch (error) {
        lastError = error;
      }
    }
    throw new BregoTokenStoreError(tokens, lastError);
  }

  /**
   * Refreshes a connection's tokens once at a time per connection, so
   * concurrent callers share one refresh instead of reusing a spent token.
   * Across processes this needs the token store's `withLock`.
   */
  async refresh(connectionId: string): Promise<ConnectionTokens> {
    const pending = this.refreshing.get(connectionId);
    if (pending) return await pending;
    const store = this.options.tokenStore;
    const work = this.exclusive(connectionId, async () => {
      const before = await store.get(connectionId);
      const run = async () => {
        const current = await store.get(connectionId);
        if (!current) throw new Error(`No tokens stored for ${connectionId}`);
        // Another process refreshed while this one waited for the lock.
        if (before && current.refreshToken !== before.refreshToken) {
          return current;
        }
        const tokens = await this.tokenRequest({
          grant_type: "refresh_token",
          refresh_token: current.refreshToken,
        });
        await this.saveIssued(tokens);
        return tokens;
      };
      return store.withLock
        ? await store.withLock(connectionId, run)
        : await run();
    });
    this.refreshing.set(connectionId, work);
    try {
      return await work;
    } finally {
      this.refreshing.delete(connectionId);
    }
  }

  /**
   * Ends the connection. Runs after any refresh in progress, and under the
   * token store's `withLock`, so a refresh cannot store new tokens after
   * they are deleted.
   */
  async revoke(connectionId: string): Promise<void> {
    const store = this.options.tokenStore;
    await this.exclusive(connectionId, async () => {
      const run = async () => {
        const current = await store.get(connectionId);
        if (!current) return;
        const response = await this.form("/v1/oauth/revoke", {
          token: current.refreshToken,
        });
        if (!response.ok) {
          throw new BregoApiError(response.status, await safeJson(response));
        }
        // The connection is ended for good, so its tokens are of no use.
        await store.delete(connectionId);
      };
      if (store.withLock) {
        await store.withLock(connectionId, run);
      } else {
        await run();
      }
    });
  }

  /**
   * Calls the API as a connection, refreshing first when the access token is
   * about to expire. A `403` is returned as a `BregoApiError` without a
   * refresh; its body's `message` says why, for example that the token is
   * expired or revoked, lacks a scope or the app is suspended.
   */
  async request<T = unknown>(
    connectionId: string,
    method: string,
    path: string,
    options: {
      query?: Record<
        string,
        string | number | boolean | Array<string | number> | undefined
      >;
      body?: unknown;
    } = {},
  ): Promise<T> {
    let tokens = await this.options.tokenStore.get(connectionId);
    if (!tokens) throw new Error(`No tokens stored for ${connectionId}`);
    if (tokens.expiresAt - this.options.refreshMarginMs <= Date.now()) {
      tokens = await this.refresh(connectionId);
    }
    // Only paths on the configured API: an absolute or scheme-relative value
    // would send the access token to another host.
    if (!path.startsWith("/") || path.startsWith("//")) {
      throw new Error("path must be an API path starting with a single /");
    }
    const base = new URL(this.options.apiBaseUrl);
    const send = (accessToken: string) => {
      const url = new URL(path, base);
      if (url.origin !== base.origin) {
        throw new Error("path must stay on the configured API");
      }
      for (const [key, value] of Object.entries(options.query ?? {})) {
        // Arrays become repeated fields, as array parameters such as
        // `expand` need.
        if (Array.isArray(value)) {
          for (const item of value) url.searchParams.append(key, String(item));
        } else if (value !== undefined) {
          url.searchParams.set(key, String(value));
        }
      }
      return this.options.fetch(url, {
        method,
        headers: {
          Authorization: `Bearer ${accessToken}`,
          ...(options.body === undefined
            ? {}
            : { "Content-Type": "application/json" }),
        },
        body:
          options.body === undefined ? undefined : JSON.stringify(options.body),
      });
    };
    const response = await send(tokens.accessToken);
    const body = await safeJson(response);
    if (!response.ok) throw new BregoApiError(response.status, body);
    return body as T;
  }

  /** Which organisation a connection belongs to and the scopes it can use. */
  getConnection(
    connectionId: string,
  ): Promise<components["schemas"]["ConnectionInfo"]> {
    return this.request(connectionId, "GET", "/v1/oauth/connection");
  }

  private form(path: string, body: Record<string, string>) {
    const basic = Buffer.from(
      `${this.options.clientId}:${this.options.clientSecret}`,
    ).toString("base64");
    return this.options.fetch(new URL(path, this.options.apiBaseUrl), {
      method: "POST",
      headers: {
        Authorization: `Basic ${basic}`,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams(body).toString(),
    });
  }

  private async tokenRequest(
    body: Record<string, string>,
  ): Promise<ConnectionTokens> {
    const response = await this.form("/v1/oauth/token", body);
    const json = (await safeJson(response)) as Partial<TokenResponse> & {
      error?: string;
      error_description?: string;
    };
    if (!response.ok) {
      throw new BregoOAuthError(
        json?.error ?? "server_error",
        response.status,
        json?.error_description,
      );
    }
    const tokens = json as TokenResponse;
    return {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      expiresAt: Date.now() + tokens.expires_in * 1000,
      scope: tokens.scope ? tokens.scope.split(" ") : [],
      connectionId: tokens.connection_id,
      organizationId: tokens.organization_id,
    };
  }
}

const safeJson = async (response: Response): Promise<unknown> => {
  const text = await response.text();
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
};
