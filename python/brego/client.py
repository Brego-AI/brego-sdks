import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class ConnectionTokens:
    access_token: str
    refresh_token: str
    expires_at: float  # epoch seconds
    connection_id: str
    organization_id: str
    scope: List[str] = field(default_factory=list)


class BregoOAuthError(Exception):
    def __init__(self, code: str, status: int, description: Optional[str] = None):
        super().__init__(description or code)
        self.code = code
        self.status = status


INVALID_TOKEN_MESSAGE = "The access token is invalid, expired or revoked."
"""How Brego's refusal of an invalid, expired or revoked token begins."""


class BregoTokensRefusedError(Exception):
    """An exchange returned tokens Brego already refuses, as it does the
    stored ones: the connection was approved again (its newest tokens are
    still on their way to the store) or revoked. Nothing was saved. Read the
    connection's tokens from the store again, or ask the organisation to
    connect again if none work.
    """

    def __init__(self, tokens: "ConnectionTokens"):
        super().__init__(
            "Brego refused both the new tokens and the stored ones; nothing was saved."
        )
        self.tokens = tokens


class BregoTokenCheckError(Exception):
    """An exchange returned tokens that differ from the stored ones, and
    Brego could not be reached to tell which still work.

    Neither set was overwritten: ``tokens`` are the new ones (their code is
    spent) and ``stored`` the old ones. Check again later, or keep whichever
    works.
    """

    def __init__(self, tokens: "ConnectionTokens", stored: "ConnectionTokens"):
        super().__init__(
            "Could not check which of the connection's tokens still work; both are on the error."
        )
        self.tokens = tokens
        self.stored = stored


class BregoTokenStoreError(Exception):
    """The token store could not save tokens Brego has already issued.

    The code or refresh token that produced them is spent, so save
    ``tokens`` yourself (they are the connection's only usable credentials).
    """

    def __init__(self, tokens: "ConnectionTokens", cause: BaseException):
        super().__init__(
            "The token store could not save the new tokens; save error.tokens yourself."
        )
        self.tokens = tokens
        self.__cause__ = cause


class BregoApiError(Exception):
    def __init__(self, status: int, body: Any):
        super().__init__(f"Brego API request failed with {status}")
        self.status = status
        self.body = body


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def create_pkce() -> Tuple[str, str]:
    """Returns (verifier, S256 challenge)."""
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge


def create_state() -> str:
    return _b64url(secrets.token_bytes(24))


def verify_webhook_signature(
    header: Optional[str],
    raw_body: bytes,
    secret: str,
    now_ms: Optional[int] = None,
    tolerance_ms: int = 5 * 60 * 1000,
) -> bool:
    """Checks ``X-Signature: t={ms},v1={hex}[,v1=...]``; any v1 may match."""
    if not header:
        return False
    parts = header.split(",")
    try:
        timestamp = int(next(p[2:] for p in parts if p.startswith("t=")))
    except (StopIteration, ValueError):
        return False
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    if abs(now_ms - timestamp) > tolerance_ms:
        return False
    expected = hmac.new(
        secret.encode(), f"{timestamp}.".encode() + raw_body, hashlib.sha256
    ).hexdigest()
    return any(
        hmac.compare_digest(p[3:], expected) for p in parts if p.startswith("v1=")
    )


Transport = Callable[[str, str, Dict[str, str], Optional[bytes]], Tuple[int, bytes]]

# Some vehicle lookups, such as service history, can take up to about 90
# seconds while the data is gathered, so wait longer than that for a response.
REQUEST_TIMEOUT_SECONDS = 120


def _urllib_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[bytes]
) -> Tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def _query_value(value: Any) -> str:
    """Formats a query value as the API expects; booleans are lowercase."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


class BregoPartnerClient:
    """Calls the Brego API for a partner app's connections.

    ``token_store`` needs ``get(connection_id) -> ConnectionTokens | None``,
    ``set(tokens)`` and ``delete(connection_id)``, which is called once a
    connection is revoked; persist tokens there yourself. When several processes
    share the store, also give it ``with_lock(connection_id, fn)``, which runs
    ``fn`` while holding a lock they all respect (a database row lock, say)
    and returns its result, so only one of them refreshes at a time.
    """

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        token_store: Any,
        api_base_url: str = "https://api.brego.io",
        transport: Transport = _urllib_transport,
        refresh_margin_seconds: int = 60,
    ):
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_store = token_store
        self.api_base_url = api_base_url.rstrip("/")
        self.transport = transport
        self.refresh_margin_seconds = refresh_margin_seconds
        # Per-connection refresh locks with how many callers use each, so an
        # entry is dropped once no refresh holds or waits on it.
        self._locks: Dict[str, List[Any]] = {}
        self._locks_guard = threading.Lock()

    def authorize_url(
        self,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        scopes: Optional[List[str]] = None,
    ) -> str:
        query = urllib.parse.urlencode(
            {
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": redirect_uri,
                "scope": " ".join(scopes or []),
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{self.api_base_url}/v1/oauth/authorize?{query}"

    def exchange_code(
        self, code: str, redirect_uri: str, code_verifier: str
    ) -> ConnectionTokens:
        tokens = self._token_request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            }
        )
        # Two approvals for the same connection can be exchanged at once: the
        # later one replaces the earlier tokens. Saved one at a time per
        # connection, and never over newer tokens that still work.
        def run() -> ConnectionTokens:
            kept = self._newer_stored_tokens(tokens)
            if kept is not None:
                return kept
            self._save_issued(tokens)
            return tokens

        def locked(lock: threading.Lock) -> ConnectionTokens:
            with lock:
                shared_lock = getattr(self.token_store, "with_lock", None)
                if shared_lock is not None:
                    return shared_lock(tokens.connection_id, run)
                return run()

        return self._with_connection_lock(tokens.connection_id, locked)

    def _newer_stored_tokens(
        self, issued: ConnectionTokens
    ) -> Optional[ConnectionTokens]:
        """The stored tokens when they are newer than ``issued``: ``issued``
        is refused while the different stored ones still work. Raises
        ``BregoTokenCheckError`` when neither can be shown to be refused, and
        ``BregoTokensRefusedError`` when both are."""
        stored = self.token_store.get(issued.connection_id)
        if stored is None or stored.access_token == issued.access_token:
            return None
        issued_works = self._works(issued.access_token)
        if issued_works is True:
            return None
        stored_works = self._works(stored.access_token)
        if stored_works is True:
            return stored
        # Neither works: a later approval replaced both, or the connection
        # was revoked. Saving either would only store tokens known not to work.
        if stored_works is False and issued_works is False:
            raise BregoTokensRefusedError(issued)
        # Replace the stored tokens only once they are known to be refused,
        # and keep them while the new ones are.
        if stored_works is False:
            return None
        if issued_works is False:
            return stored
        raise BregoTokenCheckError(issued, stored)

    def _works(self, access_token: str) -> Optional[bool]:
        """Whether Brego accepts the token: False only when it says the token
        itself is invalid, None when that is not clear. A 403 for any other
        reason (the app suspended, say) applies to every token of the
        connection, so it says nothing about which one is current."""
        try:
            status, body = self.transport(
                "GET",
                self.api_base_url + "/v1/oauth/connection",
                {"Authorization": f"Bearer {access_token}"},
                None,
            )
        except Exception:  # noqa: BLE001 - the check could not be completed
            return None
        if 200 <= status < 300:
            return True
        if status == 401:
            return False
        if status != 403:
            return None
        try:
            message = json.loads(body or b"{}").get("message")
        except (ValueError, AttributeError):
            return None
        if isinstance(message, str) and message.startswith(INVALID_TOKEN_MESSAGE):
            return False
        return None

    def _save_issued(self, tokens: ConnectionTokens) -> None:
        """Saves just-issued tokens, retrying a failing store a few times.

        If it still fails they come back on ``BregoTokenStoreError``, as the
        code or refresh token that produced them can't be used again.
        """
        last_error: Optional[BaseException] = None
        for delay in (0, 0.2, 1.0):
            if delay:
                time.sleep(delay)
            try:
                self.token_store.set(tokens)
                return
            except Exception as error:  # noqa: BLE001 - any store failure
                last_error = error
        raise BregoTokenStoreError(tokens, last_error)  # type: ignore[arg-type]

    def _with_connection_lock(
        self, connection_id: str, fn: Callable[[threading.Lock], Any]
    ) -> Any:
        """Runs ``fn`` with the connection's lock, dropping it once unused."""
        with self._locks_guard:
            entry = self._locks.setdefault(connection_id, [threading.Lock(), 0])
            entry[1] += 1
        try:
            return fn(entry[0])
        finally:
            with self._locks_guard:
                entry[1] -= 1
                if entry[1] == 0 and self._locks.get(connection_id) is entry:
                    del self._locks[connection_id]

    def refresh(self, connection_id: str) -> ConnectionTokens:
        """One refresh at a time per connection; others wait and reuse it."""
        return self._with_connection_lock(
            connection_id, lambda lock: self._refresh_with(connection_id, lock)
        )

    def _refresh_with(
        self, connection_id: str, lock: threading.Lock
    ) -> ConnectionTokens:
        before = self.token_store.get(connection_id)

        def run() -> ConnectionTokens:
            current = self.token_store.get(connection_id)
            if current is None:
                raise ValueError(f"No tokens stored for {connection_id}")
            if before is not None and current.refresh_token != before.refresh_token:
                return current  # another thread or process refreshed meanwhile
            tokens = self._token_request(
                {"grant_type": "refresh_token", "refresh_token": current.refresh_token}
            )
            self._save_issued(tokens)
            return tokens

        with lock:
            # A store shared by several processes supplies a lock they all
            # respect, so only one of them spends the refresh token.
            shared_lock = getattr(self.token_store, "with_lock", None)
            if shared_lock is not None:
                return shared_lock(connection_id, run)
            return run()

    def revoke(self, connection_id: str) -> None:
        """Ends the connection. Runs under the same locks as a refresh, so a
        refresh in progress cannot store new tokens after they are deleted."""

        def run() -> None:
            current = self.token_store.get(connection_id)
            if current is None:
                return
            status, body = self._form(
                "/v1/oauth/revoke", {"token": current.refresh_token}
            )
            if status != 200:
                raise BregoApiError(status, _parse(body))
            # The connection is ended for good, so its tokens are of no use.
            self.token_store.delete(connection_id)

        def locked(lock: threading.Lock) -> None:
            with lock:
                shared_lock = getattr(self.token_store, "with_lock", None)
                if shared_lock is not None:
                    shared_lock(connection_id, run)
                else:
                    run()

        self._with_connection_lock(connection_id, locked)

    def request(
        self,
        connection_id: str,
        method: str,
        path: str,
        query: Optional[Dict[str, Any]] = None,
        body: Any = None,
    ) -> Any:
        tokens = self.token_store.get(connection_id)
        if tokens is None:
            raise ValueError(f"No tokens stored for {connection_id}")
        if tokens.expires_at - self.refresh_margin_seconds <= time.time():
            tokens = self.refresh(connection_id)

        # Only paths on the configured API: the access token must not reach
        # another host.
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("path must be an API path starting with a single /")

        def send(access_token: str) -> Tuple[int, bytes]:
            url = self.api_base_url + path
            if query:
                # Lists and tuples become repeated fields, as array
                # parameters such as `expand` need.
                url += "?" + urllib.parse.urlencode(
                    {
                        k: [_query_value(item) for item in v]
                        if isinstance(v, (list, tuple))
                        else _query_value(v)
                        for k, v in query.items()
                        if v is not None
                    },
                    doseq=True,
                )
            headers = {"Authorization": f"Bearer {access_token}"}
            data = None
            if body is not None:
                headers["Content-Type"] = "application/json"
                data = json.dumps(body).encode()
            return self.transport(method, url, headers, data)

        # A 403 is raised without a refresh; its body's message says why, for
        # example that the token is expired or revoked, lacks a scope or the
        # app is suspended.
        status, raw = send(tokens.access_token)
        parsed = _parse(raw)
        if not 200 <= status < 300:
            raise BregoApiError(status, parsed)
        return parsed

    def get_connection(self, connection_id: str) -> Any:
        return self.request(connection_id, "GET", "/v1/oauth/connection")

    def _form(self, path: str, fields: Dict[str, str]) -> Tuple[int, bytes]:
        basic = base64.b64encode(
            f"{self.client_id}:{self.client_secret}".encode()
        ).decode()
        return self.transport(
            "POST",
            self.api_base_url + path,
            {
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            urllib.parse.urlencode(fields).encode(),
        )

    def _token_request(self, fields: Dict[str, str]) -> ConnectionTokens:
        status, raw = self._form("/v1/oauth/token", fields)
        body = _parse(raw) or {}
        if status != 200:
            raise BregoOAuthError(
                body.get("error", "server_error"), status, body.get("error_description")
            )
        return ConnectionTokens(
            access_token=body["access_token"],
            refresh_token=body["refresh_token"],
            expires_at=time.time() + int(body["expires_in"]),
            connection_id=body["connection_id"],
            organization_id=body["organization_id"],
            scope=body.get("scope", "").split(),
        )


def _parse(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode(errors="replace")
