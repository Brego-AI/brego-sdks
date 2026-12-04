import dataclasses
import hashlib
import hmac
import json
import threading
import time
import unittest

from brego import (
    BregoApiError,
    BregoOAuthError,
    BregoPartnerClient,
    BregoTokenCheckError,
    BregoTokensRefusedError,
    BregoTokenStoreError,
    ConnectionTokens,
    create_pkce,
    verify_webhook_signature,
)


class MemoryStore:
    def __init__(self):
        self.tokens = {}

    def get(self, connection_id):
        return self.tokens.get(connection_id)

    def set(self, tokens):
        self.tokens[tokens.connection_id] = tokens

    def delete(self, connection_id):
        self.tokens.pop(connection_id, None)


def _locked(lock, fn):
    with lock:
        return fn()


def token_body(n):
    return json.dumps(
        {
            "access_token": f"bat_live_{n}",
            "refresh_token": f"brt_live_{n}",
            "expires_in": 3600,
            "scope": "api:vehicle:read",
            "connection_id": "c1",
            "organization_id": "o1",
        }
    ).encode()


class ClientTest(unittest.TestCase):
    def test_pkce_and_authorize_url(self):
        verifier, challenge = create_pkce()
        import base64

        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        self.assertEqual(challenge, expected)
        client = BregoPartnerClient("pca_x", "pcs_x", MemoryStore())
        url = client.authorize_url("https://app.example.com/cb", "s", challenge)
        self.assertTrue(url.startswith("https://api.brego.io/v1/oauth/authorize?"))
        self.assertIn("code_challenge_method=S256", url)

    def test_older_exchange_does_not_overwrite_newer_tokens(self):
        store = MemoryStore()

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/token"):
                return 200, token_body(2 if b"newer" in body else 1)
            if headers["Authorization"] == "Bearer bat_live_2":
                return 200, b'{"connectionId": "c1"}'
            return (
                403,
                b'{"message": "The access token is invalid, expired or revoked. Refresh it."}',
            )

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("newer", "https://app.example.com/cb", "v")
        result = client.exchange_code("older", "https://app.example.com/cb", "v")
        self.assertEqual(result.access_token, "bat_live_2")
        self.assertEqual(store.get("c1").access_token, "bat_live_2")

    def test_a_suspended_app_does_not_prove_stored_tokens_old(self):
        store = MemoryStore()
        calls = {"token": 0}

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/token"):
                calls["token"] += 1
                return 200, token_body(calls["token"])
            return 403, b'{"message": "This partner app is suspended."}'

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("newer", "https://app.example.com/cb", "v")
        with self.assertRaises(BregoTokenCheckError):
            client.exchange_code("older", "https://app.example.com/cb", "v")
        self.assertEqual(store.get("c1").access_token, "bat_live_1")

    def test_exchange_saves_nothing_when_both_sets_are_refused(self):
        store = MemoryStore()
        calls = {"token": 0}

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/token"):
                calls["token"] += 1
                return 200, token_body(calls["token"])
            return 401, b'{"message": "Unauthorised"}'

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("first", "https://app.example.com/cb", "v")
        with self.assertRaises(BregoTokensRefusedError):
            client.exchange_code("second", "https://app.example.com/cb", "v")
        self.assertEqual(store.get("c1").access_token, "bat_live_1")

    def test_exchange_overwrites_nothing_when_it_cannot_check(self):
        store = MemoryStore()
        calls = {"token": 0}

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/token"):
                calls["token"] += 1
                return 200, token_body(calls["token"])
            raise OSError("network down")

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("newer", "https://app.example.com/cb", "v")
        with self.assertRaises(BregoTokenCheckError) as raised:
            client.exchange_code("older", "https://app.example.com/cb", "v")
        self.assertEqual(raised.exception.tokens.access_token, "bat_live_2")
        self.assertEqual(raised.exception.stored.access_token, "bat_live_1")
        self.assertEqual(store.get("c1").access_token, "bat_live_1")

    def test_revoke_removes_the_connections_tokens(self):
        store = MemoryStore()

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/revoke"):
                return 200, b""
            return 200, token_body(1)

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("code", "https://app.example.com/cb", "v")
        client.revoke("c1")
        self.assertIsNone(store.get("c1"))

    def test_revoke_waits_for_a_refresh_in_progress(self):
        store = MemoryStore()
        refresh_started = threading.Event()
        release_refresh = threading.Event()

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/revoke"):
                return 200, b""
            if b"refresh_token" in body:
                refresh_started.set()
                release_refresh.wait(5)
                return 200, token_body(2)
            return 200, token_body(1)

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("code", "https://app.example.com/cb", "v")
        refresher = threading.Thread(target=lambda: client.refresh("c1"))
        refresher.start()
        refresh_started.wait(5)
        revoker = threading.Thread(target=lambda: client.revoke("c1"))
        revoker.start()
        release_refresh.set()
        refresher.join(5)
        revoker.join(5)
        self.assertIsNone(store.get("c1"))

    def test_exchange_then_refresh_expiring_token_once(self):
        store = MemoryStore()
        refreshes = []

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/token"):
                if b"refresh_token" in body:
                    refreshes.append(1)
                    return 200, token_body(2)
                return 200, token_body(1)
            if headers["Authorization"] == "Bearer bat_live_2":
                return 200, b'{"connectionId": "c1"}'
            return 403, b'{"message": "Forbidden"}'

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("code", "https://app.example.com/cb", "v")
        self.assertEqual(store.get("c1").refresh_token, "brt_live_1")
        store.set(dataclasses.replace(store.get("c1"), expires_at=time.time()))

        results = []
        threads = [
            threading.Thread(target=lambda: results.append(client.get_connection("c1")))
            for _ in range(3)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, [{"connectionId": "c1"}] * 3)
        self.assertEqual(len(refreshes), 1)

    def test_drops_a_connections_refresh_lock_once_no_refresh_uses_it(self):
        store = MemoryStore()

        def transport(method, url, headers, body):
            if b"refresh_token" in body:
                return 200, token_body(2)
            return 200, token_body(1)

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.exchange_code("code", "https://app.example.com/cb", "v")
        client.refresh("c1")
        self.assertEqual(client._locks, {})

    def test_refreshes_once_across_clients_sharing_a_store_with_a_lock(self):
        store = MemoryStore()
        shared_lock = threading.Lock()
        store.with_lock = lambda connection_id, fn: _locked(shared_lock, fn)
        refreshes = []

        def transport(method, url, headers, body):
            refreshes.append(1)
            time.sleep(0.01)
            return 200, token_body(len(refreshes) + 1)

        store.set(
            ConnectionTokens(
                access_token="bat_live_old",
                refresh_token="brt_live_old",
                expires_at=time.time(),
                scope=[],
                connection_id="c1",
                organization_id="o1",
            )
        )
        results = []
        clients = [
            BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
            for _ in range(2)
        ]
        threads = [
            threading.Thread(target=lambda c=c: results.append(c.refresh("c1")))
            for c in clients
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(refreshes), 1)
        self.assertEqual([r.refresh_token for r in results], ["brt_live_2"] * 2)

    def test_refuses_off_api_paths_and_non_2xx_responses(self):
        store = MemoryStore()
        store.set(
            ConnectionTokens(
                access_token="bat_live_1",
                refresh_token="brt_live_1",
                expires_at=time.time() + 3600,
                scope=[],
                connection_id="c1",
                organization_id="o1",
            )
        )
        calls = []

        def transport(method, url, headers, body):
            calls.append(url)
            return 302, b'{"location": "https://elsewhere.example.com"}'

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        for path in ["https://evil.example.com/x", "//evil.example.com", "@evil.example.com/x"]:
            with self.assertRaises(ValueError):
                client.request("c1", "GET", path)
        self.assertEqual(calls, [])
        with self.assertRaises(BregoApiError) as caught:
            client.request("c1", "GET", "/v1/oauth/connection")
        self.assertEqual(caught.exception.status, 302)

    def test_returns_issued_tokens_when_the_store_cannot_save_them(self):
        attempts = []

        class FailingStore:
            def get(self, connection_id):
                return None

            def set(self, tokens):
                attempts.append(1)
                raise RuntimeError("database down")

        client = BregoPartnerClient(
            "pca_x",
            "pcs_x",
            FailingStore(),
            transport=lambda method, url, headers, body: (200, token_body(1)),
        )
        with self.assertRaises(BregoTokenStoreError) as caught:
            client.exchange_code("code", "https://app.example.com/cb", "v")
        self.assertEqual(caught.exception.tokens.refresh_token, "brt_live_1")
        self.assertEqual(len(attempts), 3)

    def test_errors(self):
        store = MemoryStore()

        def transport(method, url, headers, body):
            if url.endswith("/v1/oauth/token"):
                return 400, b'{"error": "invalid_grant"}'
            return 403, b'{"message": "Forbidden"}'

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        with self.assertRaises(BregoOAuthError) as caught:
            client.exchange_code("x", "r", "v")
        self.assertEqual(caught.exception.code, "invalid_grant")
        store.set(ConnectionTokens("a", "r", 9e12, "c1", "o1"))
        with self.assertRaises(BregoApiError) as api_error:
            client.request("c1", "GET", "/v1/vehicles")
        self.assertEqual(api_error.exception.status, 403)

    def test_array_query_parameters_repeat(self):
        store = MemoryStore()
        store.set(ConnectionTokens("a", "r", 9e12, "c1", "o1"))
        urls = []

        def transport(method, url, headers, body):
            urls.append(url)
            return 200, b"{}"

        client = BregoPartnerClient("pca_x", "pcs_x", store, transport=transport)
        client.request(
            "c1",
            "GET",
            "/v1/vehicles/vrm/DE21AAA",
            query={
                "expand": ["metadata", "mots"],
                "countryCode": "gb",
                "isValuation": True,
                "skip": None,
            },
        )
        self.assertEqual(
            urls[0],
            "https://api.brego.io/v1/vehicles/vrm/DE21AAA"
            "?expand=metadata&expand=mots&countryCode=gb&isValuation=true",
        )

    def test_webhook_signature(self):
        body = b'{"event":"connection.created"}'
        t = 1763720100000

        def sign(secret):
            return hmac.new(
                secret.encode(), f"{t}.".encode() + body, hashlib.sha256
            ).hexdigest()

        header = f"t={t},v1={sign('old')},v1={sign('new')}"
        self.assertTrue(verify_webhook_signature(header, body, "new", now_ms=t))
        self.assertTrue(verify_webhook_signature(header, body, "old", now_ms=t))
        self.assertFalse(verify_webhook_signature(header, body, "nope", now_ms=t))
        self.assertFalse(
            verify_webhook_signature(header, body, "new", now_ms=t + 600000)
        )


if __name__ == "__main__":
    unittest.main()


class UrllibTransportTest(unittest.TestCase):
    def test_waits_long_enough_for_slow_vehicle_lookups(self):
        from unittest import mock

        from brego import client

        captured = {}

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b"{}"

        def fake_urlopen(request, timeout):
            captured["timeout"] = timeout
            return Response()

        with mock.patch.object(client.urllib.request, "urlopen", fake_urlopen):
            status, body = client._urllib_transport(
                "GET", "https://api.example.test/v1/x", {}, None
            )

        self.assertEqual((status, body), (200, b"{}"))
        self.assertEqual(captured["timeout"], 120)
