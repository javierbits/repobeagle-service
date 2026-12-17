import json
import unittest
from types import SimpleNamespace

from rb_service.providers import (
    Budget,
    GitHubAdapter,
    HttpTransport,
    HuggingFaceAdapter,
    ModelScopeAdapter,
    ProviderError,
    RepoRef,
    adapter_for,
)
from rb_service.providers.base import (
    BUDGET_EXCEEDED,
    INACCESSIBLE,
    INVALID,
    NOT_FOUND,
    RATE_LIMITED,
    TIMEOUT,
    TRANSIENT,
    WITHDRAWN,
    HttpResponse,
    validate_url,
)


def resp(status=200, body=b"{}", headers=None, url="https://example.invalid/"):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    return HttpResponse(status=status, headers=headers or {}, body=body, url=url)


class FakeFetcher:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def __call__(self, url, headers, timeout, max_bytes):
        self.calls.append((url, dict(headers), timeout, max_bytes))
        return self.handler(url, headers, max_bytes)


def hf_model(**overrides):
    data = {
        "id": "owner/model",
        "sha": "a" * 40,
        "lastModified": "2026-12-17T12:00:00.000Z",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "private": False,
        "gated": False,
        "disabled": False,
    }
    data.update(overrides)
    return data


class TransportTests(unittest.TestCase):
    def test_url_validation(self):
        url = "https://huggingface.co/api/models?limit=1"
        self.assertEqual(
            validate_url(url, origin="huggingface.co", prefix="/api/models"), url
        )
        for bad in (
            "http://huggingface.co/api/models",
            "https://user:pass@huggingface.co/api/models",
            "https://huggingface.co:8443/api/models",
            "https://evil.example/api/models",
            "https://huggingface.co/api/models/../secret",
            "https://huggingface.co/other",
            "https://huggingface.co/api/models#frag",
        ):
            with self.assertRaises(ProviderError):
                validate_url(bad, origin="huggingface.co", prefix="/api/models")

    def test_redirects_errors_and_rate_limits(self):
        def handler(url, headers, max_bytes):
            if "redirect" in url:
                return resp(302, headers={"Location": "https://evil.example/x"})
            if "429" in url:
                return resp(429, headers={"Retry-After": "42"})
            if "date" in url:
                return resp(
                    429,
                    headers={"Retry-After": "Wed, 17 Dec 2026 12:00:00 GMT"},
                )
            if "ratelimit" in url:
                return resp(
                    403, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1800000000"}
                )
            if "auth" in url:
                return resp(403)
            if "gone" in url:
                return resp(410)
            if "missing" in url:
                return resp(404)
            if "boom" in url:
                return resp(503)
            return resp(200, {"ok": True}, {"ETag": '"v1"'})

        transport = HttpTransport(fetcher=FakeFetcher(handler))
        base = dict(origin="huggingface.co", prefix="/api", key="k")

        def call(path, budget=None):
            return transport.get(
                "https://huggingface.co/api/" + path,
                budget=budget or Budget(),
                **base,
            )

        with self.assertRaises(ProviderError) as ctx:
            call("redirect")
        self.assertEqual(ctx.exception.error_class, INVALID)
        with self.assertRaises(ProviderError) as ctx:
            call("429")
        self.assertEqual(ctx.exception.error_class, RATE_LIMITED)
        self.assertIsNotNone(ctx.exception.retry_after)
        with self.assertRaises(ProviderError) as ctx:
            call("date")
        self.assertEqual(ctx.exception.error_class, RATE_LIMITED)
        with self.assertRaises(ProviderError) as ctx:
            call("ratelimit")
        self.assertEqual(ctx.exception.error_class, RATE_LIMITED)
        with self.assertRaises(ProviderError) as ctx:
            call("auth")
        self.assertEqual(ctx.exception.error_class, INACCESSIBLE)
        with self.assertRaises(ProviderError) as ctx:
            call("gone")
        self.assertEqual(ctx.exception.error_class, WITHDRAWN)
        with self.assertRaises(ProviderError) as ctx:
            call("missing")
        self.assertEqual(ctx.exception.error_class, NOT_FOUND)
        with self.assertRaises(ProviderError) as ctx:
            call("boom")
        self.assertEqual(ctx.exception.error_class, TRANSIENT)

    def test_byte_cap_budget_and_validator_cache(self):
        calls = []

        def handler(url, headers, max_bytes):
            calls.append((url, headers))
            if headers.get("If-None-Match") == '"v1"':
                return resp(304)
            return resp(200, {"value": 1}, {"ETag": '"v1"'})

        transport = HttpTransport(fetcher=FakeFetcher(handler))
        budget = Budget(max_total_bytes=1000)
        first = transport.get(
            "https://huggingface.co/api/models",
            origin="huggingface.co",
            prefix="/api",
            budget=budget,
            key="exact-key",
        )
        second = transport.get(
            "https://huggingface.co/api/models",
            origin="huggingface.co",
            prefix="/api",
            budget=budget,
            key="exact-key",
        )
        self.assertEqual(first.json(), second.json())
        self.assertTrue(second.cached)
        self.assertEqual(calls[1][1].get("If-None-Match"), '"v1"')
        # A 304 for a different exact key must not reuse the cached body.
        transport2 = HttpTransport(
            fetcher=FakeFetcher(lambda url, headers, limit: resp(304))
        )
        with self.assertRaises(ProviderError) as ctx:
            transport2.get(
                "https://huggingface.co/api/models",
                origin="huggingface.co",
                prefix="/api",
                budget=Budget(),
                key="other-key",
            )
        self.assertEqual(ctx.exception.error_class, INVALID)

        # Content-Length over cap is rejected before buffering.
        transport3 = HttpTransport(
            fetcher=FakeFetcher(
                lambda url, headers, limit: resp(200, b"x" * 50, {"Content-Length": "50"})
            )
        )
        with self.assertRaises(ProviderError) as ctx:
            transport3.get(
                "https://huggingface.co/api/models",
                origin="huggingface.co",
                prefix="/api",
                budget=Budget(max_response_bytes=10),
                key="k",
            )
        self.assertEqual(ctx.exception.error_class, BUDGET_EXCEEDED)

        # Budgets stop requests, pages and bytes.
        b = Budget(max_pages=0)
        with self.assertRaises(ProviderError):
            b.check()
        b = Budget(max_total_bytes=5)
        with self.assertRaises(ProviderError):
            b.spend_bytes(6)
        b = Budget(deadline_seconds=1.0, started=0.0, clock=lambda: 2.0)
        with self.assertRaises(ProviderError):
            b.check()


class HuggingFaceTests(unittest.TestCase):
    def test_listing_visibility_and_pagination(self):
        listing = [
            hf_model(),
            hf_model(id="owner/gated", gated="auto"),
            hf_model(id="owner/missing", private=None),
            hf_model(id="owner/badsha", sha="not-a-sha"),
            hf_model(id="other/host@github.com/name"),
        ]
        next_url = "https://huggingface.co/api/models?cursor=2"

        def handler(url, headers, max_bytes):
            if "cursor=2" in url:
                return resp(200, [], {})
            return resp(
                200,
                listing,
                {"Link": f'<{next_url}>; rel="next"', "ETag": '"list-v1"'},
            )

        transport = HttpTransport(fetcher=FakeFetcher(handler))
        adapter = HuggingFaceAdapter(transport)
        budget = Budget()
        page = adapter.list_changes(None, budget)
        self.assertTrue(page.complete)
        self.assertEqual(page.next_cursor, next_url)
        self.assertEqual(page.skipped, 2)  # bad sha and wrong host
        self.assertEqual(len(page.records), 3)
        self.assertEqual(page.records[0].visibility, "public")
        self.assertEqual(page.records[1].visibility, "gated")
        self.assertEqual(page.records[2].visibility, "unknown")
        self.assertIn("expand[]=private", transport._fetch.calls[0][0])

        # Invalid next link (cross-origin) is rejected, not followed.
        def bad_next(url, headers, max_bytes):
            return resp(
                200,
                [hf_model()],
                {"Link": '<https://evil.example/api/models?cursor=2>; rel="next"'},
            )

        adapter2 = HuggingFaceAdapter(HttpTransport(fetcher=FakeFetcher(bad_next)))
        page2 = adapter2.list_changes(None, Budget())
        self.assertFalse(page2.complete)
        self.assertEqual(page2.error_class, INVALID)
        self.assertIsNone(page2.next_cursor)

        # Looping cursor is detected.
        adapter3 = HuggingFaceAdapter(
            HttpTransport(
                fetcher=FakeFetcher(
                    lambda url, headers, limit: resp(
                        200,
                        [hf_model()],
                        {"Link": f'<{url}>; rel="next"'},
                    )
                )
            )
        )
        page3 = adapter3.list_changes(None, Budget())
        self.assertFalse(page3.complete)
        self.assertIn("loop", page3.reason)

        # Invalid page shape and oversized row counts are rejected.
        adapter4 = HuggingFaceAdapter(
            HttpTransport(
                fetcher=FakeFetcher(lambda url, headers, limit: resp(200, {"not": "list"}))
            )
        )
        self.assertEqual(adapter4.list_changes(None, Budget()).error_class, INVALID)
        adapter5 = HuggingFaceAdapter(
            HttpTransport(
                fetcher=FakeFetcher(
                    lambda url, headers, limit: resp(200, [hf_model(), hf_model()])
                )
            )
        )
        self.assertEqual(adapter5.list_changes(None, Budget(), limit=1).error_class, INVALID)

    def test_head_visibility_and_errors(self):
        def make(body, status=200):
            adapter = HuggingFaceAdapter(
                HttpTransport(fetcher=FakeFetcher(lambda *a: resp(status, body)))
            )
            return adapter.resolve_head("owner/model", Budget())

        public = make(hf_model())
        self.assertTrue(public.ok)
        self.assertEqual(public.sha, "a" * 40)
        self.assertEqual(public.visibility, "public")
        for kwargs, error in (
            ({"private": True}, "private"),
            ({"gated": "auto"}, "gated"),
            ({"disabled": True}, "disabled"),
            ({"private": None}, "unknown_visibility"),
            ({"sha": "bad"}, "invalid"),
        ):
            result = make(hf_model(**kwargs))
            self.assertFalse(result.ok)
            self.assertEqual(result.error_class, error)
        self.assertEqual(make({}, 404).error_class, NOT_FOUND)
        self.assertEqual(make({}, 429).error_class, RATE_LIMITED)

    def test_manifest_is_revision_pinned_and_never_fetches_bodies(self):
        model = hf_model(sha="b" * 40)
        tree = [
            {"type": "directory", "oid": "0" * 40, "size": 0, "path": "onnx"},
            {
                "type": "file",
                "oid": "1" * 40,
                "size": 548,
                "path": "config.json",
            },
            {
                "type": "file",
                "oid": "2" * 40,
                "size": 449599,
                "path": "onnx/model.onnx",
                "lfs": {
                    "oid": "3" * 64,
                    "size": 449599,
                    "pointerSize": 131,
                },
            },
        ]

        def handler(url, headers, max_bytes):
            if "/tree/" in url:
                return resp(200, tree, {"ETag": '"tree-v1"'})
            return resp(200, model, {"ETag": '"model-v1"'})

        fetcher = FakeFetcher(handler)
        adapter = HuggingFaceAdapter(HttpTransport(fetcher=fetcher))
        result = adapter.manifest("owner/model", "b" * 40, None, Budget())
        self.assertTrue(result.complete)
        self.assertEqual(result.visibility, "public")
        self.assertEqual(len(result.entries), 2)
        by_path = {e.path: e for e in result.entries}
        self.assertEqual(by_path["config.json"].identity_quality, "git_oid")
        self.assertEqual(by_path["config.json"].digest_algorithm, "git-sha1")
        self.assertIsNone(by_path["config.json"].lfs_sha256)
        lfs = by_path["onnx/model.onnx"]
        self.assertEqual(lfs.lfs_sha256, "3" * 64)
        self.assertEqual(lfs.digest_algorithm, "sha256")
        self.assertEqual(lfs.identity_quality, "lfs_sha256")
        self.assertEqual(lfs.git_oid, "2" * 40)
        urls = [call[0] for call in fetcher.calls]
        self.assertTrue(any(f"/tree/{'b' * 40}" in u for u in urls))
        self.assertFalse(any("/tree/main" in u or "/tree/master" in u for u in urls))
        # Only metadata endpoints were requested; no weight body URL.
        for url in urls:
            self.assertTrue(url.startswith("https://huggingface.co/api/models"))
            self.assertNotIn("/resolve/", url)
            self.assertNotIn(".onnx", url)
        # Model endpoint is queried before the tree endpoint.
        self.assertIn("/api/models/owner/model?", urls[0])
        self.assertIn("/tree/", urls[1])

        # Private current model holds publication before file requests.
        fetcher2 = FakeFetcher(
            lambda url, headers, limit: resp(
                200, hf_model(sha="b" * 40, private=True)
            )
        )
        held = HuggingFaceAdapter(HttpTransport(fetcher=fetcher2)).manifest(
            "owner/model", "b" * 40, None, Budget()
        )
        self.assertFalse(held.complete)
        self.assertEqual(held.error_class, "private")
        self.assertEqual(len(fetcher2.calls), 1)

        # Invalid LFS digest is recorded as incomplete, never equated to sha256.
        bad_tree = [
            {
                "type": "file",
                "oid": "1" * 40,
                "size": 10,
                "path": "model.gguf",
                "lfs": {"oid": "not-sha256", "size": 10},
            }
        ]

        def bad_handler(url, headers, max_bytes):
            if "/tree/" in url:
                return resp(200, bad_tree)
            return resp(200, model)

        bad = HuggingFaceAdapter(
            HttpTransport(fetcher=FakeFetcher(bad_handler))
        ).manifest("owner/model", "b" * 40, None, Budget())
        self.assertFalse(bad.complete)
        self.assertEqual(bad.entries[0].identity_quality, "unknown")


class GitHubTests(unittest.TestCase):
    def git(self, sha="c" * 40, code=0, stderr=""):
        return SimpleNamespace(
            returncode=code,
            stdout=(f"{sha}\tHEAD\n" if code == 0 else ""),
            stderr=stderr,
        )

    def test_head_git_constraints_and_errors(self):
        calls = []
        adapter = GitHubAdapter(git_runner=lambda argv, timeout: calls.append(argv) or self.git())
        result = adapter.resolve_head("owner@github.com/model", Budget())
        self.assertTrue(result.ok)
        self.assertEqual(result.sha, "c" * 40)
        self.assertIn("http.followRedirects=false", calls[0])
        self.assertIn("ls-remote", calls[0])
        self.assertEqual(calls[0][-1], "HEAD")
        self.assertEqual(calls[0][-2], "https://github.com/owner/model.git")
        self.assertNotIn("--recursive", calls[0])
        self.assertNotIn("lfs", " ".join(calls[0]))

        for code, stderr, expected in (
            (2, "", NOT_FOUND),
            (128, "Authentication failed", INACCESSIBLE),
            (128, "Could not resolve host: github.com", TRANSIENT),
        ):
            adapter = GitHubAdapter(
                git_runner=lambda argv, timeout, c=code, s=stderr: self.git(
                    code=c, stderr=s
                )
            )
            self.assertEqual(
                adapter.resolve_head("owner@github.com/model", Budget()).error_class,
                expected,
            )

    def test_tree_mapping_subtrees_and_no_body_fetches(self):
        root = {
            "sha": "c" * 40,
            "truncated": True,
            "tree": [
                {"path": "README.md", "mode": "100644", "type": "blob", "sha": "1" * 40, "size": 10},
                {"path": "link", "mode": "120000", "type": "blob", "sha": "2" * 40, "size": 7},
                {"path": "sub", "mode": "160000", "type": "commit", "sha": "3" * 40},
                {"path": "models", "mode": "040000", "type": "tree", "sha": "d" * 40},
            ],
        }
        shallow = {
            "sha": "c" * 40,
            "truncated": False,
            "tree": root["tree"],
        }
        subtree = {
            "sha": "d" * 40,
            "truncated": False,
            "tree": [
                {"path": "model.gguf", "mode": "100644", "type": "blob", "sha": "4" * 40, "size": 999},
            ],
        }

        def handler(url, headers, max_bytes):
            if "/trees/" + "d" * 40 in url:
                return resp(200, subtree)
            if "recursive=1" in url:
                return resp(200, root)
            return resp(200, shallow)

        fetcher = FakeFetcher(handler)
        adapter = GitHubAdapter(HttpTransport(fetcher=fetcher))
        result = adapter.manifest("owner@github.com/model", "c" * 40, None, Budget())
        self.assertTrue(result.complete)
        by_path = {e.path: e for e in result.entries}
        self.assertEqual(by_path["README.md"].kind, "file")
        self.assertEqual(by_path["README.md"].digest_algorithm, "git-sha1")
        self.assertEqual(by_path["link"].kind, "symlink")
        self.assertEqual(by_path["sub"].kind, "submodule")
        self.assertEqual(by_path["model.gguf"].git_oid, "4" * 40)
        urls = [c[0] for c in fetcher.calls]
        for url in urls:
            self.assertTrue(url.startswith("https://api.github.com/repos/owner/model/git/trees/"))
            self.assertNotIn("/blobs/", url)
            self.assertNotIn("/contents/", url)
            self.assertNotIn("/raw/", url)
        # Truncated tree is walked; budget exhaustion keeps partial evidence incomplete.
        tight = Budget(max_pages=1)
        partial = GitHubAdapter(HttpTransport(fetcher=fetcher)).manifest(
            "owner@github.com/model", "c" * 40, None, tight
        )
        self.assertFalse(partial.complete)
        self.assertIn(partial.reason, ("tree_budget_exhausted", "page budget exhausted"))
        # Missing blob size is incomplete.
        missing = {
            "sha": "c" * 40,
            "truncated": False,
            "tree": [
                {"path": "x.bin", "mode": "100644", "type": "blob", "sha": "5" * 40}
            ],
        }
        bad = GitHubAdapter(
            HttpTransport(fetcher=FakeFetcher(lambda *a: resp(200, missing)))
        ).manifest("owner@github.com/model", "c" * 40, None, Budget())
        self.assertFalse(bad.complete)
        self.assertEqual(bad.reason, "missing file size")

    def test_recent_feed_not_assumed(self):
        page = GitHubAdapter().list_changes(None, Budget())
        self.assertEqual(page.error_class, "unsupported")


class ModelScopeTests(unittest.TestCase):
    def test_hosts_stay_separate_and_manifest_is_pinned(self):
        refs = [
            RepoRef.from_key("owner@modelscope.cn/model"),
            RepoRef.from_key("owner@modelscope.ai/model"),
        ]
        self.assertNotEqual(refs[0].identity_key, refs[1].identity_key)
        self.assertEqual(refs[0].host, "modelscope.cn")
        self.assertEqual(refs[1].host, "modelscope.ai")
        adapter = ModelScopeAdapter(
            git_runner=lambda argv, timeout: SimpleNamespace(
                returncode=0, stdout="e" * 40 + "\tHEAD\n", stderr=""
            )
        )
        self.assertIsInstance(adapter_for(refs[0]), ModelScopeAdapter)

        model = {"Code": 200, "Data": {"Visibility": 5, "GmtModified": "2026-12-17T00:00:00Z"}}
        files = {
            "Code": 200,
            "Data": {
                "Files": [
                    {
                        "Path": "Qwen.gguf",
                        "Type": "blob",
                        "Size": 100,
                        "Sha256": "f" * 64,
                        "Mode": "33188",
                        "IsLFS": True,
                    },
                    {
                        "Path": "README.md",
                        "Type": "blob",
                        "Size": 10,
                        "Sha256": "1" * 64,
                        "Mode": "33188",
                        "IsLFS": False,
                    },
                    {"Path": "dir", "Type": "tree"},
                ]
            },
        }

        def handler(url, headers, max_bytes):
            if "/repo/files" in url:
                return resp(200, files)
            return resp(200, model)

        fetcher = FakeFetcher(handler)
        transport = HttpTransport(fetcher=fetcher)
        ms = ModelScopeAdapter(transport, git_runner=adapter.git_runner)
        result = ms.manifest(refs[0], "e" * 40, None, Budget())
        self.assertTrue(result.complete)
        self.assertEqual(result.visibility, "public")
        by_path = {e.path: e for e in result.entries}
        self.assertEqual(by_path["Qwen.gguf"].lfs_sha256, "f" * 64)
        self.assertEqual(by_path["Qwen.gguf"].identity_quality, "lfs_sha256")
        self.assertEqual(by_path["README.md"].identity_quality, "provider_sha256")
        self.assertTrue(
            any("Revision=" + "e" * 40 in url for url, *_ in fetcher.calls)
        )
        self.assertTrue(
            all(url.startswith("https://www.modelscope.cn/api/v1/models/") for url, *_ in fetcher.calls)
        )

        # .ai resolves against its own host and does not reuse .cn state.
        fetcher_ai = FakeFetcher(handler)
        ms_ai = ModelScopeAdapter(
            HttpTransport(fetcher=fetcher_ai), git_runner=adapter.git_runner
        )
        head = ms_ai.resolve_head(refs[1], Budget())
        self.assertTrue(head.ok)
        self.assertTrue(
            all("modelscope.ai" in url for url, *_ in fetcher_ai.calls)
        )
        # Missing or unknown visibility is not inferred public.
        for data in ({}, {"Visibility": 0}):
            bad = ModelScopeAdapter(
                HttpTransport(
                    fetcher=FakeFetcher(
                        lambda url, headers, limit, d=data: resp(
                            200, {"Code": 200, "Data": d}
                        )
                    )
                ),
                git_runner=adapter.git_runner,
            )
            self.assertEqual(
                bad.resolve_head(refs[0], Budget()).error_class,
                "unknown_visibility",
            )


if __name__ == "__main__":
    unittest.main()
