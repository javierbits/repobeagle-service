import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rb_service import hub, tokens
from rb_service.providers import Budget, HttpTransport, HuggingFaceAdapter
from rb_service.providers.base import HttpResponse


def resp(body, status=200, headers=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    return HttpResponse(status=status, headers=headers or {}, body=body, url="")


class TokenLoadingTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.root = Path(self.td.name)
        self.token = self.root / "token"
        self.token.write_text("hf_file_token\n", encoding="utf-8")
        self.token.chmod(0o600)
        self.clean_env = {
            "RB_HF_TOKEN_FILE": "",
            "HF_TOKEN": "",
            "HUGGING_FACE_HUB_TOKEN": "",
        }

    def test_precedence_and_file_validation(self):
        with mock.patch.dict(
            "os.environ",
            {
                "RB_HF_TOKEN_FILE": str(self.token),
                "HF_TOKEN": "hf_env_token",
                "HUGGING_FACE_HUB_TOKEN": "hf_legacy_token",
            },
            clear=False,
        ):
            self.assertEqual(tokens.hf_token("explicit"), "explicit")
            self.assertEqual(tokens.hf_token(), "hf_file_token")
        with mock.patch.dict("os.environ", self.clean_env, clear=False):
            with mock.patch.dict("os.environ", {"HF_TOKEN": "hf_env_token"}):
                self.assertEqual(tokens.hf_token(), "hf_env_token")
            default = self.root / ".cache" / "huggingface" / "token"
            default.parent.mkdir(parents=True)
            default.write_text("hf_default_token\n", encoding="utf-8")
            with mock.patch("rb_service.tokens.Path.home", return_value=self.root):
                self.assertEqual(tokens.hf_token(), "hf_default_token")
        link = self.root / "link"
        link.symlink_to(self.token)
        self.assertIsNone(tokens.read_token_file(link))
        bad = self.root / "bad"
        bad.write_text("has space\n", encoding="utf-8")
        self.assertIsNone(tokens.read_token_file(bad))

    def test_hub_requests_use_token_file_by_default(self):
        seen = []

        class FakeResponse:
            def __init__(self):
                self.headers = {}
                self.status = 200

            def read(self, _size=-1):
                return b"[]"

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class FakeOpener:
            def open(self, request, timeout=None):
                seen.append(request)
                return FakeResponse()

        with (
            mock.patch.dict("os.environ", {"RB_HF_TOKEN_FILE": str(self.token)}),
            mock.patch("urllib.request.build_opener", return_value=FakeOpener()),
        ):
            data, next_url = hub.list_models_page(token=None)
        self.assertEqual(data, [])
        self.assertIsNone(next_url)
        self.assertEqual(seen[0].get_header("Authorization"), "Bearer hf_file_token")

    def test_adapter_sends_authorization_to_hub_only_when_configured(self):
        calls = []

        def handler(url, headers, _timeout, _max_bytes):
            calls.append((url, dict(headers)))
            if "/tree/" in url:
                return resp([])
            if "/api/models/" in url:
                return resp(
                    {
                        "sha": "a" * 40,
                        "private": False,
                        "gated": False,
                        "disabled": False,
                    }
                )
            return resp([])

        transport = HttpTransport(fetcher=handler)
        with mock.patch.dict("os.environ", {"RB_HF_TOKEN_FILE": str(self.token)}, clear=False):
            adapter = HuggingFaceAdapter(transport)
            self.assertTrue(adapter.list_changes(None, Budget()).complete)
            self.assertTrue(adapter.resolve_head("owner/model", Budget()).ok)
            self.assertTrue(adapter.manifest("owner/model", "a" * 40, None, Budget()).complete)
        self.assertEqual(len(calls), 4)
        for _, headers in calls:
            self.assertEqual(headers.get("Authorization"), "Bearer hf_file_token")

        calls.clear()
        empty_home = self.root / "empty-home"
        empty_home.mkdir()
        with (
            mock.patch.dict(
                "os.environ",
                {
                    "RB_HF_TOKEN_FILE": "",
                    "HF_TOKEN": "",
                    "HUGGING_FACE_HUB_TOKEN": "",
                },
                clear=False,
            ),
            mock.patch("rb_service.tokens.Path.home", return_value=empty_home),
        ):
            adapter = HuggingFaceAdapter(HttpTransport(fetcher=handler))
            adapter.list_changes(None, Budget())
        self.assertNotIn("Authorization", calls[0][1])


if __name__ == "__main__":
    unittest.main()
