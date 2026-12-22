import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from ops import contabo_image_check
from ops.contabo_image_check import ImageCheckError, check_image

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "ops" / "spec.contabo.example.json"
DIGEST = "a" * 64
IMAGE = f"ghcr.io/javierbits/repobeagle@sha256:{DIGEST}"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def load_spec():
    spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    spec["image"] = IMAGE
    return spec


class ContaboImageCheckTests(unittest.TestCase):
    def runner(self, *, platform="linux/amd64", repo_digests=None, network="true isolated"):
        repo_digests = repo_digests if repo_digests is not None else [IMAGE]

        def run(cmd):
            if cmd[:4] == ["docker", "image", "inspect", "--format"]:
                fmt = cmd[4]
                if fmt == "{{.Os}}/{{.Architecture}}":
                    return 0, platform + "\n", ""
                if fmt == "{{.Id}}":
                    return 0, "sha256:" + "b" * 64 + "\n", ""
                if fmt == "{{json .RepoDigests}}":
                    return 0, json.dumps(repo_digests) + "\n", ""
            if cmd[:4] == ["docker", "network", "inspect", "--format"]:
                return 0, network + "\n", ""
            return 1, "", "unexpected command"

        return run

    def test_amd64_image_on_isolated_network_qualifies(self):
        result = check_image(IMAGE, spec=load_spec(), runner=self.runner(), now=NOW)
        self.assertTrue(result["ok"])
        self.assertEqual(result["platform"], "linux/amd64")
        self.assertEqual(result["network"], "rb-restricted-contabo")
        self.assertTrue(result["network_internal"])
        self.assertTrue(result["gateway_isolated"])
        self.assertTrue(result["arm64_image_rejected"])
        self.assertEqual(result["qualification_action"], "open")
        self.assertEqual(result["checked_at"], "2026-12-22T12:00:00Z")
        self.assertRegex(result["qualification_digest"], r"^[0-9a-f]{64}$")
        self.assertEqual(result["spec_digest"], result["spec_digest"].lower())

    def test_arm64_image_rejected(self):
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(
                IMAGE,
                spec=load_spec(),
                runner=self.runner(platform="linux/arm64"),
                now=NOW,
            )
        self.assertIn("expected linux/amd64, found linux/arm64", str(ctx.exception))

    def test_network_and_digest_requirements(self):
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(
                IMAGE,
                spec=load_spec(),
                runner=self.runner(network="false isolated"),
                now=NOW,
            )
        self.assertIn("internal with an isolated gateway", str(ctx.exception))
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(
                IMAGE,
                spec=load_spec(),
                runner=self.runner(
                    repo_digests=["ghcr.io/javierbits/repobeagle@sha256:" + "c" * 64]
                ),
                now=NOW,
            )
        self.assertIn("repo digest not recorded", str(ctx.exception))

    def test_spec_platform_image_and_network_mismatch(self):
        spec = load_spec()
        spec["platform"] = "linux/arm64"
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(IMAGE, spec=spec, runner=self.runner(), now=NOW)
        self.assertIn("expected 'linux/amd64'", str(ctx.exception))
        spec = load_spec()
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(
                "ghcr.io/javierbits/repobeagle@sha256:" + "c" * 64,
                spec=spec,
                runner=self.runner(),
                now=NOW,
            )
        self.assertIn("does not match qualified image", str(ctx.exception))
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(
                IMAGE,
                spec=load_spec(),
                network="rb-restricted-other",
                runner=self.runner(),
                now=NOW,
            )
        self.assertIn("does not match worker specification", str(ctx.exception))
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(IMAGE, spec=load_spec(), network="bridge", runner=self.runner(), now=NOW)
        self.assertIn("dedicated rb-restricted", str(ctx.exception))
        with self.assertRaises(ImageCheckError) as ctx:
            check_image(
                "ghcr.io/javierbits/repobeagle:latest", spec=load_spec(), runner=self.runner()
            )
        self.assertIn("digest-pinned", str(ctx.exception))

    def test_missing_docker_or_image_reports_actionable_failure(self):
        def missing(cmd):
            return 127, "", "docker unavailable"

        with self.assertRaises(ImageCheckError) as ctx:
            check_image(IMAGE, spec=load_spec(), runner=missing, now=NOW)
        self.assertIn("docker image inspect failed", str(ctx.exception))

    def test_cli_writes_qualification_only_on_success(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "qualification.json"
            spec_path = Path(td) / "spec.json"
            spec_path.write_text(json.dumps(load_spec()), encoding="utf-8")
            old = contabo_image_check._default_runner
            contabo_image_check._default_runner = self.runner()
            try:
                code = contabo_image_check.main(
                    [
                        "--image",
                        IMAGE,
                        "--spec",
                        str(spec_path),
                        "--out",
                        str(out),
                        "--now",
                        "2026-12-22T12:00:00Z",
                    ]
                )
                self.assertEqual(code, 0)
                self.assertTrue(out.is_file())
                doc = json.loads(out.read_text())
                self.assertEqual(doc["platform"], "linux/amd64")
                out.unlink()
                contabo_image_check._default_runner = lambda cmd: (
                    1,
                    "linux/arm64\n",
                    "",
                )
                code = contabo_image_check.main(
                    [
                        "--image",
                        IMAGE,
                        "--spec",
                        str(spec_path),
                        "--out",
                        str(out),
                        "--now",
                        "2026-12-22T12:00:00Z",
                    ]
                )
                self.assertEqual(code, 1)
                self.assertFalse(out.exists())
            finally:
                contabo_image_check._default_runner = old


if __name__ == "__main__":
    unittest.main()
