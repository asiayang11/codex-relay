import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
import zipfile
from pathlib import Path
from unittest.mock import patch

from codex_relay import catalog, crypto
from codex_relay.snapshot import (
    Entry, RelayError, Snapshot, collect, decode_snapshot, encode_snapshot, validate_path,
)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.project = str(uuid.uuid4())

    def test_rejects_traversal_credentials_and_colliding_names(self):
        for path in ("../secret", "/absolute", "one/.env.local", "one/auth.json",
                     "one/.ssh/file", "one\\file", "one/．．/file"):
            with self.subTest(path=path), self.assertRaises(RelayError):
                validate_path(path)
        bad = Snapshot(self.project, (Entry("file", "A/one", b"a"), Entry("file", "a/two", b"b")))
        with self.assertRaises(RelayError):
            decode_snapshot(encode_snapshot(bad), self.project)

    def test_does_not_follow_links_or_read_codex_home(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "source.txt").write_text("hello", encoding="utf-8")
            (root / "link.txt").symlink_to(root / "source.txt")
            with self.assertRaises(OSError):
                collect(root, self.project, {"history": ["link.txt"]})
            with patch.dict(os.environ, CODEX_HOME=temporary), self.assertRaises(RelayError):
                collect(root, self.project, {"history": ["source.txt"]})
            custom_home = root / "other-home"
            custom_home.mkdir()
            (custom_home / "private.txt").write_text("omitted", encoding="utf-8")
            with patch.dict(os.environ, CODEX_HOME=str(custom_home)), self.assertRaises(RelayError):
                collect(root, self.project, {"history": ["other-home/private.txt"]})

    def test_rejects_manifest_payload_mismatch_and_project_mismatch(self):
        snapshot = Snapshot(self.project, (Entry("history", "chat.txt", "历史".encode()),))
        self.assertEqual(decode_snapshot(encode_snapshot(snapshot), self.project), snapshot)
        with self.assertRaises(RelayError):
            decode_snapshot(encode_snapshot(snapshot), str(uuid.uuid4()))
        invalid = io.BytesIO()
        with zipfile.ZipFile(invalid, "w") as archive:
            archive.writestr("manifest.json", snapshot.manifest())
            archive.writestr("data/0", b"changed")
        with self.assertRaises(RelayError):
            decode_snapshot(invalid.getvalue(), self.project)

    def test_local_catalog_keeps_projects_and_versions_separate(self):
        with tempfile.TemporaryDirectory() as temporary:
            database = Path(temporary) / "vault" / "catalog.sqlite"
            first = Snapshot(self.project, (Entry("history", "chat.txt", b"first"),))
            second = Snapshot(self.project, (Entry("history", "chat.txt", b"second"),))
            with catalog.connect(database, write=True) as db:
                self.assertTrue(catalog.save(db, first))
                self.assertFalse(catalog.save(db, first))
                self.assertTrue(catalog.save(db, second))
            with catalog.connect(database) as db:
                self.assertEqual(len(catalog.inventory(db, self.project)), 2)
                with self.assertRaises(RelayError):
                    catalog.select_snapshot(db, self.project, None)
                with self.assertRaises(RelayError):
                    catalog.select_snapshot(db, str(uuid.uuid4()), first.identifier)
            self.assertEqual(database.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "requires OpenSSH")
    def test_envelope_verifies_signature_before_calling_decryptor(self):
        snapshot = Snapshot(self.project, (Entry("history", "chat.txt", b"synthetic text"),))
        real_call = crypto.run_tool
        decrypted_inputs = []

        def with_test_cipher(args, payload, **kwargs):
            if args[0] != "age":
                return real_call(args, payload, **kwargs)
            if "-d" not in args:
                return subprocess.CompletedProcess(args, 0, b"test ciphertext")
            decrypted_inputs.append(payload)
            return subprocess.CompletedProcess(args, 0, encode_snapshot(snapshot))

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            signing_key = directory / "signing"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(signing_key)],
                           check=True, capture_output=True)
            with patch.object(crypto, "run_tool", side_effect=with_test_cipher):
                path = directory / "sample.relay"
                path.write_bytes(crypto.create_package(snapshot, [], signing_key))
                with zipfile.ZipFile(path) as original:
                    signature = original.read("payload.sig")
                self.assertEqual(crypto.open_package(
                    path, self.project, directory / "identity", signing_key.with_suffix(".pub"),
                ), snapshot)
                self.assertEqual(decrypted_inputs, [b"test ciphertext"])
                with zipfile.ZipFile(path, "w") as tampered:
                    tampered.writestr("payload.age", b"changed")
                    tampered.writestr("payload.sig", signature)
                with self.assertRaisesRegex(RelayError, "签名不匹配"):
                    crypto.open_package(path, self.project, directory / "identity",
                                        signing_key.with_suffix(".pub"))
                self.assertEqual(decrypted_inputs, [b"test ciphertext"])


@unittest.skipUnless(
    all(shutil.which(name) for name in ("age", "age-keygen", "ssh-keygen", "gitleaks")),
    "requires age, OpenSSH and Gitleaks",
)
class CLIIntegrationTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.transport = self.root / "transport"
        self.transport.mkdir()
        self.destination = self.root / "target"
        self.destination.mkdir()
        self.catalog = self.destination / "vault" / "catalog.sqlite"
        self.project = str(uuid.uuid4())
        self.identity = self.destination / "identity"
        self.other_identity = self.root / "other-identity"
        for path in (self.identity, self.other_identity):
            subprocess.run(["age-keygen", "-o", str(path)], check=True, capture_output=True)
        self.recipient = subprocess.check_output(
            ["age-keygen", "-y", str(self.identity)], text=True,
        ).strip()
        self.signing_key = self.root / "source-signing"
        self.other_signing_key = self.root / "other-signing"
        for path in (self.signing_key, self.other_signing_key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
                           check=True, capture_output=True)
        self.env = os.environ.copy()
        self.env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

    def cli(self, *args, success=True):
        result = subprocess.run(
            [sys.executable, "-m", "codex_relay", "--store", str(self.catalog), *args],
            env=self.env, text=True, capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 0 if success else 1, result.stderr)
        return result

    def text(self, relative, content):
        path = self.source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def export_args(self, *extra):
        return ("export", str(self.source), "--project", self.project, "--output",
                str(self.transport), "--recipient", self.recipient, *extra)

    def publish(self, *args):
        preview = self.cli(*args)
        approval = preview.stdout.splitlines()[-1].split()[-1]
        return Path(self.cli(*args, "--approve", approval, "--signing-key",
                             str(self.signing_key)).stdout.strip())

    def open_args(self, package, *, identity=None, signer=None, project=None):
        return (str(package), "--project", project or self.project, "--identity",
                str(identity or self.identity), "--signer",
                str((signer or self.signing_key).with_suffix(".pub")))

    def test_real_encrypted_round_trip_through_two_local_roots(self):
        self.text("handoff/prefs.md", "偏好：用中文核对。")
        self.text("handoff/memory.md", "记忆：发布前演练。")
        self.text("handoff/next.md", "接手：继续接口测试。")
        self.text("handoff/chat.txt", "完整历史：最近决定")
        self.text(".agents/skills/review/SKILL.md", "# review\nInspect the files.")
        self.text(".agents/skills/review/examples/notes.md", "Demo notes")
        self.text("src/example.py", "print('hello')\n")
        package = self.publish(*self.export_args(
            "--preferences", "handoff/prefs.md", "--memory", "handoff/memory.md",
            "--handoff", "handoff/next.md", "--history", "handoff/chat.txt",
            "--skill", ".agents/skills/review", "--file", "src/example.py",
        ))
        self.assertNotIn("完整历史".encode(), package.read_bytes())
        transferred = self.destination / package.name
        shutil.copyfile(package, transferred)
        shutil.rmtree(self.source)
        self.cli("verify", *self.open_args(transferred))
        self.assertFalse(self.catalog.exists())
        self.assertIn("已导入", self.cli("import", *self.open_args(transferred)).stdout)
        self.assertIn("已存在", self.cli("import", *self.open_args(transferred)).stdout)
        self.assertEqual(len(self.cli("list", "--project", self.project).stdout.splitlines()), 1)
        self.assertIn("handoff/chat.txt", self.cli("search", "--project", self.project, "最近决定").stdout)
        self.assertEqual(self.cli("show", "--project", self.project, "handoff/chat.txt").stdout,
                         "完整历史：最近决定")
        handoff = self.cli("continue", "--project", self.project).stdout
        self.assertIn("继续接口测试", handoff)
        self.assertIn("发布前演练", handoff)
        self.assertIn("用中文核对", handoff)
        self.assertNotIn("完整历史", handoff)
        existing = self.destination / "src" / "example.py"
        existing.parent.mkdir()
        existing.write_text("keep", encoding="utf-8")
        output = Path(self.cli("restore", "--project", self.project,
                               "--parent", str(self.destination)).stdout.strip())
        self.assertEqual(existing.read_text(encoding="utf-8"), "keep")
        self.assertEqual((output / "project-files/src/example.py").read_text(encoding="utf-8"),
                         "print('hello')\n")
        self.assertTrue((output / "skills-review/.agents/skills/review/examples/notes.md").is_file())

    def test_wrong_signer_wrong_identity_tamper_and_wrong_project_fail_closed(self):
        self.text("chat.txt", "prior chat")
        package = self.publish(*self.export_args("--history", "chat.txt"))
        for overrides in ({"identity": self.other_identity}, {"signer": self.other_signing_key},
                          {"project": str(uuid.uuid4())}):
            with self.subTest(overrides=overrides):
                self.cli("import", *self.open_args(package, **overrides), success=False)
        with zipfile.ZipFile(package) as source:
            ciphertext = bytearray(source.read("payload.age"))
            signature = source.read("payload.sig")
        ciphertext[-1] ^= 1
        tampered = self.transport / "tampered.relay"
        with zipfile.ZipFile(tampered, "w") as output:
            output.writestr("payload.age", ciphertext)
            output.writestr("payload.sig", signature)
        failure = self.cli("import", *self.open_args(tampered), success=False)
        self.assertIn("签名不匹配", failure.stderr)
        self.assertFalse(self.catalog.exists())

    def test_approval_changes_and_secret_scan_blocks_publication(self):
        self.text("selected.txt", "Before approval")
        args = self.export_args("--file", "selected.txt")
        approval = self.cli(*args).stdout.splitlines()[-1].split()[-1]
        self.text("selected.txt", "Changed after approval")
        changed = self.cli(*args, "--approve", approval, "--signing-key", str(self.signing_key),
                           success=False)
        self.assertIn("计划哈希已变化", changed.stderr)
        fixture = "ghp_" + "Ex7D5mNwjCtE92qr6RbLAcZKU3YFgvaTP8sH"
        self.text("selected.txt", f"synthetic example {fixture}\n")
        blocked = self.cli(*args, success=False)
        self.assertIn("命中泄密规则", blocked.stderr)
        self.assertNotIn(fixture, blocked.stdout + blocked.stderr)
        self.assertEqual(list(self.transport.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
