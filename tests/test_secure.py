"""Tests for secure.py: private storage, retention, signed notes, the secret scan and ignore rules."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/round-table/scripts"))
spec = importlib.util.spec_from_file_location("secure", ROOT / "skills/round-table/scripts/secure.py")
secure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(secure)


class SecureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_private_dir_and_write_are_owner_only(self):
        folder = secure.private_dir(self.root / "a" / "b")
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        secure.private_write(folder / "x.json", "{}")
        self.assertEqual((folder / "x.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(folder.glob("*.tmp")), [])

    def age(self, path, days):
        old = time.time() - days * 86400
        for folder, dirs, files in os.walk(path):
            for name in files + dirs:
                os.utime(os.path.join(folder, name), (old, old))
        os.utime(path, (old, old))

    def test_purge_removes_only_old_unlocked_records(self):
        home = self.root / "home"
        old_run = home / "runs" / "20250101" / "old"
        new_run = home / "runs" / "20250101" / "new"
        locked = home / "rooms" / "busy"
        old_room = home / "rooms" / "stale"
        keys = home / "keys"
        for folder in (old_run, new_run, locked, old_room, keys):
            folder.mkdir(parents=True)
            (folder / "f.txt").write_text("x")
        (locked / "round.lock").write_text("123")
        for folder in (old_run, locked, old_room, keys):
            self.age(folder, 40)
        removed = secure.purge(home, 30)
        self.assertFalse(old_run.exists())
        self.assertFalse(old_room.exists())
        self.assertTrue(new_run.exists())
        self.assertTrue(locked.exists())
        self.assertTrue(keys.exists(), "keys are never purged")
        self.assertEqual(len(removed), 2)
        self.assertEqual(secure.purge(home, 0), [])

    def test_maybe_purge_runs_at_most_daily_and_honors_off(self):
        home = self.root / "home"
        stale = home / "out" / "x"
        stale.mkdir(parents=True)
        self.age(stale, 99)
        self.assertEqual(secure.maybe_purge(home, {"retention_days": 0}), [])
        self.assertTrue(stale.exists())
        self.assertEqual(len(secure.maybe_purge(home, {})), 1)
        again = home / "out" / "y"
        again.mkdir()
        self.age(again, 99)
        self.assertEqual(secure.maybe_purge(home, {}), [], "second run within a day does nothing")

    def test_signed_notes_verify_and_tampering_fails(self):
        inbox = self.root / "home" / "rooms" / "task" / "inbox"
        note = secure.write_signed_note(inbox, "n.md", "hello")
        self.assertTrue(secure.note_is_signed(note, "hello"))
        self.assertFalse(secure.note_is_signed(note, "hello!"))
        other = inbox / "o.md"
        other.write_text("hi")
        self.assertFalse(secure.note_is_signed(other, "hi"))
        self.assertTrue((self.root / "home" / "keys" / "notes.key").is_file())

    def test_secret_scan_reads_the_whole_of_a_long_line(self):
        # RT-007: lines were cut at 4000 characters, so a key late in minified JSON passed the gate.
        key = "AKIA" + "QWERTYUIOPASDFGH"
        hits = secure.scan_text('{"pad": "' + "a" * 5000 + '", "aws": "' + key + '"}')
        self.assertEqual([h["kind"] for h in hits], ["aws-access-key"])

    def test_password_beside_a_word_containing_test_is_still_a_secret(self):
        # RT-024: "latest" in a comment used to wave a real password through.
        hits = secure.scan_text('password = "Pr0dR34lPw9"  # latest rotation')
        self.assertEqual([h["kind"] for h in hits], ["password-assignment"])
        self.assertEqual(secure.scan_text('test_db = {password: "Pr0dR34lPw9"}'), [])

    def test_password_preview_shows_only_the_length(self):
        # RT-032: the first four characters of a password are part of the password.
        hit = secure.scan_text('password = "hunter2hunter2"')[0]
        self.assertEqual(hit["preview"], "…14")
        self.assertTrue(secure.scan_text("aws = 'AKIA" + "QWERTYUIOPASDFGH'")[0]["preview"].startswith("AKIA"))

    def test_utf16_files_are_scanned_and_unreadable_files_are_reported(self):
        # RT-012: a UTF-16 .env was skipped as binary, and skipped files passed as clean.
        (self.root / ".env").write_bytes(b"\xff\xfe" + ("AWS=AKIA" + "QWERTYUIOPASDFGH\n").encode("utf-16-le"))
        (self.root / "blob.dat").write_bytes(b"\0\1\2binary")
        (self.root / "icon.png").write_bytes(b"png")
        skipped = []
        hits = secure.scan_files(self.root, [".env", "blob.dat", "icon.png"], [], skipped)
        self.assertEqual([h["file"] for h in hits], [".env"])
        self.assertEqual(sorted(s["file"] for s in skipped), ["blob.dat", "icon.png"])

    def test_a_non_ascii_signature_is_unsigned_not_a_crash(self):
        # RT-021: compare_digest raised TypeError on non-ASCII text and broke note collection.
        inbox = self.root / "home" / "rooms" / "task" / "inbox"
        note = secure.write_signed_note(inbox, "n.md", "hello")
        note.with_name("n.md.sig").write_text("é" * 64, encoding="utf-8")
        self.assertFalse(secure.note_is_signed(note, "hello"))

    def test_secret_scan_finds_real_shapes_and_skips_placeholders(self):
        text = "\n".join([
            "aws = 'AKIAQWERTYUIOPASDFGH'",
            "token: ghp_" + "a1" * 18,
            "-----BEGIN RSA PRIVATE KEY-----",
            'password = "hunter2hunter2"',
            'password = "changeme-please"',
            "api_key = '<your key here>'",
            "db = postgres://app:s3cretpw@db:5432/x",
            "nothing here",
        ])
        kinds = [(h["line"], h["kind"]) for h in secure.scan_text(text, "f")]
        self.assertIn((1, "aws-access-key"), kinds)
        self.assertIn((2, "github-token"), kinds)
        self.assertIn((3, "private-key"), kinds)
        self.assertIn((4, "password-assignment"), kinds)
        self.assertIn((7, "connection-string"), kinds)
        self.assertNotIn(5, [k[0] for k in kinds])
        self.assertNotIn(6, [k[0] for k in kinds])
        for hit in secure.scan_text(text, "f"):
            self.assertNotIn("hunter2hunter2", hit["preview"])

    def test_scan_files_skips_binaries_ignored_and_missing(self):
        (self.root / "a.py").write_text("k='AKIAQWERTYUIOPASDFGH'\n")
        (self.root / "b.bin").write_bytes(b"\0AKIAQWERTYUIOPASDFGH")
        (self.root / "fixtures").mkdir()
        (self.root / "fixtures" / "c.py").write_text("k='AKIAQWERTYUIOPASDFGH'\n")
        hits = secure.scan_files(self.root, ["a.py", "b.bin", "fixtures/c.py", "gone.py"], ["fixtures/"])
        self.assertEqual([h["file"] for h in hits], ["a.py"])

    def test_ignore_rules(self):
        rules = ["*.env", "/build", "secrets/", "node_modules"]
        self.assertTrue(secure.ignored("config/prod.env", rules))
        self.assertTrue(secure.ignored("build/x.js", rules))
        self.assertFalse(secure.ignored("src/build/x.js", rules))
        self.assertTrue(secure.ignored("secrets/key.txt", rules))
        self.assertTrue(secure.ignored("web/node_modules/a.js", rules))
        self.assertFalse(secure.ignored("src/app.py", rules))
        (self.root / ".roundtableignore").write_text("# c\n*.pem\n\n")
        self.assertEqual(secure.load_ignore(self.root), ["*.pem"])


if __name__ == "__main__":
    unittest.main()
