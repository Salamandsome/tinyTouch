"""The updater: image signatures, the release download and `tinytouch.py update` against the fake
device on a pseudo-terminal."""

import hashlib
import io
import json
import struct
import sys
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tinytouch as tt  # noqa: E402
import tinytouch_serial as ts  # noqa: E402
import tinytouch_update as tu  # noqa: E402
from fake_device import FakeDevice, ModemLines, new_state  # noqa: E402


KEY = rsa.generate_private_key(public_exponent=65537, key_size=3072)


def signed_image(key, body=b"\xa5" * (2 * tu.SECTOR)):
    """An image laid out like an ESP-IDF v2 signed app, signed by `key`."""
    digest = hashlib.sha256(body).digest()
    numbers = key.public_key().public_numbers()
    signature = key.sign(digest, padding.PSS(padding.MGF1(hashes.SHA256()), 32),
                         utils.Prehashed(hashes.SHA256()))
    block = (bytes([tu.SIG_MAGIC, tu.SIG_VERSION, 0, 0]) + digest
             + numbers.n.to_bytes(384, "little") + numbers.e.to_bytes(4, "little")
             + bytes(388) + int.from_bytes(signature, "big").to_bytes(384, "little"))
    block += struct.pack("<I", zlib.crc32(block)) + bytes(16)
    return body + block + b"\xff" * (tu.SECTOR - len(block))


def key_sha256(key):
    spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


def release(version, image, **ota):
    """A release's files by name: its manifest, `ota` changing the image's entry, and image."""
    entry = {"file": "tiny_touch_unified.bin", "size": len(image),
             "sha256": hashlib.sha256(image).hexdigest(), **ota}
    return {"release-manifest.json": json.dumps({"version": version, "ota": entry}).encode(),
            "tiny_touch_unified.bin": image}


class SignatureTest(unittest.TestCase):
    def test_valid_image_returns_its_key(self):
        image = signed_image(KEY)
        self.assertEqual(tu.signing_key_sha256(image), key_sha256(KEY))
        tu.check_image(image, pinned=key_sha256(KEY))

    def test_other_key_is_refused(self):
        with self.assertRaisesRegex(tu.UpdateError, "not with upstream"):
            tu.check_image(signed_image(KEY))

    def test_changed_body_is_refused(self):
        image = bytearray(signed_image(KEY))
        image[10] ^= 1
        with self.assertRaisesRegex(tu.UpdateError, "digest"):
            tu.signing_key_sha256(bytes(image))

    def test_forged_signature_is_refused(self):
        image = bytearray(signed_image(KEY))
        start = 2 * tu.SECTOR
        image[start + 900] ^= 1
        image[start + 1196:start + 1200] = struct.pack("<I", zlib.crc32(image[start:start + 1196]))
        with self.assertRaisesRegex(tu.UpdateError, "does not verify"):
            tu.signing_key_sha256(bytes(image))

    def test_unsigned_image_is_refused(self):
        with self.assertRaisesRegex(tu.UpdateError, "no signature block"):
            tu.signing_key_sha256(b"\x00" * (3 * tu.SECTOR))


class ReleaseTest(unittest.TestCase):
    def test_fetch_checks_the_manifest(self):
        image = b"\x01" * 5000
        get = lambda files: lambda url: files[url.rsplit("/", 1)[1]]  # noqa: E731
        self.assertEqual(tu.fetch_release("0.1.34", get(release("0.1.34", image))), image)
        for name, version, ota, error in (
                ("hash mismatch", "0.1.34", {"sha256": "0" * 64}, "does not match"),
                ("path in file name", "0.1.34", {"file": "../x.bin"}, "malformed"),
                ("other version in manifest", "0.1.33", {}, "does not describe")):
            with self.subTest(name), self.assertRaisesRegex(tu.UpdateError, error):
                tu.fetch_release(version, get(release("0.1.34", image, **ota)))
        with self.assertRaises(tu.UpdateError):  # a manifest that is not an object
            tu.fetch_release("0.1.34", lambda url: b"[]")


class StageTest(unittest.TestCase):
    def test_failed_write_aborts_with_token(self):
        state = new_state(fail_write_at=tu.CHUNK)
        with ts.Port(FakeDevice(state).path) as port, self.assertRaises(ts.DeviceError):
            tu.stage(port, bytes(range(256)) * 40, say=lambda _: None)  # four chunks
        token = next(c for c in state.commands if c.startswith("OTA BEGIN")).split()[2]
        self.assertEqual(state.commands[-1], f"OTA ABORT {token}")
        self.assertIsNone(state.ota_token)
        self.assertFalse(any(c.startswith("OTA COMMIT") for c in state.commands))


class MainTest(unittest.TestCase):
    """`tinytouch.py update` end to end: a fake download, the fake 0.1.34 console."""

    image = signed_image(KEY)

    def run_main(self, *argv, state=None, pinned=None):
        """Run `update *argv` with the release served locally and `pinned` (default: the test key)
        as the release key; the device is a fake on a pseudo-terminal."""
        state = state or new_state()
        if not state.paths:
            FakeDevice(state)
        files = release(argv[0], self.image)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(tu.urllib.request, "urlopen",
                               lambda url, timeout: io.BytesIO(files[url.rsplit("/", 1)[1]])), \
                mock.patch.object(tu.check_image, "__defaults__", (pinned or key_sha256(KEY),)), \
                mock.patch.object(tu, "find_ports", lambda: list(state.paths)), \
                mock.patch.object(ts.fcntl, "ioctl", ModemLines()), \
                redirect_stdout(out), redirect_stderr(err):
            code = tt.main(["update", *argv])
        self.state, self.out, self.err = state, out.getvalue(), err.getvalue()
        return code

    def test_stages_the_image(self):
        self.assertEqual(self.run_main("0.1.35"), 0)
        self.assertEqual(bytes(self.state.uploaded), self.image)
        self.assertEqual(self.state.commands[:3], ["STATUS", "OTA ABORT", "AUTH"])
        self.assertTrue(self.state.commands[-1].startswith("OTA COMMIT "))

    def test_other_key_is_refused_before_the_device(self):
        self.assertEqual(self.run_main("0.1.35", pinned=tu.UPSTREAM_KEY_SHA256), 1)
        self.assertEqual(self.state.commands, [])

    def test_writes_nothing_past_status(self):
        older = "older than the device's firmware 0.1.34"
        for name, argv, device, code, text in (  # its output on stdout if 0, else stderr
                ("busy OTA", ("0.1.35",), dict(ota="staged"), 1, "ota=idle"),
                ("other protocol", ("0.1.35",), dict(protocol="5"), 1, "protocol=6"),
                ("same version", ("0.1.34",), {}, 0, "Already on this version"),
                ("check", ("0.1.35", "--check"), {}, 0, "nothing written"),
                ("downgrade", ("0.1.33",), {}, 1, older),
                ("downgrade check", ("0.1.33", "--check"), {}, 1, older),
                ("versions compare as numbers", ("0.1.9",), dict(firmware="0.1.10"), 1, "older"),
                ("newer as a number", ("0.1.10", "--check"), dict(firmware="0.1.9"), 0,
                 "nothing written"),
                ("development build", ("0.1.35", "--check"), dict(firmware="development"), 1,
                 "--allow-downgrade"),
                ("a release's development build", ("0.1.35", "--check"),
                 dict(firmware="0.1.35-dev"), 1, "--allow-downgrade")):
            with self.subTest(name):
                self.assertEqual(self.run_main(*argv, state=new_state(**device)), code)
                self.assertIn(text, self.err if code else self.out)
                self.assertEqual(self.state.commands, ["STATUS"])

    def test_unconfirmed_staging_is_an_error(self):
        for reply in ("OK OTA STAGED", "OK OTA COMMIT"):
            self.assertEqual(self.run_main("0.1.35", state=new_state(staged_reply=reply)), 1)

    def test_downgrade_with_permission(self):
        self.assertEqual(self.run_main("0.1.33", "--allow-downgrade"), 0)
        self.assertEqual(bytes(self.state.uploaded), self.image)


if __name__ == "__main__":
    unittest.main()
