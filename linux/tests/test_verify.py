"""The PAM verifier and pairing (tinytouch_piv.py) against a fake pcsc layer and a software card.

Everything runs in temporary directories: the key store, sysfs, /proc and /run lookups and the
smart-card module are the verifier's module-level names, patched here. Nothing touches the
system or a device.
"""

import errno
import io
import json
import os
import pwd
import re
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

TESTS = Path(__file__).resolve().parent
LINUX = TESTS.parent
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(LINUX))
import tinytouch_piv as tp  # noqa: E402
import tinytouch_serial as ts  # noqa: E402
from fake_device import FakeDevice, new_state  # noqa: E402
from fake_libs import FakePam, FakeSystemd  # noqa: E402
from fake_pcsc import FakeCard, FakeScard, self_signed, shared_key, spki_pem  # noqa: E402
from test_serial import ModemLines  # noqa: E402

USER = pwd.getpwuid(os.getuid()).pw_name
SUDO_PROMPT = "Touch tinyTouch to approve sudo, or press Enter for password."
NO_TOUCH = "Touch timed out. Enter password."
NOT_AVAILABLE = "Touch failed. Enter password."


def prompt():
    """The prompt of a wait without a terminal (item 1 of step 5)."""
    return "Touch tinyTouch or enter password to continue."


class Recorder(io.StringIO):
    """Standard output that remembers what had been flushed."""

    def __init__(self):
        super().__init__()
        self.flushed = ""

    def flush(self):
        super().flush()
        self.flushed = self.getvalue()


def child_env(env: dict) -> dict:
    """A subprocess test's environment, keeping the run's PYTHONDONTWRITEBYTECODE."""
    env = dict(env)
    if "PYTHONDONTWRITEBYTECODE" in os.environ:
        env["PYTHONDONTWRITEBYTECODE"] = os.environ["PYTHONDONTWRITEBYTECODE"]
    return env


def spki_der(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


@unittest.skipUnless(tp.USER_NAME.fullmatch(USER), "the test user's name is not a PAM user name")
class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tinytouch-verify-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.tmp)])
        self.root = self.tmp / "root"
        self.keys = self.root / "etc" / "tinytouch" / "keys"
        self.keys.mkdir(parents=True)
        for directory in (self.root, self.root / "etc", self.keys.parent, self.keys):
            directory.chmod(0o755)
        self.sys = self.tmp / "sys"
        self.add_usb("1-1", "1d6b", "0002", "Linux", "xHCI Host Controller")
        (self.sys / "bus" / "usb" / "devices" / "usb1").mkdir()
        self.add_usb("1-4", "303a", "4001", "tinyTouch", "tinyTouch")
        self.systemd = FakeSystemd()
        self.pam = FakePam()
        self.confdir = self.root / tp.PAM_CONFDIR.relative_to("/")  # the faillock service
        self.confdir.mkdir(parents=True)
        for directory in self.confdir.relative_to(self.root).parents:
            (self.root / directory).chmod(0o755)
        self.confdir.chmod(0o755)
        self.faillock = self.confdir / tp.FAILLOCK_SERVICE
        self.faillock.write_bytes((LINUX / "pam.d" / tp.FAILLOCK_SERVICE).read_bytes())
        self.faillock.chmod(0o644)
        self.proc = self.tmp / "proc"
        self.proc.mkdir()
        self.scard = FakeScard()
        self.card = self.scard.card
        self.logs = []
        self.alarms = []  # in-process, the watchdog only records: no real alarm in the runner
        self.parent = os.getppid()
        patches = mock.patch.multiple(
            tp, SYS_ROOT=self.sys, KEY_DIR=self.keys, TRUSTED_ROOT=self.root,
            TRUSTED_UID=os.getuid(), BACKUP_ROOT=self.root / "var" / "lib" / "tinytouch" / "backup",
            PROC=self.proc, POLL=0.01, READER_WAIT=0.3, ABSENT_POLL=0.02, BACKOFF=(0.02, 0.16),
            BAD_PAUSE=0.05, scard=self.scard, systemd=self.systemd, pam=self.pam,
            PAM_CONFDIR=self.confdir, write_log=self.capture_log,
            alarm=self.alarms.append, getppid=lambda: self.parent)
        patches.start()
        self.addCleanup(patches.stop)
        self.env = {"PAM_TYPE": "auth", "PAM_USER": USER, "PAM_SERVICE": "tinytouch-test"}

    def add_usb(self, name, vendor, product, manufacturer, title):
        device = self.sys / "bus" / "usb" / "devices" / name
        device.mkdir(parents=True)
        for field, value in (("idVendor", vendor), ("idProduct", product),
                             ("manufacturer", manufacturer), ("product", title)):
            (device / field).write_text(value + "\n")

    def capture_log(self, priority, line):
        self.logs.append((priority, line))

    def enrol_keys(self, *keys, mode=0o644, user=USER):
        path = self.keys / f"{user}.pem"
        path.write_bytes(b"".join(spki_pem(k) for k in keys))
        path.chmod(mode)
        return path

    def run_main(self, *argv, env=None):
        out = Recorder()
        started = time.monotonic()
        with redirect_stdout(out):
            code = tp.main(list(argv), dict(self.env if env is None else env))
        self.elapsed = time.monotonic() - started
        self.out, self.flushed = out.getvalue(), out.flushed
        return code

    def entries(self, kind=None):
        """The journal entries sent, or those of one kind."""
        return [e for e in self.systemd.journal
                if kind is None or e["MESSAGE_ID"] == tp.MESSAGE_IDS[kind]]

    def assert_card_left_clean(self):
        self.assertEqual(self.scard.outside_transaction, 0)
        self.assertEqual(self.scard.in_transaction, set())
        self.assertEqual(self.scard.handles, {})
        self.assertEqual(self.scard.contexts, self.scard.released)

    def results(self):
        """The text of every event: journal entries, then any syslog lines."""
        return [e["MESSAGE"] for e in self.systemd.journal] + [line for _, line in self.logs]


class VerifyTest(Fixture):
    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)

    def test_touch_is_verified(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.out, prompt() + "\n")
        self.assertEqual(self.flushed, self.out)
        # probe refused, touched challenge signed, then the window-kind probes: 9A refused (slot
        # used), 9D signed (the touch window's second operation)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x6982, 0x9000])
        self.assertEqual(self.card.ga_slots, [0x9A, 0x9A, 0x9A, 0x9D])
        self.assertTrue(all(len(b) == 256 for b in self.card.blocks))
        self.assertEqual(len(set(self.card.blocks)), len(self.card.blocks))  # a nonce each
        self.assert_card_left_clean()
        self.assertIn("result=ok", self.results()[-1])

    def test_probe_goes_before_the_prompt(self):
        seen = []
        out = Recorder()
        self.card.on_ga[1] = lambda card: seen.append(out.getvalue())
        self.card.on_ga[2] = "touch"
        with redirect_stdout(out):
            self.assertEqual(tp.main(["--timeout", "5"], dict(self.env)), 0)
        self.assertEqual(seen, [""])

    def test_forged_signature(self):
        self.card.tamper = lambda reply: reply[:-1] + bytes([reply[-1] ^ 1])
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 5)
        self.assert_card_left_clean()

    def test_short_or_garbage_reply(self):
        for tamper in (lambda r: r[:200], lambda r: b"\x01\x02",
                       lambda r: b"\x7c\x82\x01\x05\x82\x82\x01\x01" + r[8:] + b"\x00",
                       lambda r: r + b"\x00", lambda r: r[:1] + b"\x81" + r[2:]):
            with self.subTest(tamper=tamper):
                self.card.window = None
                self.card.tamper = tamper
                self.card.on_ga = {self.card.ga_count + 2: "touch"}
                self.assertEqual(self.run_main("--timeout", "5"), 5)

    def test_signature_by_another_key(self):
        self.scard.cards = {"tinyTouch 00 00": FakeCard(shared_key(1), self_signed(self.card.key))}
        self.scard.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 5)

    def test_refused_for_ever_times_out(self):
        self.assertEqual(self.run_main("--timeout", "0.5"), 1)
        self.assertGreaterEqual(self.elapsed, 0.5)
        self.assertLess(self.elapsed, 1.0)
        self.assertEqual(self.out, prompt() + "\n" + NO_TOUCH + "\n")
        self.assertEqual(self.flushed, self.out)
        self.assertIn("reason=timeout", self.results()[-1])

    def test_absent_device_is_fast(self):
        subprocess.run(["rm", "-rf", str(self.sys / "bus" / "usb" / "devices" / "1-4")])
        self.assertEqual(self.run_main("--timeout", "5"), 2)
        self.assertLess(self.elapsed, 0.05)
        self.assertEqual(self.scard.calls, [])
        self.assertEqual(self.out, "")

    def test_other_espressif_device_is_absent(self):
        (self.sys / "bus" / "usb" / "devices" / "1-4" / "product").write_text("Other\n")
        self.assertEqual(self.run_main(), 2)

    def test_reader_that_never_shows_is_absent(self):
        self.scard.hidden_polls = 10 ** 6
        self.assertEqual(self.run_main("--timeout", "5"), 2)
        self.assertLess(self.elapsed, 1.0)
        self.assertEqual(self.out, "")

    def test_pcscd_going_away_while_looking_is_absent_at_once(self):
        self.scard.SCardListReaders = lambda context, groups: (self.scard.SCARD_E_NO_SERVICE, [])
        self.assertEqual(self.run_main("--timeout", "5"), 2)
        self.assertLess(self.elapsed, 0.1)
        self.assertIn("result=absent reason=pcscd", self.results()[-1])
        self.assert_card_left_clean()

    def test_cold_pcscd_reader_shows_late(self):
        self.scard.hidden_polls = 5
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)

    def test_unknown_key(self):
        self.enrol_keys(shared_key(1))
        self.assertEqual(self.run_main(), 3)
        self.assertEqual(self.card.ga_count, 0)
        self.assertEqual(self.out, "")
        self.assert_card_left_clean()

    def test_no_key_file(self):
        (self.keys / f"{USER}.pem").unlink()
        self.assertEqual(self.run_main(), 3)
        self.assertEqual(self.scard.calls, [])

    def test_no_key_directory(self):
        subprocess.run(["rm", "-rf", str(self.keys.parent)])
        self.assertEqual(self.run_main(), 3)

    def test_several_keys_and_readers(self):
        other = FakeCard(shared_key(1))
        self.scard.cards = {"tinyTouch 00 00": other, "tinyTouch 01 00": self.card}
        self.enrol_keys(shared_key(2), self.card.key)
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(other.ga_count, 0)
        self.assert_card_left_clean()

    def test_card_without_certificate(self):
        self.card.cert = b""
        self.assertEqual(self.run_main(), 3)

    def test_certificate_with_unknown_key_algorithm(self):
        rsa_oid = bytes.fromhex("06092a864886f70d010101")  # rsaEncryption, in the SPKI only
        self.assertEqual(self.card.cert.count(rsa_oid), 1)
        self.card.cert = self.card.cert.replace(rsa_oid, rsa_oid[:-1] + b"\x63")
        self.assertEqual(self.run_main(), 3)
        self.assertIn("reason=other_key", self.results()[-1])
        self.assert_card_left_clean()

    def test_stale_touch_window_is_discarded(self):
        self.card.touch()  # a touch made before sudo started
        self.card.on_ga[3] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.card.results, [0x9000, 0x6982, 0x9000, 0x6982, 0x9000])
        self.assertEqual(self.out, "An earlier touch was ignored. " + prompt() + "\n")
        self.assertEqual(sum("event=stale_window" in line for line in self.results()), 1)
        self.assertEqual([e["PRIORITY"] for e in self.entries("stale_window")],
                         [str(tp.syslog.LOG_WARNING)])

    def test_stale_auth_window_is_drained(self):
        self.card.auth()  # the CLI's serial AUTH: eight operations, slots may repeat
        self.card.on_ga[10] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.card.results, [0x9000] * 8 + [0x6982, 0x9000, 0x6982, 0x9000])

    def test_auth_window_after_refusal_is_rejected(self):
        self.card.on_ga[2] = "auth"
        self.assertEqual(self.run_main("--timeout", "5"), 5)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x9000])
        self.assertIn("reason=auth_window", self.results()[-1])

    def auth_window_with(self, operations):
        def hook(card):
            card.auth()
            card.window.operations = operations
        return hook

    def test_auth_window_with_one_operation_left_is_rejected(self):
        # The main challenge spends its last operation, so the 9A probe is refused as in a touch
        # window; the 9D probe tells them apart.
        self.card.on_ga[2] = self.auth_window_with(1)
        self.assertEqual(self.run_main("--timeout", "5"), 5)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x6982, 0x6982])
        self.assertEqual(self.card.ga_slots, [0x9A, 0x9A, 0x9A, 0x9D])
        self.assertIn("reason=window_kind", self.results()[-1])
        self.assertIn("result=bad_signature", self.results()[-1])
        self.assert_card_left_clean()

    def test_auth_window_with_two_operations_left_is_rejected(self):
        self.card.on_ga[2] = self.auth_window_with(2)
        self.assertEqual(self.run_main("--timeout", "5"), 5)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x9000])
        self.assertIn("reason=auth_window", self.results()[-1])

    def test_touch_window_with_9d_already_spent_fails_closed(self):
        def touched_then_9d_used(card):
            card.touch()
            card.window.slots |= 0x02  # another client's GA 9D, as piv.c accounts it
            card.window.operations -= 1
        self.card.on_ga[2] = touched_then_9d_used
        self.assertEqual(self.run_main("--timeout", "5"), 5)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x6982, 0x6982])
        self.assertIn("reason=window_kind", self.results()[-1])

    def test_malformed_9d_probe_reply_is_rejected(self):
        def tamper_9d(card):
            card.touch()
            card.tamper = lambda reply: reply if card.ga_count < 4 else reply[:200]
        self.card.on_ga[2] = tamper_9d
        self.assertEqual(self.run_main("--timeout", "5"), 5)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x6982, 0x9000])
        self.assertIn("reason=window_kind", self.results()[-1])

    def test_window_kind_probes_use_fresh_blocks(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(len(self.card.blocks), 4)
        self.assertEqual(len(set(self.card.blocks)), 4)

    def test_retry_before_any_refusal_is_not_a_refusal(self):
        # A stale window, then a card reset on the first challenge (a Retry): the stale
        # signature that follows, after reconnecting, must still be discarded.
        self.card.touch()
        real = tp.find_card

        def found_then_reset(*args):
            found = real(*args)
            self.scard.reset_at.add(self.scard.transmits + 1)
            return found
        with mock.patch.object(tp, "find_card", found_then_reset):
            self.assertEqual(self.run_main("--timeout", "0.5"), 1)
        self.assertEqual(self.scard.reconnects, 1)
        self.assertEqual(self.card.results[0], 0x9000)  # the stale window signed, and was ignored
        self.assertIn("reason=timeout", self.results()[-1])

    def test_signature_through_get_response(self):
        self.card.chunk_ga = True
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)

    def test_get_response_rounds_are_bounded(self):
        start = []

        def endless(card):
            start.append(card.get_responses)
            card.chunk_ga = card.endless_61 = True
        self.card.on_ga[1] = endless
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 5)
        self.assertEqual(self.card.get_responses - start[0], tp.MAX_GET_RESPONSE)

    def test_endless_certificate_is_no_match(self):
        self.card.endless_61 = True
        self.assertEqual(self.run_main(), 3)
        self.assertEqual(self.card.get_responses, tp.MAX_GET_RESPONSE)

    def test_reset_card_reconnects(self):
        self.card.on_ga[2] = lambda card: self.scard.reset_at.add(self.scard.transmits + 1)
        self.card.on_ga[3] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.scard.reconnects, 1)
        self.assert_card_left_clean()

    def test_another_clients_transaction_is_waited_for(self):
        self.card.on_ga[1] = lambda card: self.scard.hold_transaction(0.2)
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertGreaterEqual(self.elapsed, 0.2)

    def test_a_transaction_held_past_the_deadline_ends_the_wait_after_it(self):
        self.card.on_ga[1] = lambda card: self.scard.hold_transaction(0.5)
        self.assertEqual(self.run_main("--timeout", "0.3"), 1)
        self.assertGreaterEqual(self.elapsed, 0.5)
        self.assertIn("reason=timeout", self.results()[-1])

    def test_card_removed_while_waiting(self):
        self.card.on_ga[2] = lambda card: setattr(self.scard, "removed_at",
                                                  self.scard.transmits + 1)
        self.assertEqual(self.run_main("--timeout", "5"), 2)
        self.assert_card_left_clean()

    def test_internal_error_is_70(self):
        self.card.on_ga[1] = lambda card: setattr(self.scard, "raise_at",
                                                  self.scard.transmits + 1)
        self.assertEqual(self.run_main("--timeout", "5"), 70)
        self.assertIn("result=internal", self.results()[-1])
        self.assertIn("error=RuntimeError", self.results()[-1])
        self.assertIn(f"service=tinytouch-test user={USER} tty= ", self.results()[-1])

    def test_parent_gone_ends_the_wait(self):
        calls = []

        def parent():
            calls.append(1)
            return self.parent if len(calls) < 5 else 1
        with mock.patch.object(tp, "getppid", parent):
            self.assertEqual(self.run_main("--timeout", "5"), 1)
        self.assertLess(self.elapsed, 1.0)
        self.assert_card_left_clean()
        self.assertIn(f"service=tinytouch-test user={USER} tty= mode=timed result=password "
                      "reason=parent_gone", self.results()[-1])

    def test_log_failure_does_not_change_the_result(self):
        def broken(priority, line):
            raise OSError("no syslog")
        for journal in (-111, OSError("no journal")):
            with self.subTest(journal=journal):
                self.systemd.journal_error = journal
                self.card.window = None
                self.card.on_ga = {self.card.ga_count + 2: "touch"}
                with mock.patch.object(tp, "write_log", broken):
                    self.assertEqual(self.run_main("--timeout", "5"), 0)

    def test_timeout_zero_waits_until_parent_goes(self):
        calls = []

        def parent():
            calls.append(1)
            return self.parent if len(calls) < 40 else 1
        with mock.patch.object(tp, "getppid", parent):
            self.assertEqual(self.run_main("--timeout", "0"), 1)
        self.assertGreater(self.card.ga_count, 10)


EXCLUSIVE = FakeScard.SCARD_SHARE_EXCLUSIVE
RESIDENT_PROMPT = "Touch tinyTouch to approve tinytouch-test."


def forged(reply):
    return reply[:-1] + bytes([reply[-1] ^ 1])


class ResidentTest(Fixture):
    """--timeout 0, the lock screen's listener: it outlasts absence, removal, resets, pcscd
    restarts and refusals, holds the card exclusively, and ends only on 0, 3, 4 or PAM gone."""

    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)
        self.usb = self.sys / "bus" / "usb" / "devices" / "1-4"

    def listen(self):
        return self.run_main("--timeout", "0")

    def leave_after(self, seconds):
        """PAM goes away `seconds` from now; returns the patch (stop it to bring PAM back)."""
        until = time.monotonic() + seconds
        patch = mock.patch.object(tp, "getppid",
                                  lambda: self.parent if time.monotonic() < until else 1)
        patch.start()
        self.addCleanup(patch.stop)
        return patch

    def later(self, seconds, action):
        timer = threading.Timer(seconds, action)
        timer.start()
        self.addCleanup(timer.cancel)

    def unplug(self) -> FakeCard:
        """The device leaves the USB bus: sysfs, then pcscd, lose it."""
        shutil.rmtree(self.usb)
        return self.scard.unplug()

    def plug(self, card, name="tinyTouch 01 00"):
        self.scard.plug(card, name)
        self.add_usb("1-4", "303a", "4001", "tinyTouch", "tinyTouch")

    def kinds(self):
        names = {value: kind for kind, value in tp.MESSAGE_IDS.items()}
        return [names[e["MESSAGE_ID"]] for e in self.entries()]

    def test_touch_is_verified_with_the_card_held_exclusively(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(self.out, RESIDENT_PROMPT + "\n")
        self.assertEqual(self.scard.connects, [("tinyTouch 00 00", EXCLUSIVE)])
        self.assertEqual(self.kinds(), ["waiting", "result"])
        self.assertEqual(self.entries("waiting")[0]["TINYTOUCH_MODE"], "resident")
        self.assertIn("result=ok reason=verified", self.results()[-1])
        self.assert_card_left_clean()

    def test_alarm_is_rearmed_on_every_loop(self):
        self.card.on_ga[30] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertGreaterEqual(len(self.alarms), 30)
        self.assertEqual(set(self.alarms), {tp.HEARTBEAT})
        shutil.rmtree(self.usb)  # and while the device is away
        self.alarms.clear()
        self.leave_after(0.3)
        self.assertEqual(self.listen(), 1)
        self.assertGreaterEqual(len(self.alarms), 8)
        self.assertEqual(set(self.alarms), {tp.HEARTBEAT})

    def test_absent_device_is_waited_for_with_sysfs_alone(self):
        card = self.unplug()
        calls_when_plugged = []

        def plug():
            calls_when_plugged.append(list(self.scard.calls))
            self.plug(card, "tinyTouch 00 00")
        self.later(0.25, plug)
        card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertGreaterEqual(self.elapsed, 0.25)
        self.assertEqual(calls_when_plugged, [[]])  # no pcscd context while it was away
        self.assertEqual(self.kinds(), ["waiting", "result"])

    def test_unplug_and_replug_under_a_new_name(self):
        def pull(card):
            gone = self.unplug()
            self.later(0.15, lambda: self.plug(gone, "tinyTouch 01 00"))
        self.card.on_ga[3] = pull
        self.card.on_ga[5] = "touch"  # the second listening's second challenge
        self.assertEqual(self.listen(), 0)
        self.assertEqual(self.scard.connects, [("tinyTouch 00 00", EXCLUSIVE),
                                               ("tinyTouch 01 00", EXCLUSIVE)])
        self.assertEqual(self.kinds(), ["waiting", "paused", "waiting", "result"])
        self.assertEqual(self.entries("paused")[0]["TINYTOUCH_REASON"], "absent")
        self.assertEqual(self.scard.contexts, 2)  # the first was released while away
        self.assertEqual(self.out, (RESIDENT_PROMPT + "\n") * 2)
        self.assert_card_left_clean()

    def test_card_errors_drop_the_handle_and_list_again(self):
        for name, error in (("reset", "reset_at"), ("removed", "removed_at")):
            with self.subTest(name):
                self.scard.connects.clear()
                self.systemd.journal.clear()
                self.scard.removed_at = None
                self.card.window = None
                start = self.card.ga_count

                def fail(card, error=error):
                    if error == "reset_at":
                        self.scard.reset_at.add(self.scard.transmits + 1)
                    else:  # only the handle: sysfs never saw the device go
                        self.scard.removed_at = self.scard.transmits + 1
                        self.later(0.05, lambda: setattr(self.scard, "removed_at", None))
                self.card.on_ga = {start + 2: fail, start + 4: "touch"}
                self.assertEqual(self.listen(), 0)
                self.assertEqual(self.scard.reconnects, 0)
                self.assertGreaterEqual(len(self.scard.connects), 2)  # removed: until it answers
                self.assertEqual({share for _, share in self.scard.connects}, {EXCLUSIVE})
                self.assertEqual(self.kinds(), ["waiting", "paused", "waiting", "result"])
                self.assertEqual(self.entries("paused")[0]["TINYTOUCH_REASON"], "removed")
                self.assert_card_left_clean()

    def test_a_bad_reply_while_connecting_is_not_another_key(self):
        # Right after a resume the card may answer outside what the firmware sends: that is
        # tried again, not taken for another user's key (exit 3).
        for knob in ("select_failures", "garbled_certs"):
            with self.subTest(knob):
                self.systemd.journal.clear()
                self.card.window = None
                setattr(self.card, knob, 3)
                self.card.on_ga = {self.card.ga_count + 2: "touch"}
                self.assertEqual(self.listen(), 0)
                self.assertEqual(getattr(self.card, knob), 0)
                self.assertEqual(self.kinds(), ["waiting", "result"])
                self.assert_card_left_clean()

    def test_no_certificate_is_another_key(self):
        self.card.cert = b""
        self.assertEqual(self.listen(), 3)
        self.assertIn("reason=other_key", self.results()[-1])

    def test_a_card_failing_its_challenges_is_backed_off(self):
        self.scard.failing_challenges_until = time.monotonic() + 0.6
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        during = [t for t in self.scard.connect_times if t < self.scard.failing_challenges_until]
        self.assertTrue(3 <= len(during) <= 10, len(during))  # not a spin
        gaps = [b - a for a, b in zip(during, during[1:])]
        for gap, want in zip(gaps, [min(tp.BACKOFF[0] * 2 ** n, tp.BACKOFF[1]) for n in range(9)]):
            self.assertGreaterEqual(gap, want * 0.95, gaps)

    def test_another_client_holding_the_card_is_told_once(self):
        other = self.scard.hold("tinyTouch 00 00", FakeScard.SCARD_SHARE_SHARED)
        self.later(0.6, lambda: self.scard.let_go(other))
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(self.kinds(), ["paused", "waiting", "result"])
        self.assertEqual(self.entries("paused")[0]["TINYTOUCH_REASON"], "busy")

    def test_pcscd_restart_makes_a_new_context(self):
        # The closed socket fails reads with SCARD_F_COMM_ERROR and writes with
        # SCARD_E_NO_SERVICE (winscard_msg.c).
        for error in (FakeScard.SCARD_F_COMM_ERROR, FakeScard.SCARD_E_NO_SERVICE):
            with self.subTest(error=hex(error)):
                self.scard.contexts = self.scard.released = 0
                self.systemd.journal.clear()
                self.card.window = None
                start = self.card.ga_count
                self.card.on_ga = {start + 2: lambda card, e=error: self.scard.restart(e),
                                   start + 4: "touch"}
                self.assertEqual(self.listen(), 0)
                self.assertEqual(self.scard.contexts, 2)
                self.assertEqual(self.kinds(), ["waiting", "paused", "waiting", "result"])
                self.assertEqual(self.entries("paused")[0]["TINYTOUCH_REASON"], "pcscd")
                self.assert_card_left_clean()

    def assert_doubling(self, times, refusals):
        gaps = [b - a for a, b in zip(times, times[1:])]
        wanted = [min(tp.BACKOFF[0] * 2 ** n, tp.BACKOFF[1]) for n in range(refusals)]
        self.assertEqual(len(gaps), refusals)
        for gap, want in zip(gaps, wanted):
            self.assertGreaterEqual(gap, want * 0.95, (gaps, wanted))
            self.assertLess(gap, want + 0.1, (gaps, wanted))

    def test_refused_context_is_retried_with_a_doubling_back_off(self):
        self.scard.refuse_contexts = 6
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assert_doubling(self.scard.establish_times, 6)

    def test_refused_connection_is_retried_with_a_doubling_back_off(self):
        self.scard.refuse_connects = 4
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assert_doubling(self.scard.connect_times, 4)
        self.assertEqual(self.scard.contexts, 1)

    def test_back_off_starts_again_when_the_device_returns(self):
        self.scard.refuse_contexts = 4
        real = self.scard.SCardEstablishContext

        def establish(scope):
            if len(self.scard.establish_times) == 3:  # backing off 0.16 s by now
                shutil.rmtree(self.usb)
                self.later(0.05, lambda: self.add_usb("1-4", "303a", "4001", "tinyTouch",
                                                      "tinyTouch"))
            return real(scope)
        self.scard.SCardEstablishContext = establish
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        times = self.scard.establish_times
        self.assertEqual(len(times), 5)
        self.assertLess(times[4] - times[3], tp.BACKOFF[0] + 0.05)

    def test_waits_for_another_wait_holding_the_card(self):
        other = self.scard.hold("tinyTouch 00 00", FakeScard.SCARD_SHARE_SHARED)
        self.later(0.2, lambda: self.scard.let_go(other))
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertGreaterEqual(self.elapsed, 0.2)
        self.assertEqual(self.scard.connects, [("tinyTouch 00 00", EXCLUSIVE)])

    def test_other_waits_find_the_card_busy(self):
        self.scard.hold("tinyTouch 00 00", EXCLUSIVE)  # the lock screen, listening
        self.assertEqual(self.run_main("--timeout", "10"), 2)
        self.assertLess(self.elapsed, tp.READER_WAIT + 0.2)
        self.assertEqual(self.out, "")
        self.assertIn("result=absent reason=busy", self.results()[-1])

    def test_ends_only_on_a_touch_no_key_config_or_pam_gone(self):
        with self.subTest("away until PAM goes"):
            shutil.rmtree(self.usb)
            pam = self.leave_after(0.3)
            self.assertEqual(self.listen(), 1)
            self.assertGreaterEqual(self.elapsed, 0.3)
            self.assertEqual(self.scard.calls, [])
            self.assertIn("reason=parent_gone", self.results()[-1])
            pam.stop()
        self.add_usb("1-4", "303a", "4001", "tinyTouch", "tinyTouch")
        with self.subTest("another key"):
            self.enrol_keys(shared_key(1))
            self.assertEqual(self.listen(), 3)
            self.assertLess(self.elapsed, 1.0)
            self.assertIn("reason=other_key", self.results()[-1])
        with self.subTest("no key file"):
            (self.keys / f"{USER}.pem").unlink()
            self.assertEqual(self.listen(), 3)
            self.assertLess(self.elapsed, 0.05)
        with self.subTest("unsafe key file"):
            self.enrol_keys(self.card.key, mode=0o666)
            self.assertEqual(self.listen(), 4)
            self.assertLess(self.elapsed, 0.05)

    def bad_then_touch(self, setup, reason):
        self.card.on_ga[2] = setup
        self.card.on_ga[6] = lambda card: (setattr(card, "tamper", None), card.touch())
        self.assertEqual(self.listen(), 0)
        refused = self.entries("refused")
        self.assertEqual([e["TINYTOUCH_REASON"] for e in refused], [reason])
        self.assertEqual(refused[0]["PRIORITY"], str(tp.syslog.LOG_ERR))
        self.assertEqual(self.kinds(), ["waiting", "refused", "result"])

    def test_a_forged_signature_is_refused_and_listening_goes_on(self):
        self.bad_then_touch(lambda card: (setattr(card, "tamper", forged), card.touch()),
                            "bad_signature")

    def test_a_malformed_reply_is_refused_and_listening_goes_on(self):
        self.bad_then_touch(lambda card: (setattr(card, "tamper", lambda r: r[:200]), card.touch()),
                            "malformed")

    def test_an_exhausted_auth_window_is_refused_and_listening_goes_on(self):
        def auth_with_one_left(card):
            card.auth()
            card.window.operations = 1
        self.bad_then_touch(auth_with_one_left, "window_kind")

    def test_bad_signatures_back_off_then_stop_challenges(self):
        touched, held = [], []

        def touch_forged(card):
            touched.append((time.monotonic(), len(self.alarms)))
            card.tamper = forged
            card.touch()
        for n in range(tp.BAD_CAP + 1):
            self.card.on_ga[2 + 4 * n] = touch_forged  # each bad one costs 3 GAs, then a refusal
        self.leave_after(1.0)
        self.later(0.8, lambda: held.append(dict(self.scard.shares)))
        self.assertEqual(self.listen(), 1)
        self.assertEqual(len(touched), tp.BAD_CAP)  # nothing challenged after the cap
        self.assertEqual(self.card.ga_count, 4 * tp.BAD_CAP)
        gaps = [b[0] - a[0] for a, b in zip(touched, touched[1:])]
        self.assertTrue(all(gap >= tp.BAD_PAUSE for gap in gaps), gaps)
        self.assertEqual([e["TINYTOUCH_REASON"] for e in self.entries("refused")],
                         ["bad_signature"] * tp.BAD_CAP)
        self.assertEqual(len(self.entries("capped")), 1)
        self.assertGreater(len(self.alarms), touched[-1][1] + 10)  # still re-armed when capped
        self.assertEqual(list(held[0].values()), [EXCLUSIVE])  # the card stays held
        self.assertIn("reason=parent_gone", self.results()[-1])
        self.assert_card_left_clean()

    def test_unlocked_touch_is_accepted(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(self.pam.calls, [(tp.FAILLOCK_SERVICE, USER, self.confdir, 0x8000)])

    def test_locked_out_touch_is_refused_until_the_lockout_ends(self):
        self.pam.results = [tp.PAM_AUTH_ERR]
        self.card.on_ga[2] = "touch"
        self.card.on_ga[6] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(len(self.pam.calls), 2)
        self.assertEqual(self.kinds(), ["waiting", "refused", "result"])
        refused = self.entries("refused")[0]
        self.assertEqual(refused["TINYTOUCH_REASON"], "locked")
        self.assertEqual(refused["PRIORITY"], str(tp.syslog.LOG_WARNING))

    def test_faillock_errors_refuse_the_touch_and_listening_goes_on(self):
        self.pam.results = [26, OSError("libpam.so.0: cannot open shared object file")]
        for ga in (2, 6, 10):
            self.card.on_ga[ga] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual([e["TINYTOUCH_REASON"] for e in self.entries("refused")],
                         ["faillock_error"] * 2)

    def test_faillock_service_file_must_be_there_and_root_owned(self):
        cases = {"missing": lambda: self.faillock.unlink(),
                 "writable": lambda: self.faillock.chmod(0o664),
                 "writable directory": lambda: self.confdir.chmod(0o775),
                 "symlink": lambda: (self.faillock.rename(self.confdir / "real"),
                                     self.faillock.symlink_to(self.confdir / "real"))}
        for name, spoil in cases.items():
            with self.subTest(name):
                spoil()
                self.assertEqual(self.listen(), 4)
                self.assertLess(self.elapsed, 0.05)
                self.assertEqual(self.scard.calls, [])
                self.assertIn("reason=faillock_file", self.results()[-1])
                for path in (self.faillock, self.confdir / "real"):
                    if path.is_symlink() or path.exists():
                        path.unlink()
                self.confdir.chmod(0o755)
                self.faillock.write_bytes((LINUX / "pam.d" / tp.FAILLOCK_SERVICE).read_bytes())
                self.faillock.chmod(0o644)

    def test_timed_waits_leave_faillock_to_their_pam_line(self):
        self.faillock.unlink()
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.pam.calls, [])

    def test_pam_going_away_is_never_taken_for_an_error(self):
        # SIGTERM (PAM's death) raises ParentGone wherever the listener is: inside the journal
        # call or the faillock check, whose error handling must not swallow it.
        for where in ("journal", "faillock"):
            with self.subTest(where):
                self.card.window = None
                self.card.on_ga = {self.card.ga_count + 2: "touch",
                                   self.card.ga_count + 6: "touch"}
                if where == "journal":
                    self.systemd.interrupt = tp.ParentGone()
                else:
                    self.pam.results = [tp.ParentGone()]
                self.assertEqual(self.listen(), 1)
                self.assertIn("reason=parent_gone", self.results()[-1])
                self.assert_card_left_clean()

    def test_a_capped_listener_keeps_the_card_through_replugs(self):
        held, capped_at = [], []
        shares = lambda: sorted(self.scard.shares.values())  # noqa: E731

        def replug(name, sysfs):
            gone = self.unplug() if sysfs else self.scard.unplug()
            if sysfs:
                self.later(0.15, lambda: self.plug(gone, name))
            else:  # re-enumerated under the same name, faster than sysfs is looked at
                self.scard.plug(gone, name)

        def touch_forged(card):
            card.tamper = forged
            card.touch()
            if card.ga_count == 2 + 4 * (tp.BAD_CAP - 1):  # the last one before the cap
                capped_at.append(card.ga_count + 2)
                self.later(0.3, lambda: replug("tinyTouch 01 00", sysfs=True))
                self.later(0.8, lambda: held.append(shares()))
                self.later(0.9, lambda: replug("tinyTouch 01 00", sysfs=False))
                self.later(1.3, lambda: held.append(shares()))
        for n in range(tp.BAD_CAP):
            self.card.on_ga[2 + 4 * n] = touch_forged
        self.leave_after(2.2)
        self.assertEqual(self.listen(), 1)
        self.assertEqual(self.card.ga_count, capped_at[0])  # not one challenge after the cap
        self.assertEqual(self.scard.connects, [("tinyTouch 00 00", EXCLUSIVE),
                                               ("tinyTouch 01 00", EXCLUSIVE),
                                               ("tinyTouch 01 00", EXCLUSIVE)])
        self.assertEqual(held, [[EXCLUSIVE], [EXCLUSIVE]])  # each new reader held at once
        self.assertEqual(self.kinds()[-3:], ["refused", "capped", "result"])
        self.assertIn("reason=parent_gone", self.results()[-1])
        self.assert_card_left_clean()

    def test_stale_window_rule_holds_for_each_listening(self):
        def pull(card):
            gone = self.unplug()

            def back():
                gone.touch()  # a touch while the device was away: spent
                self.plug(gone, "tinyTouch 01 00")
            self.later(0.1, back)
        self.card.on_ga[3] = pull
        self.card.on_ga[6] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(self.card.results[3], 0x9000)  # the stale window, discarded
        self.assertEqual(self.out, RESIDENT_PROMPT + "\nAn earlier touch was ignored. "
                         + RESIDENT_PROMPT + "\n")
        self.assertIn("stale_window", self.kinds())

    def test_a_drained_auth_window_is_noted_once_per_listening(self):
        self.card.auth()  # eight stale signatures before the first refusal
        self.card.on_ga[10] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(self.card.results[:9], [0x9000] * 8 + [0x6982])
        self.assertEqual(self.kinds(), ["stale_window", "waiting", "result"])


class RequestTest(Fixture):
    """PAM_TYPE, PAM_USER, remote sessions and the terminal."""

    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)

    def test_pam_type_must_be_auth(self):
        for value in ("account", "", "auth\n", "AUTH", None):
            with self.subTest(value=value):
                env = dict(self.env, PAM_TYPE=value)
                if value is None:
                    del env["PAM_TYPE"]
                self.assertEqual(self.run_main(env=env), 4)
                self.assertEqual(self.scard.calls, [])
                self.assertEqual(self.out, "")

    def test_user_must_be_valid_and_exist(self):
        for name in ("", "../" + USER, USER + "/..", "Root", "a" * 33, "root\n", "-x",
                     "no_such_user_tinytouch", None):
            with self.subTest(name=name):
                env = dict(self.env, PAM_USER=name)
                if name is None:
                    del env["PAM_USER"]
                self.assertEqual(self.run_main(env=env), 3)
                self.assertEqual(self.scard.calls, [])

    def test_user_name_rule_does_not_rely_on_nss(self):
        me = pwd.getpwnam(USER)
        with mock.patch.object(tp.pwd, "getpwnam", lambda name: me):
            for name in ("../" + USER, "Root", "a" * 33, USER + "\n", "x/../" + USER):
                with self.subTest(name=name):
                    self.assertEqual(self.run_main(env=dict(self.env, PAM_USER=name)), 3)
                    self.assertEqual(self.scard.calls, [])

    def test_remote_session_never_prompts(self):
        self.systemd.remote = 1
        self.assertEqual(self.run_main(), 1)
        self.assertEqual(self.out, "")
        self.assertEqual(self.scard.calls, [])
        self.assertEqual(self.systemd.calls, [("pid_get_session", 0), ("session_is_remote", b"4")])
        self.assertIn("reason=remote ", self.results()[-1])

    def test_local_session_gets_the_touch(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.systemd.calls, [("pid_get_session", 0), ("session_is_remote", b"4")])

    def test_no_login_session_is_local(self):
        self.systemd.session = None  # -ENODATA: polkit's helper, the lock screen, tmux panes
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.systemd.calls, [("pid_get_session", 0)])

    def test_errors_count_as_remote(self):
        def missing_library():
            raise OSError("libsystemd.so.0: cannot open shared object file")
        cases = {"session lookup": ("session_error", -errno.ESRCH),
                 "remote lookup": ("remote", -errno.ENXIO)}
        for name, (field, value) in cases.items():
            with self.subTest(name):
                setattr(self.systemd, field, value)
                self.assertEqual(self.run_main(), 1)
                self.assertEqual(self.scard.calls, [])
                self.assertIn("reason=remote_error", self.results()[-1])
                setattr(self.systemd, field, FakeSystemd().__dict__[field])
        with mock.patch.object(tp, "systemd", None), \
                mock.patch.object(tp, "Systemd", missing_library):
            self.assertEqual(self.run_main(), 1)
        self.assertIn("reason=remote_error", self.results()[-1])

    def test_resident_mode_refuses_a_remote_or_unknown_session(self):
        for field, value, reason in (("remote", 1, "remote"), ("remote", -errno.EIO, "remote_error"),
                                     ("session_error", -errno.ENOMEM, "remote_error")):
            with self.subTest(reason=reason, field=field):
                setattr(self.systemd, field, value)
                self.assertEqual(self.run_main("--timeout", "0"), 4)
                self.assertLess(self.elapsed, 0.05)
                self.assertEqual(self.scard.calls, [])
                self.assertIn(f"reason={reason} ", self.results()[-1])
                setattr(self.systemd, field, FakeSystemd().__dict__[field])

    def test_sudo_needs_a_terminal(self):
        env = dict(self.env, PAM_SERVICE="sudo")
        self.assertEqual(self.run_main(env=env), 1)
        self.assertLess(self.elapsed, 0.05)
        self.assertEqual(self.out, "")
        self.assertEqual(self.scard.calls, [])
        self.assertIn("reason=no_tty", self.results()[-1])

    def pty(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        return master, slave, os.ttyname(slave)

    def test_sudo_rejects_bad_terminals(self):
        _, slave, path = self.pty()
        dev = self.tmp / "dev"
        (dev / "pts").mkdir(parents=True)
        (dev / "pts" / "7").write_text("not a terminal")
        (dev / "pts" / "8").symlink_to(path)
        cases = {"regular file": (str(dev / "pts" / "7"), USER, str(dev)),
                 "symlink": (str(dev / "pts" / "8"), USER, str(dev)),
                 "someone else's": (path, "root", "/dev"),
                 "not under /dev/pts": (str(dev / "x"), USER, str(dev)),
                 "dot-dot": ("/dev/pts/../pts/" + path.rsplit("/", 1)[1], USER, "/dev"),
                 "newline": (path + "\n", USER, "/dev"),
                 "display": (":0", USER, "/dev")}
        for name, (tty, user, dev_root) in cases.items():
            with self.subTest(name), mock.patch.object(tp, "DEV", dev_root):
                env = dict(self.env, PAM_SERVICE="sudo", PAM_TTY=tty, PAM_USER=user)
                self.assertEqual(self.run_main(env=env), 1)
                self.assertEqual(self.out, "")
                self.assertEqual(self.scard.calls, [])

    def test_other_services_work_without_a_terminal(self):
        env = dict(self.env, PAM_TTY=":0")
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5", env=env), 0)
        self.assertEqual(self.out, prompt() + "\n")

    def test_sudo_with_terminal_offers_enter(self):
        _, slave, path = self.pty()
        self.card.on_ga[2] = "touch"
        env = dict(self.env, PAM_SERVICE="sudo", PAM_TTY=path)
        self.assertEqual(self.run_main("--timeout", "5", env=env), 0)
        self.assertEqual(self.out, SUDO_PROMPT + "\n")
        self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)

    def test_enter_ends_the_wait_with_echo_off_meanwhile(self):
        master, slave, path = self.pty()
        echo_during = []

        def press_enter():
            time.sleep(0.3)
            echo_during.append(termios.tcgetattr(slave)[3] & termios.ECHO)
            self.pressed = time.monotonic()
            os.write(master, b"\n")
        threading.Thread(target=press_enter, daemon=True).start()
        env = dict(self.env, PAM_SERVICE="sudo", PAM_TTY=path)
        self.assertEqual(self.run_main("--timeout", "10", env=env), 1)
        self.assertLess(time.monotonic() - self.pressed, 0.2)
        self.assertEqual(echo_during, [0])
        self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)
        self.assertIn("reason=enter", self.results()[-1])
        self.assert_card_left_clean()

    def test_typing_without_enter_keeps_waiting(self):
        master, slave, path = self.pty()
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ICANON  # single keys reach the verifier
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        os.write(master, b"abc")
        env = dict(self.env, PAM_SERVICE="sudo", PAM_TTY=path)
        self.assertEqual(self.run_main("--timeout", "0.4", env=env), 1)
        self.assertIn("reason=timeout", self.results()[-1])


class WordingTest(Fixture):
    """What the user sees: polkit's dialog shows one line at a time, a terminal shows them all."""

    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)
        self.polkit = dict(self.env, PAM_SERVICE="polkit-1")

    def test_polkit_prompt_is_the_same_for_any_wait(self):
        for timeout in ("10", "7", "2.5"):
            with self.subTest(timeout=timeout):
                self.card.window = None
                self.card.on_ga = {self.card.ga_count + 2: "touch"}
                self.assertEqual(self.run_main("--timeout", timeout, env=self.polkit), 0)
                self.assertEqual(self.out, "Touch tinyTouch or enter password to continue.\n")

    def test_default_wait_shows_the_same_prompt(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main(env=self.polkit), 0)
        self.assertEqual(self.out, prompt() + "\n")

    def test_timeout_says_to_type_the_password(self):
        self.assertEqual(self.run_main("--timeout", "0.3", env=self.polkit), 1)
        self.assertEqual(self.out, prompt() + "\n" + NO_TOUCH + "\n")

    def test_other_ends_after_the_prompt_say_touch_is_not_available(self):
        def removed(card):
            self.scard.removed_at = self.scard.transmits + 1

        def broken(card):
            self.scard.raise_at = self.scard.transmits + 1
        cases = {"removed": (removed, 2), "bad signature": ("forged", 5), "internal": (broken, 70)}
        for name, (event, code) in cases.items():
            with self.subTest(name):
                self.scard.removed_at = self.scard.raise_at = None
                self.card.window, self.card.tamper = None, None
                if event == "forged":
                    self.card.tamper = lambda reply: reply[:-1] + bytes([reply[-1] ^ 1])
                    self.card.on_ga = {self.card.ga_count + 2: "touch"}
                else:
                    self.card.on_ga = {self.card.ga_count + 2: event}
                self.assertEqual(self.run_main("--timeout", "5", env=self.polkit), code)
                self.assertEqual(self.out, prompt() + "\n" + NOT_AVAILABLE + "\n")

    def test_nothing_before_the_prompt_nothing_after(self):
        subprocess.run(["rm", "-rf", str(self.sys / "bus" / "usb" / "devices" / "1-4")])
        self.assertEqual(self.run_main("--timeout", "5", env=self.polkit), 2)
        self.assertEqual(self.out, "")

    def test_parent_gone_says_nothing_more(self):
        calls = []

        def parent():
            calls.append(1)
            return self.parent if len(calls) < 5 else 1
        with mock.patch.object(tp, "getppid", parent):
            self.assertEqual(self.run_main("--timeout", "5", env=self.polkit), 1)
        self.assertEqual(self.out, prompt() + "\n")

    def test_stale_window_is_folded_into_the_prompt(self):
        self.card.touch()
        self.card.on_ga[3] = "touch"
        self.assertEqual(self.run_main("--timeout", "10", env=self.polkit), 0)
        self.assertEqual(self.out, "An earlier touch was ignored. Touch tinyTouch or enter "
                                   "password to continue.\n")

    def test_terminal_shows_no_closing_line(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        env = dict(self.env, PAM_SERVICE="sudo", PAM_TTY=os.ttyname(slave))
        self.assertEqual(self.run_main("--timeout", "0.3", env=env), 1)
        self.assertEqual(self.out, SUDO_PROMPT + "\n")
        self.card.touch()
        self.card.on_ga = {self.card.ga_count + 3: "touch"}
        self.assertEqual(self.run_main("--timeout", "5", env=env), 0)
        self.assertEqual(self.out, "An earlier touch was ignored. " + SUDO_PROMPT + "\n")

    def test_unknown_services_keep_their_name(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        for service, label in (("kde-fingerprint", "kde-fingerprint"), ("x y", "this request")):
            with self.subTest(service=service):
                self.card.window = None
                self.card.on_ga = {self.card.ga_count + 2: "touch"}
                env = dict(self.env, PAM_SERVICE=service, PAM_TTY=os.ttyname(slave))
                self.assertEqual(self.run_main("--timeout", "5", env=env), 0)
                self.assertEqual(self.out, f"Touch tinyTouch to approve {label}, or press Enter "
                                           "for password.\n")


class KeyStoreTest(Fixture):
    def setUp(self):
        super().setUp()
        self.path = self.enrol_keys(self.card.key)

    def assert_config_error(self):
        self.assertEqual(self.run_main("--timeout", "0.3"), 4)
        self.assertEqual(self.scard.calls, [])
        self.assertIn("reason=key_file", self.results()[-1])

    def test_good_file_is_accepted(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)

    def test_file_modes(self):
        for mode in (0o664, 0o646, 0o666, 0o744, 0o755, 0o4644):
            with self.subTest(mode=oct(mode)):
                self.path.chmod(mode)
                self.assert_config_error()

    def test_stricter_file_mode_is_fine(self):
        self.path.chmod(0o600)
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)

    def test_writable_directories(self):
        for directory in (self.keys, self.keys.parent, self.root / "etc", self.root):
            for mode in (0o775, 0o757, 0o1777):
                with self.subTest(directory=directory.name, mode=oct(mode)):
                    directory.chmod(mode)
                    self.assert_config_error()
                    directory.chmod(0o755)

    def test_owner(self):
        with mock.patch.object(tp, "TRUSTED_UID", os.getuid() + 1):
            self.assert_config_error()

    @staticmethod
    def owned_by_someone_else(real, which):
        def stat_call(target, *args, **kwargs):
            info = real(target, *args, **kwargs)
            if not which(target, info):
                return info
            fields = list(info[:10])
            fields[4] = info.st_uid + 1
            return os.stat_result(fields)
        return stat_call

    def test_file_owner_alone(self):
        fstat = self.owned_by_someone_else(os.fstat, lambda fd, info: stat.S_ISREG(info.st_mode))
        with mock.patch.object(tp.os, "fstat", fstat):
            self.assert_config_error()

    def test_directory_owner_alone(self):
        for directory in (self.keys, self.keys.parent, self.root):
            with self.subTest(directory=directory.name):
                lstat = self.owned_by_someone_else(
                    os.lstat, lambda path, info, d=directory: Path(path) == d)
                with mock.patch.object(tp.os, "lstat", lstat):
                    self.assert_config_error()

    def test_symlinked_file(self):
        real = self.keys / "real.pem"
        self.path.rename(real)
        self.path.symlink_to(real)
        self.assert_config_error()

    def test_symlinked_directory(self):
        moved = self.keys.parent / "real-keys"
        self.keys.rename(moved)
        self.keys.symlink_to(moved)
        self.assert_config_error()

    def test_not_a_regular_file(self):
        self.path.unlink()
        self.path.mkdir(mode=0o755)
        self.assert_config_error()

    def test_contents(self):
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        curve = ec.generate_private_key(ec.SECP256R1())
        for name, data in (("empty", b""), ("text", b"hello\n"),
                           ("rsa-1024", spki_pem(small)), ("ec", spki_pem(curve)),
                           ("good then broken", spki_pem(self.card.key)
                            + b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"),
                           ("too large", spki_pem(self.card.key) + b"#" * 70000)):
            with self.subTest(name):
                self.path.write_bytes(data)
                self.assert_config_error()


class ArgumentsTest(Fixture):
    def test_bad_arguments_are_a_config_error(self):
        for argv in (["--timeout", "-1"], ["--timeout", "abc"], ["--timeout", "nan"],
                     ["--timeout", "99999"], ["--frobnicate"], ["--timeout"],
                     ["--time", "0"]):  # no abbreviations: isolate() reads --timeout whole
            with self.subTest(argv=argv):
                self.assertEqual(self.run_main(*argv), 4)
                self.assertEqual(self.out, "")

    def test_help_is_never_a_success_under_pam(self):
        self.assertEqual(self.run_main("--help"), 1)
        self.assertIn("--timeout", self.out)
        self.assertEqual(self.run_main("--help", env={}), 0)


class SourceTest(unittest.TestCase):
    source = (LINUX / "tinytouch_piv.py").read_text()

    def test_no_bare_exit(self):
        self.assertIsNone(re.search(r"\bexit\(\s*\)", self.source))
        self.assertIsNone(re.search(r"^\s*(sys\.)?exit\((?!main\()", self.source, re.M))

    def test_isolation_comes_first(self):
        first_import = self.source.index("\nimport argparse")
        self.assertLess(self.source.index("ENV = isolate()"), first_import)
        isolation = self.source[self.source.index("def isolate"):first_import]
        self.assertIn("prctl(PR_SET_DUMPABLE, 0", isolation)
        body = self.source[self.source.index("def isolate"):]
        self.assertLess(body.index("os.dup2(null, 2)"), body.index("os.environ.clear()"))
        self.assertEqual(self.source.splitlines()[0], "#!/usr/bin/python3 -I")

    def test_only_allowed_imports(self):
        modules = set(re.findall(r"^\s*(?:from|import) ([a-z_]+)", self.source, re.M))
        allowed = {"argparse", "contextlib", "ctypes", "datetime", "errno", "hashlib",
                   "importlib", "math", "os", "pwd", "re", "select", "signal", "stat", "sys",
                   "syslog", "tempfile", "termios", "time", "pathlib", "cryptography",
                   "smartcard"}
        self.assertLessEqual(modules, allowed)

    def test_other_waits_give_up_on_a_busy_card_within_2_s(self):
        self.assertLessEqual(tp.READER_WAIT, 2.0)  # step 5 item 10

    def test_checks_cover_status_check(self):
        import tinytouch
        self.assertLessEqual(set(tinytouch.CHECKS), set(tp.DEVICE_CHECKS))


class LibraryTest(unittest.TestCase):
    """The ctypes bindings load; nothing here calls into them (that would ask the system)."""

    def test_libsystemd(self):
        lib, c = tp.Systemd().lib, tp.ctypes
        self.assertEqual(tuple(lib.sd_pid_get_session.argtypes),
                         (c.c_int, c.POINTER(c.c_void_p)))
        self.assertEqual(tuple(lib.sd_session_is_remote.argtypes), (c.c_char_p,))


class LogTest(Fixture):
    def test_no_secrets_and_no_control_characters(self):
        self.enrol_keys(self.card.key)
        self.card.touch()
        self.card.on_ga[3] = "touch"
        env = dict(self.env, PAM_SERVICE="evil\x1b[2J\nservice=" + "x" * 200,
                   PAM_TTY="\r\x07", PAM_USER=USER)
        self.assertEqual(self.run_main("--timeout", "5", env=env), 0)
        text = "\n".join(self.results() + [f"{k}={v}" for e in self.entries() for k, v in e.items()])
        secrets = [s.hex() for s in self.card.signatures + self.card.blocks]
        secrets += [b.hex()[-64:] for b in self.card.blocks]  # SHA-256(nonce)
        der = spki_der(self.card.key)
        secrets += [der.hex(), der.hex()[16:48], spki_pem(self.card.key).decode().split("\n")[2]]
        for secret in secrets:
            self.assertNotIn(secret, text)
            self.assertNotIn(secret.upper(), text)
        for line in self.results():
            self.assertTrue(line.isprintable(), line)
            for value in re.findall(r"=(\S*)", line):
                self.assertLessEqual(len(value), 64 + 12)
        for entry in self.entries():
            for name, value in entry.items():
                self.assertRegex(name, r"^[A-Z][A-Z0-9_]{0,63}$")
                self.assertTrue(value.isprintable(), value)
        service = re.search(r"service=(\S+)", self.results()[-1])[1]
        self.assertLessEqual(len(service), 64)
        self.assertNotIn("\x1b", service)
        self.assertIn(f"key={tp.key_id(der)[:16]} ", self.results()[-1])
        self.assertEqual(self.entries()[-1]["PRIORITY"], str(tp.syslog.LOG_NOTICE))



class EventTest(Fixture):
    """Journal entries a tray reads: fixed MESSAGE_IDs, structured fields, the text unchanged."""

    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)

    def test_ids_are_fixed_128_bit_values(self):
        self.assertEqual(len(set(tp.MESSAGE_IDS.values())), len(tp.MESSAGE_IDS))
        for kind, value in tp.MESSAGE_IDS.items():
            self.assertRegex(value, r"^[0-9a-f]{32}$", kind)

    def test_a_wait_sends_waiting_then_its_result(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        waiting, result = self.entries()
        common = {"SYSLOG_IDENTIFIER": tp.IDENT, "SYSLOG_FACILITY": "10",
                  "TINYTOUCH_SERVICE": "tinytouch-test", "TINYTOUCH_USER": USER,
                  "TINYTOUCH_TTY": "", "TINYTOUCH_MODE": "timed"}
        self.assertLessEqual(common.items(), waiting.items())
        self.assertLessEqual(common.items(), result.items())
        self.assertEqual(waiting["MESSAGE_ID"], tp.MESSAGE_IDS["waiting"])
        self.assertEqual(waiting["PRIORITY"], str(tp.syslog.LOG_INFO))
        self.assertEqual(waiting["TINYTOUCH_TIMEOUT"], "5")
        self.assertEqual(waiting["MESSAGE"], f"service=tinytouch-test user={USER} tty= mode=timed "
                                             "event=waiting timeout=5")
        self.assertEqual(result["MESSAGE_ID"], tp.MESSAGE_IDS["result"])
        self.assertEqual((result["TINYTOUCH_RESULT"], result["TINYTOUCH_REASON"]),
                         ("ok", "verified"))
        self.assertEqual(result["PRIORITY"], str(tp.syslog.LOG_NOTICE))
        self.assertRegex(result["MESSAGE"], rf"^service=tinytouch-test user={USER} tty= "
                                            r"mode=timed result=ok reason=verified "
                                            r"key=[0-9a-f]{16} ms=\d+$")

    def test_no_prompt_no_waiting_event(self):
        subprocess.run(["rm", "-rf", str(self.sys / "bus" / "usb" / "devices" / "1-4")])
        self.assertEqual(self.run_main("--timeout", "5"), 2)
        self.assertEqual([e["MESSAGE_ID"] for e in self.entries()], [tp.MESSAGE_IDS["result"]])

    def test_stale_window_has_its_id(self):
        self.card.touch()
        self.card.on_ga[3] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual([e["MESSAGE_ID"] for e in self.entries()],
                         [tp.MESSAGE_IDS[k] for k in ("stale_window", "waiting", "result")])

    def test_syslog_when_the_journal_fails(self):
        def missing_library():
            raise OSError("libsystemd.so.0: cannot open shared object file")
        self.card.on_ga[2] = "touch"
        self.systemd.journal_error = -111  # ECONNREFUSED
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.entries(), [])
        self.assertEqual([p for p, _ in self.logs], [tp.syslog.LOG_INFO, tp.syslog.LOG_NOTICE])
        self.assertIn("event=waiting", self.logs[0][1])
        self.assertIn("result=ok reason=verified", self.logs[1][1])
        self.logs.clear()
        with mock.patch.object(tp, "systemd", None), \
                mock.patch.object(tp, "Systemd", missing_library):
            self.assertEqual(self.run_main("--timeout", "5"), 1)  # remote_error, logged
        self.assertIn("reason=remote_error", self.logs[-1][1])

    def test_fallback_line_is_the_message(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        sent = [e["MESSAGE"] for e in self.entries()]
        self.systemd.journal, self.systemd.journal_error = [], -111
        self.card.window = None
        self.card.on_ga = {self.card.ga_count + 2: "touch"}
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        strip_ms = lambda line: re.sub(r" ms=\d+$", "", line)
        self.assertEqual([strip_ms(line) for _, line in self.logs], [strip_ms(m) for m in sent])

    def test_internal_error_and_parent_gone_are_results(self):
        self.card.on_ga[1] = lambda card: setattr(self.scard, "raise_at", self.scard.transmits + 1)
        self.assertEqual(self.run_main("--timeout", "5"), 70)
        self.assertEqual(self.entries()[-1]["MESSAGE_ID"], tp.MESSAGE_IDS["result"])
        self.assertEqual(self.entries()[-1]["TINYTOUCH_ERROR"], "RuntimeError")
        self.assertEqual(self.entries()[-1]["PRIORITY"], str(tp.syslog.LOG_ERR))


def pam_module(name: str) -> bool:
    return Path("/usr/lib/security", name).exists()


@unittest.skipUnless(pam_module("pam_faillock.so"), "Linux-PAM's pam_faillock not found")
class PamBindingTest(unittest.TestCase):
    """The libpam binding against the real libpam, with a throwaway confdir and tally: the
    shipped faillock service line, pointed at a temporary tally, reads a lockout."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tinytouch-pam-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.confdir, self.tally = self.tmp / "pam.d", self.tmp / "tally"
        shutil.copytree(LINUX / "pam.d", self.confdir)  # with `other`: libpam logs nothing
        self.tally.mkdir()
        self.conf = self.tmp / "faillock.conf"
        self.conf.write_text("deny = 2\nunlock_time = 600\n")
        self.options = f"dir={self.tally} conf={self.conf} no_log_info"

    def authenticate(self, service, text):
        (self.confdir / service).write_text(text)
        return tp.Pam().authenticate(service, USER, self.confdir, tp.PAM_SILENT)

    def test_results_come_through(self):
        self.assertEqual(self.authenticate("permit", "auth required pam_permit.so\n"),
                         tp.PAM_SUCCESS)
        self.assertEqual(self.authenticate("deny", "auth required pam_deny.so\n"),
                         tp.PAM_AUTH_ERR)

    def test_shipped_faillock_line_reads_a_lockout(self):
        line = (LINUX / "pam.d" / tp.FAILLOCK_SERVICE).read_text().strip()
        check = f"{line} {self.options}\n"
        self.assertEqual(self.authenticate(tp.FAILLOCK_SERVICE, check), tp.PAM_SUCCESS)
        # Two failures, as pam_faillock's authfail records them (faillock.h struct tally:
        # source[52], reserved, status TALLY_STATUS_VALID, time); written directly, since
        # authfail tries an audit message, which a user may not send and libpam then logs.
        record = b"\0" * 52 + struct.pack("=HHQ", 0, 1, int(time.time()))
        (self.tally / USER).write_bytes(record * 2)
        self.assertEqual(self.authenticate(tp.FAILLOCK_SERVICE, check), tp.PAM_AUTH_ERR)


class JournalBindingTest(unittest.TestCase):
    def test_sendv_prototype(self):
        c = tp.ctypes
        self.assertEqual(tuple(tp.Systemd().lib.sd_journal_sendv.argtypes),
                         (c.POINTER(tp.Iovec), c.c_int))

    def test_iovecs_cover_each_field(self):
        fields = [b"MESSAGE=a b", b"PRIORITY=6", b"TINYTOUCH_TTY="]
        buffers, vector = tp.iovecs(fields)
        self.assertEqual([tp.ctypes.string_at(v.iov_base, v.iov_len) for v in vector], fields)


# A verifier process with the fakes patched in, for what needs a real process: fd 2, signals,
# the watchdog and parent death. The configuration comes as JSON in argv[1].
DRIVER = r"""
import json, os, sys
config = json.loads(sys.argv[1])
sys.path[:0] = config["path"]
import tinytouch_piv as tp
env = tp.isolate()
import fake_libs
import fake_pcsc
from pathlib import Path
from cryptography.hazmat.primitives import serialization
key = serialization.load_pem_private_key(Path(config["key"]).read_bytes(), None)
scard = fake_pcsc.FakeScard({"tinyTouch 00 00": fake_pcsc.FakeCard(key)})
card = scard.card
for name in ("SYS_ROOT", "KEY_DIR", "TRUSTED_ROOT", "PAM_CONFDIR"):
    setattr(tp, name, Path(config[name]))
tp.TRUSTED_UID, tp.POLL, tp.scard = os.getuid(), 0.02, scard
tp.HEARTBEAT = config.get("HEARTBEAT", tp.HEARTBEAT)
tp.systemd = fake_libs.FakeSystemd()
tp.pam = fake_libs.FakePam()
tp.write_log = lambda priority, line: None
event = config.get("event")


def leak(card):
    os.write(2, b"leak\n")
    sys.stderr.write("leak\n")
    sys.stderr.flush()
    raise RuntimeError("injected")


if event == "stderr":
    card.on_ga[1] = leak
elif event == "hang":
    card.on_ga[1] = lambda c: setattr(scard, "hang_at", scard.transmits + 1)
    transmit = scard.SCardTransmit

    def marked(handle, protocol, apdu):
        if scard.transmits + 1 == scard.hang_at and config.get("marker"):
            Path(config["marker"]).write_text("stuck")  # the test waits for this
        return transmit(handle, protocol, apdu)
    scard.SCardTransmit = marked
elif event == "listening":  # a marker once listening has gone on for a while, then a hang
    def mark(c):
        Path(config["marker"]).write_text("listening")
    card.on_ga[config["mark_at"]] = mark
    if config.get("hang_at"):
        card.on_ga[config["hang_at"]] = lambda c: setattr(scard, "hang_at", scard.transmits + 1)
sys.exit(tp.main(config["argv"], env, guarded=True))
"""


class ProcessTest(Fixture):
    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)
        self.key_file = self.tmp / "card.key"
        self.key_file.write_bytes(self.card.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))

    def driver(self, argv, event=None, env=None, **extra):
        self.marker = self.tmp / "stuck"
        config = {"path": [str(TESTS), str(LINUX)], "key": str(self.key_file), "argv": argv,
                  "event": event, "marker": str(self.marker), "SYS_ROOT": str(self.sys),
                  "KEY_DIR": str(self.keys), "TRUSTED_ROOT": str(self.root),
                  "PAM_CONFDIR": str(self.confdir), **extra}
        return [sys.executable, "-c", DRIVER, json.dumps(config)], child_env(env or self.env)

    def wait_for_marker(self, seconds=10):
        deadline = time.monotonic() + seconds
        while not self.marker.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)

    def test_resident_listener_is_not_dumpable(self):
        command, env = self.driver(["--timeout", "0"], event="listening", mark_at=3)
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            self.wait_for_marker()
            # Not dumpable: the kernel hands its /proc files to root, so no process of the
            # user can read its memory or attach to it.
            self.assertEqual(os.stat(f"/proc/{process.pid}/environ").st_uid, 0)
            with self.assertRaises(PermissionError):
                open(f"/proc/{process.pid}/mem", "rb").close()
        finally:
            process.terminate()
            process.wait(timeout=10)
        command, env = self.driver(["--timeout", "5"], event="listening", mark_at=3)
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL)
        try:
            self.marker.unlink()
            self.wait_for_marker()
            self.assertEqual(os.stat(f"/proc/{process.pid}/environ").st_uid, os.getuid())
        finally:
            process.terminate()
            process.wait(timeout=10)

    def test_resident_watchdog_is_rearmed_then_kills_a_hang(self):
        # A one-second heartbeat: listening for well over a second proves it is re-armed; the
        # hang in the smart-card call is then killed within about a second.
        command, env = self.driver(["--timeout", "0"], event="listening", HEARTBEAT=1,
                                   mark_at=60, hang_at=61)
        started = time.monotonic()
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE)
        self.wait_for_marker()
        listened = time.monotonic() - started
        process.wait(timeout=30)
        self.assertEqual(process.returncode, -signal.SIGALRM)
        self.assertGreater(listened, 1.2)
        self.assertLess(time.monotonic() - started - listened, 3.0)
        self.assertEqual(process.stderr.read(), b"")
        process.stderr.close()

    def test_resident_listener_ends_with_its_parent(self):
        command, env = self.driver(["--timeout", "0"], event="listening", mark_at=3)
        middle = subprocess.Popen(
            [sys.executable, "-c", "import subprocess, sys\n"
             "p = subprocess.Popen(sys.argv[1:], stdout=subprocess.DEVNULL)\n"
             "print(p.pid, flush=True)\np.wait()\n"] + command,
            env=env, stdout=subprocess.PIPE)
        child = int(middle.stdout.readline())
        middle.stdout.close()
        self.wait_for_marker()
        middle.kill()
        middle.wait()
        deadline = time.monotonic() + 3
        while True:
            try:
                state = Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                break
            if state == "Z":
                break
            self.assertLess(time.monotonic(), deadline, "the listener outlived its parent")
            time.sleep(0.02)

    def test_nothing_reaches_stderr(self):
        command, env = self.driver(["--timeout", "5"], event="stderr")
        done = subprocess.run(command, env=env, capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 70)
        self.assertEqual(done.stderr, b"")
        self.assertEqual(done.stdout, b"")

    def test_prompt_is_flushed_while_waiting(self):
        command, env = self.driver(["--timeout", "3"])
        process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        line = process.stdout.readline()
        still_running = process.poll() is None
        process.wait(timeout=15)
        self.assertEqual(line.decode(), prompt() + "\n")
        self.assertTrue(still_running)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout.read().decode(), NO_TOUCH + "\n")
        self.assertEqual(process.stderr.read(), b"")
        process.stdout.close()
        process.stderr.close()

    def test_watchdog_fires_even_if_sigalrm_was_ignored_and_blocked(self):
        def inherit_ignored_alarm():
            signal.signal(signal.SIGALRM, signal.SIG_IGN)
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
        command, env = self.driver(["--timeout", "1"], event="hang")
        started = time.monotonic()
        done = subprocess.run(command, env=env, capture_output=True, timeout=30,
                              preexec_fn=inherit_ignored_alarm)
        self.assertEqual(done.returncode, -signal.SIGALRM)
        self.assertLess(time.monotonic() - started, 8.5)
        self.assertEqual(done.stderr, b"")

    def test_parent_death_ends_the_verifier_and_restores_echo(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        command, env = self.driver(["--timeout", "60"], event="hang",
                                   env=dict(self.env, PAM_SERVICE="sudo",
                                            PAM_TTY=os.ttyname(slave)))
        middle = subprocess.Popen(
            [sys.executable, "-c", "import subprocess, sys\n"
             "p = subprocess.Popen(sys.argv[1:], stdout=subprocess.DEVNULL)\n"
             "print(p.pid, flush=True)\np.wait()\n"] + command,
            env=env, stdout=subprocess.PIPE)
        child = int(middle.stdout.readline())
        middle.stdout.close()
        deadline = time.monotonic() + 10
        while not self.marker.exists():  # stuck inside the smart-card call, echo off
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)
        time.sleep(0.1)
        self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
        middle.kill()
        middle.wait()
        deadline = time.monotonic() + 3
        while True:
            try:
                state = Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                break
            if state == "Z":
                break
            self.assertLess(time.monotonic(), deadline, "the verifier outlived its parent")
            time.sleep(0.02)
        self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)

    def test_a_listener_is_not_dumpable_from_its_first_statement(self):
        # isolate() runs before the imports that take most of the start-up (SourceTest).
        cases = {("--timeout", "0"): 0, ("--timeout=0",): 0, ("--timeout", "0.0"): 0,
                 ("--timeout", "10"): 1, ("--timeout", "0", "--timeout", "10"): 1, (): 1,
                 ("--timeout", "abc"): 1}
        for argv, dumpable in cases.items():
            with self.subTest(argv=argv):
                script = (f"import sys; sys.path.insert(0, {str(LINUX)!r}); "
                          f"import tinytouch_piv as tp; tp.isolate({list(argv)!r}); "
                          "import ctypes; print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))")
                done = subprocess.run([sys.executable, "-c", script], env=child_env({}),
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(done.stdout.strip(), str(dumpable), done.stderr)

    def test_installed_program_isolates_itself(self):
        script = LINUX / "tinytouch_piv.py"
        for env, code in (({}, 0), ({"PAM_TYPE": "auth"}, 1)):
            done = subprocess.run([sys.executable, "-I", str(script), "--help"],
                                  env=child_env(env),
                                  capture_output=True, timeout=30)
            self.assertEqual(done.returncode, code)
            self.assertIn(b"--timeout", done.stdout)
            self.assertEqual(done.stderr, b"")


class BackUpTest(Fixture):
    """--back-up: one new backup folder, from the installed copy only."""

    def setUp(self):
        super().setUp()
        self.installed = self.root / tp.INSTALLED.relative_to("/")
        self.installed.parent.mkdir(parents=True, exist_ok=True)
        for directory in self.installed.relative_to(self.root).parents:
            (self.root / directory).chmod(0o755)
        self.installed.write_bytes(b"#!/usr/bin/python3 -I\n# the old verifier\n")
        self.installed.chmod(0o755)
        self.pam_file = self.root / "etc" / "pam.d" / "sudo"
        self.pam_file.parent.mkdir(parents=True)
        self.pam_file.write_text("#%PAM-1.0\n")
        self.pam_file.chmod(0o644)
        self.backups = self.root / "var" / "lib" / "tinytouch" / "backup"
        for patch in (mock.patch.object(tp, "geteuid", lambda: 0),
                      mock.patch.object(tp, "SELF", self.installed)):
            patch.start()
            self.addCleanup(patch.stop)

    def back_up(self, *paths, env=None):
        return self.run_main("--back-up", *map(str, paths), env={} if env is None else env)

    def test_saves_each_file_with_its_mode_in_one_new_folder(self):
        self.assertEqual(self.back_up(self.installed, self.pam_file), 0)
        folders = list(self.backups.iterdir())
        self.assertEqual(len(folders), 1)
        folder = folders[0]
        self.assertRegex(folder.name, r"^\d{8}T\d{6}Z$")
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        for original in (self.installed, self.pam_file):
            copy = folder / original.name
            self.assertEqual(copy.read_bytes(), original.read_bytes())
            self.assertEqual(stat.S_IMODE(copy.stat().st_mode),
                             stat.S_IMODE(original.stat().st_mode))
            self.assertIn(f"Saved {original} as {copy}", self.out)

    def test_a_verifier_larger_than_a_key_file_is_trusted(self):
        # Its own copy is checked by owner and mode alone: the key files' size limit is not its.
        self.installed.write_bytes(b"#" * (tp.KEY_FILE_LIMIT + 1))
        self.assertEqual(self.back_up(self.pam_file), 0)
        self.assertIn("Saved", self.out)

    def test_a_failed_write_is_told_and_fails(self):
        def full(path, data, mode):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        with mock.patch.object(tp, "write_atomically", full):
            self.assertEqual(self.back_up(self.pam_file), tp.INTERNAL)
        self.assertIn(f"error: could not write the backup in {self.backups}: "
                      f"{os.strerror(errno.ENOSPC)}", self.out)
        self.assertNotIn("Saved", self.out)

    def test_a_symlink_swapped_in_after_a_look_is_refused(self):
        # The file is opened without following a symlink, and checked through that descriptor,
        # so a look at the path (here, one that lies) decides nothing.
        link = self.root / "etc" / "pam.d" / "swapped"
        link.symlink_to(self.installed)
        real_lstat = os.lstat

        def lying(path, *args, **kwargs):
            return real_lstat(self.pam_file) if Path(path) == link else real_lstat(path, *args,
                                                                                   **kwargs)
        with mock.patch.object(tp.os, "lstat", lying):
            self.assertEqual(self.back_up(link), 4)
        self.assertIn(f"cannot save {link}: a symbolic link", self.out)
        self.assertFalse(self.backups.exists())

    def test_a_second_backup_gets_its_own_folder(self):
        self.assertEqual(self.back_up(self.pam_file), 0)
        self.assertEqual(self.back_up(self.pam_file), 0)
        self.assertEqual(len(list(self.backups.iterdir())), 2)

    def test_missing_files_are_noted_and_skipped(self):
        missing = self.root / "usr" / "local" / "lib" / "tinytouch" / "pam.d" / "other"
        self.assertEqual(self.back_up(missing, self.pam_file), 0)
        self.assertIn(f"{missing} does not exist", self.out)
        self.assertEqual([p.name for p in next(self.backups.iterdir()).iterdir()], ["sudo"])
        subprocess.run(["rm", "-rf", str(self.backups)])
        self.assertEqual(self.back_up(missing), 0)
        self.assertFalse(self.backups.exists())

    def test_refusals_write_nothing(self):
        link = self.tmp / "link"
        link.symlink_to(self.pam_file)
        other = self.tmp / "sudo"
        other.write_text("x")
        cases = {"relative": ["etc/pam.d/sudo"], "symlink": [link], "directory": [self.tmp],
                 "same name twice": [self.pam_file, other]}
        for name, paths in cases.items():
            with self.subTest(name):
                self.assertEqual(self.back_up(*paths), 4)
        with mock.patch.object(tp, "geteuid", lambda: 1000):
            self.assertEqual(self.back_up(self.pam_file), 4)
        with mock.patch.object(tp, "SELF", LINUX / "tinytouch_piv.py"):
            self.assertEqual(self.back_up(self.pam_file), 4)
        self.assertEqual(self.back_up(self.pam_file, env=self.env), 4)  # never under PAM
        self.assertFalse(self.backups.exists())


class EnrolTest(Fixture):
    def setUp(self):
        super().setUp()
        self.state = new_state(piv="ready", fingers={1: 4})
        self.device = FakeDevice(self.state)
        self.addCleanup(self.device.vanish)
        self.installed = self.root / tp.INSTALLED.relative_to("/")
        self.installed.parent.mkdir(parents=True)
        for directory in self.installed.relative_to(self.root).parents:
            (self.root / directory).chmod(0o755)
        self.installed.write_bytes((LINUX / "tinytouch_piv.py").read_bytes())
        self.installed.chmod(0o755)
        self.serial_copy = self.installed.parent / "tinytouch_serial.py"
        self.serial_copy.write_bytes((LINUX / "tinytouch_serial.py").read_bytes())
        self.serial_copy.chmod(0o644)
        patches = [mock.patch.object(tp, "geteuid", lambda: 0),
                   mock.patch.object(tp, "SELF", self.installed),
                   mock.patch.object(tp, "ENROL_TIMEOUT", 5.0),
                   mock.patch.object(ts, "find_ports", lambda: list(self.state.paths)),
                   mock.patch.object(ts.fcntl, "ioctl", ModemLines())]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.path = self.keys / f"{USER}.pem"

    def pair(self, *extra):
        return self.run_main("--enrol", "--user", USER, *extra, env={})

    def test_pairs_after_a_fresh_touch(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.pair(), 0)
        self.assertEqual(self.path.read_bytes(), spki_pem(self.card.key))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertIn(f"SHA256:{tp.key_id(spki_der(self.card.key))}", self.out)
        self.assertIn(f"wrote {self.path}", self.out)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x6982, 0x9000])
        self.assertEqual(self.state.commands, ["STATUS"])
        self.assertEqual([p.name for p in self.keys.iterdir()], [self.path.name])
        self.assert_card_left_clean()
        # The verifier accepts what pairing wrote.
        self.card.on_ga[6] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)

    def test_a_verifier_larger_than_a_key_file_can_pair(self):
        with self.installed.open("ab") as installed:
            installed.write(b"#" * (tp.KEY_FILE_LIMIT + 1))
        self.serial_copy.write_bytes(self.serial_copy.read_bytes() + b"#" * tp.KEY_FILE_LIMIT)
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.pair(), 0)
        self.assertEqual(self.path.read_bytes(), spki_pem(self.card.key))

    def test_creates_missing_directories(self):
        subprocess.run(["rm", "-rf", str(self.keys.parent)])
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.pair(), 0)
        for directory in (self.keys, self.keys.parent):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)

    def test_backs_up_the_previous_file(self):
        old = self.enrol_keys(shared_key(1))
        before = old.read_bytes()
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.pair(), 0)
        self.assertEqual(self.path.read_bytes(), spki_pem(self.card.key))
        backups = list((self.root / "var" / "lib" / "tinytouch" / "backup").glob("*/keys/*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), before)
        self.assertRegex(backups[0].parent.parent.name, r"^\d{8}T\d{6}Z$")
        self.assertEqual(stat.S_IMODE(backups[0].parent.parent.stat().st_mode), 0o700)
        self.assertIn(str(backups[0]), self.out)

    def test_failed_write_leaves_the_old_file(self):
        old = self.enrol_keys(shared_key(1))
        before = old.read_bytes()
        self.card.on_ga[2] = "touch"
        real, calls = os.replace, []

        def failing(src, dst):
            calls.append(dst)
            if len(calls) == 2:  # the backup's rename succeeds, the key file's fails
                raise OSError("disk full")
            return real(src, dst)
        with mock.patch.object(tp.os, "replace", failing):
            self.assertEqual(self.pair(), 70)
        self.assertIn(f"error: could not write {self.path}: disk full", self.out)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(sorted(p.name for p in self.keys.iterdir()), [self.path.name])

    def test_refuses_a_key_paired_with_another_user(self):
        self.enrol_keys(self.card.key, user="someone_else")
        self.assertEqual(self.pair(), 4)
        self.assertIn("someone_else", self.out)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.card.ga_count, 0)

    def test_already_paired_is_left_alone(self):
        self.enrol_keys(self.card.key)
        before = self.path.stat().st_mtime_ns
        self.assertEqual(self.pair(), 0)
        self.assertIn("already paired", self.out)
        self.assertEqual(self.path.stat().st_mtime_ns, before)
        self.assertEqual(self.card.ga_count, 0)

    def assert_refused(self, text, code=4):
        self.assertEqual(self.pair(), code)
        self.assertIn(text, self.out)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.scard.transmits, 0)

    def test_refuses_with_no_finger(self):
        self.state.fingers = {}
        self.assert_refused("no finger is enrolled")

    def test_refuses_when_status_check_fails(self):
        self.state.values["piv_auto_type"] = 1
        self.assert_refused("piv_auto_type=1")

    def test_refuses_without_keys(self):
        self.state.piv = "unconfigured"
        self.assert_refused("piv=unconfigured")

    def test_refuses_a_busy_serial_port(self):
        holder = self.proc / "4242" / "fd"
        holder.mkdir(parents=True)
        (holder / "5").symlink_to(self.device.path)
        self.assert_refused("in use by another program")
        self.assertEqual(self.state.commands, [])

    def test_refuses_without_a_serial_port(self):
        self.state.paths[:] = []
        self.assert_refused("no tinyTouch serial port")

    def test_refuses_without_root(self):
        with mock.patch.object(tp, "geteuid", lambda: 1000):
            self.assert_refused("as root")
        self.assertEqual(self.state.commands, [])

    def test_refuses_to_run_from_a_checkout(self):
        with mock.patch.object(tp, "SELF", LINUX / "tinytouch_piv.py"):
            self.assert_refused("installed, root-owned")
        self.installed.chmod(0o775)
        self.assert_refused("installed, root-owned")
        self.assertEqual(self.state.commands, [])

    def test_refuses_an_untrusted_serial_module(self):
        self.serial_copy.chmod(0o664)
        self.assert_refused("tinytouch_serial.py")
        self.serial_copy.chmod(0o644)
        fstat = KeyStoreTest.owned_by_someone_else(
            os.fstat, lambda fd, info: os.readlink(f"/proc/self/fd/{fd}") == str(self.serial_copy))
        with mock.patch.object(tp.os, "fstat", fstat):
            self.assert_refused("tinytouch_serial.py")
        self.serial_copy.unlink()
        self.assert_refused("tinytouch_serial.py")
        self.assertEqual(self.state.commands, [])

    def test_serial_module_writes_no_bytecode(self):
        # Imported afresh from beside the installed verifier, as under `python3 -I`.
        path = [p for p in sys.path if Path(p).resolve() != LINUX]
        with mock.patch.dict(sys.modules), mock.patch.object(sys, "path", path), \
                mock.patch.object(sys, "dont_write_bytecode", False):
            sys.modules.pop("tinytouch_serial", None)
            module = tp.serial_module()
            self.assertTrue(sys.dont_write_bytecode)
        self.assertEqual(Path(module.__file__), self.serial_copy)
        self.assertFalse((self.installed.parent / "__pycache__").exists())

    def test_refuses_bad_user_names(self):
        for name in ("../x", "no_such_user_tinytouch", ""):
            with self.subTest(name=name):
                self.assertEqual(self.run_main("--enrol", "--user", name, env={}), 4)
        self.assertEqual(self.run_main("--enrol", env={}), 4)
        self.assertEqual(self.state.commands, [])

    def test_no_touch_writes_nothing(self):
        self.assertEqual(self.pair("--timeout", "0.3"), 1)
        self.assertIn("no touch", self.out)
        self.assertFalse(self.path.exists())

    def test_stale_touch_does_not_pair(self):
        self.card.touch()
        self.assertEqual(self.pair("--timeout", "0.3"), 1)
        self.assertIn("earlier touch was ignored", self.out)
        self.assertFalse(self.path.exists())

    def test_card_without_certificate(self):
        self.card.cert = b""
        self.assertEqual(self.pair(), 3)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
