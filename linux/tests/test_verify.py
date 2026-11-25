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
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

TESTS = Path(__file__).resolve().parent
LINUX = TESTS.parent
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(LINUX))
import tinytouch_piv as tp  # noqa: E402
from fake_libs import FakePam, FakeSystemd  # noqa: E402
from fake_pcsc import FakeCard, FakeScard, self_signed, shared_key, spki_pem  # noqa: E402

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
        self.scard = FakeScard()
        self.card = self.scard.card
        self.logs = []
        self.alarms = []  # in-process, the watchdog only records: no real alarm in the runner
        self.parent = os.getppid()
        patches = mock.patch.multiple(
            tp, SYS_ROOT=self.sys, KEY_DIR=self.keys, TRUSTED_ROOT=self.root,
            TRUSTED_UID=os.getuid(), BACKUP_ROOT=self.root / "var" / "lib" / "tinytouch" / "backup",
            POLL=0.01, READER_WAIT=0.3, ABSENT_POLL=0.02, BACKOFF=(0.02, 0.16),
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

    def kinds(self):
        names = {value: kind for kind, value in tp.MESSAGE_IDS.items()}
        return [names[e["MESSAGE_ID"]] for e in self.entries()]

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


def forged(reply):
    return reply[:-1] + bytes([reply[-1] ^ 1])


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

    def test_how_a_wait_ends(self):
        """Each way a timed wait ends, on a fresh fixture: the exit code, what pam_exec shows,
        the journal's kinds, the result line and how long it took."""
        shown, waited, told = prompt() + "\n", ["waiting", "result"], ["result"]
        ok, other_key = "result=ok reason=verified", "result=no_key reason=other_key"

        def touched(**card):
            return lambda: (vars(self.card).update(card), self.card.on_ga.update({2: "touch"}))

        def at(ga, field):  # the scard fault `field` from the next transmit on
            return lambda: self.card.on_ga.update(
                {ga: lambda card: setattr(self.scard, field, self.scard.transmits + 1)})

        def another_key_signs():
            self.scard.cards = {"tinyTouch 00 00": FakeCard(shared_key(1),
                                                            self_signed(self.card.key))}
            self.scard.card.on_ga[2] = "touch"

        def other_algorithm():
            rsa_oid = bytes.fromhex("06092a864886f70d010101")  # rsaEncryption, in the SPKI only
            self.assertEqual(self.card.cert.count(rsa_oid), 1)
            self.card.cert = self.card.cert.replace(rsa_oid, rsa_oid[:-1] + b"\x63")

        def pcscd_gone():
            self.scard.SCardListReaders = lambda context, groups: (
                self.scard.SCARD_E_NO_SERVICE, [])

        def cold_pcscd():
            self.scard.hidden_polls = 5
            self.card.on_ga[2] = "touch"

        def transaction(seconds, touch=None):  # another client's, from the first challenge on
            return lambda: self.card.on_ga.update(
                {1: lambda card: self.scard.hold_transaction(seconds), 2: touch})

        def stale_window():
            self.card.touch()  # a touch made before sudo started
            self.card.on_ga[3] = "touch"
        usb = self.sys / "bus" / "usb" / "devices" / "1-4"
        rows = [  # name, setup, --timeout, exit code, stdout, kinds, result line's end, seconds
            ("timeout", lambda: None, "0.5", 1, shown + NO_TOUCH + "\n", waited,
             "result=password reason=timeout", (0.5, 1.0)),
            ("parent gone", lambda: self.leave_after(0.1), "5", 1, shown, waited,
             "result=password reason=parent_gone", (0.1, 1.0)),
            ("forged signature", touched(tamper=forged), "5", 5, shown + NOT_AVAILABLE + "\n",
             waited, "result=bad_signature reason=bad_signature", (0, 1)),
            ("signed by another key", another_key_signs, "5", 5, shown + NOT_AVAILABLE + "\n",
             waited, "result=bad_signature reason=bad_signature", (0, 1)),
            ("card removed", at(2, "removed_at"), "5", 2, shown + NOT_AVAILABLE + "\n", waited,
             "result=absent reason=removed", (0, 1)),
            ("internal error", at(1, "raise_at"), "5", 70, shown + NOT_AVAILABLE + "\n", waited,
             "result=internal error=RuntimeError", (0, 1)),
            ("stale window", stale_window, "5", 0, "An earlier touch was ignored. " + shown,
             ["stale_window", "waiting", "result"], ok, (0, 1)),
            ("through GET RESPONSE", touched(chunk_ga=True), "5", 0, shown, waited, ok, (0, 1)),
            ("cold pcscd", cold_pcscd, "5", 0, shown, waited, ok, (0, 1)),
            ("another client's transaction", transaction(0.2, "touch"), "5", 0, shown, waited, ok,
             (0.2, 1)),
            ("a transaction held past the deadline", transaction(0.5), "0.3", 1,
             shown + NO_TOUCH + "\n", waited, "result=password reason=timeout", (0.5, 1)),
            ("absent", lambda: shutil.rmtree(usb), "5", 2, "", told,
             "result=absent reason=sysfs", (0, 0.05)),
            ("another Espressif device", lambda: (usb / "product").write_text("Other\n"), "5", 2,
             "", told, "result=absent reason=sysfs", (0, 0.05)),
            ("reader never shows", lambda: setattr(self.scard, "hidden_polls", 10 ** 6), "5", 2,
             "", told, "result=absent reason=reader", (0, 1)),
            ("pcscd gone", pcscd_gone, "5", 2, "", told, "result=absent reason=pcscd", (0, 0.1)),
            ("other key", lambda: self.enrol_keys(shared_key(1)), "5", 3, "", told, other_key,
             (0, 1)),
            ("no certificate", lambda: setattr(self.card, "cert", b""), "5", 3, "", told,
             other_key, (0, 1)),
            ("other key algorithm", other_algorithm, "5", 3, "", told, other_key, (0, 1)),
            ("no key file", lambda: (self.keys / f"{USER}.pem").unlink(), "5", 3, "", told,
             "result=no_key reason=not_enrolled", (0, 0.05)),
            ("no key directory", lambda: shutil.rmtree(self.keys.parent), "5", 3, "", told,
             "result=no_key reason=not_enrolled", (0, 0.05)),
        ]
        for name, setup, timeout, code, out, kinds, end, (low, high) in rows:
            with self.subTest(name):
                self.setUp()
                usb = self.sys / "bus" / "usb" / "devices" / "1-4"
                setup()
                self.assertEqual(self.run_main("--timeout", timeout), code)
                self.assertEqual((self.out, self.flushed), (out, out))
                self.assertEqual(self.kinds(), kinds)
                self.assertEqual(self.results()[-1].split(" ms=")[0].split(" key=")[0],
                                 f"service=tinytouch-test user={USER} tty= mode=timed {end}")
                error = code in (tp.BAD_SIGNATURE, tp.INTERNAL)
                self.assertEqual(self.entries()[-1]["PRIORITY"],
                                 str(tp.syslog.LOG_ERR if error else tp.syslog.LOG_NOTICE))
                self.assertTrue(low <= self.elapsed < high, self.elapsed)
                if "sysfs" in end or "not_enrolled" in end:  # pcscd is not asked
                    self.assertEqual(self.scard.calls, [])
                self.assert_card_left_clean()

    def test_only_a_touch_window_counts(self):
        """A touch window's 9A probe is refused (its slot is spent) and its 9D probe signed;
        any other window is rejected. A fresh fixture each."""
        def auth_with(operations):
            def hook(card):
                card.auth()
                card.window.operations = operations
            return hook

        def touched_then_9d_used(card):
            card.touch()
            card.window.slots |= 0x02  # another client's GA 9D, as piv.c accounts it
            card.window.operations -= 1

        def tamper_9d(card):
            card.touch()
            card.tamper = lambda reply: reply if card.ga_count < 4 else reply[:200]
        rows = [  # name, events by GA, exit code, reason, status words and slots of each GA
            # the CLI's serial AUTH: eight operations, slots may repeat; drained, then a touch
            ("stale auth window", {1: lambda card: card.auth(), 10: "touch"}, 0, "verified",
             None),
            ("auth window after a refusal", {2: "auth"}, 5, "auth_window", None),
            ("auth window, two operations left", {2: auth_with(2)}, 5, "auth_window", None),
            # the main challenge spends the last operation, so the 9A probe is refused as in a
            # touch window; the 9D probe tells them apart
            ("auth window, one operation left", {2: auth_with(1)}, 5, "window_kind",
             ([0x6982, 0x9000, 0x6982, 0x6982], [0x9A, 0x9A, 0x9A, 0x9D])),
            ("touch window, 9D already spent", {2: touched_then_9d_used}, 5, "window_kind", None),
            ("malformed 9D probe reply", {2: tamper_9d}, 5, "window_kind", None),
        ]
        for name, events, code, reason, exchanges in rows:
            with self.subTest(name):
                self.setUp()
                self.card.on_ga.update(events)
                self.assertEqual(self.run_main("--timeout", "5"), code)
                self.assertIn(f"reason={reason}", self.results()[-1])
                if exchanges:
                    self.assertEqual((self.card.results, self.card.ga_slots), exchanges)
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

    def test_several_keys_and_readers(self):
        other = FakeCard(shared_key(1))
        self.scard.cards = {"tinyTouch 00 00": other, "tinyTouch 01 00": self.card}
        self.enrol_keys(shared_key(2), self.card.key)
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(other.ga_count, 0)
        self.assert_card_left_clean()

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

EXCLUSIVE = FakeScard.SCARD_SHARE_EXCLUSIVE
RESIDENT_PROMPT = "Touch tinyTouch to approve tinytouch-test."


class ResidentTest(Fixture):
    """--timeout 0, the lock screen's listener: it outlasts absence, removal, resets, pcscd
    restarts and refusals, holds the card exclusively, and ends only on 0, 3, 4 or PAM gone."""

    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)
        self.usb = self.sys / "bus" / "usb" / "devices" / "1-4"

    def listen(self):
        return self.run_main("--timeout", "0")

    def unplug(self) -> FakeCard:
        """The device leaves the USB bus: sysfs, then pcscd, lose it."""
        shutil.rmtree(self.usb)
        return self.scard.unplug()

    def plug(self, card, name="tinyTouch 01 00"):
        self.scard.plug(card, name)
        self.add_usb("1-4", "303a", "4001", "tinyTouch", "tinyTouch")

    def test_touch_is_verified_with_the_card_held_exclusively(self):
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(self.out, RESIDENT_PROMPT + "\n")
        self.assertEqual(self.scard.connects, [("tinyTouch 00 00", EXCLUSIVE)])
        self.assertEqual(self.kinds(), ["waiting", "result"])
        self.assertEqual(self.entries("waiting")[0]["TINYTOUCH_MODE"], "resident")
        self.assertIn("result=ok reason=verified", self.results()[-1])
        self.assertEqual(self.pam.calls, [(tp.FAILLOCK_SERVICE, USER, self.confdir, 0x8000)])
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

    def test_interruptions_end_one_listening_and_start_another(self):
        """A failure at one challenge, a touch at a later one, on a fresh fixture each."""
        def pull(card):
            gone = self.unplug()
            self.later(0.15, lambda: self.plug(gone, "tinyTouch 01 00"))

        def removed(card):  # only the handle: sysfs never saw the device go
            self.scard.removed_at = self.scard.transmits + 1
            self.later(0.05, lambda: setattr(self.scard, "removed_at", None))
        reset = lambda card: self.scard.reset_at.add(self.scard.transmits + 1)  # noqa: E731
        first, second = "tinyTouch 00 00", "tinyTouch 01 00"
        rows = [  # name, failure, its GA, the touch's GA, paused reason, contexts, last reader
            ("unplugged, back under a new name", pull, 3, 5, "absent", 2, second),
            ("reset", reset, 2, 4, "removed", 1, first),
            ("removed", removed, 2, 4, "removed", 1, first),
            # the closed socket fails reads with SCARD_F_COMM_ERROR and writes with
            # SCARD_E_NO_SERVICE (winscard_msg.c)
            ("pcscd restart, read", lambda card: self.scard.restart(), 2, 4, "pcscd", 2, first),
            ("pcscd restart, write", lambda card: self.scard.restart(FakeScard.SCARD_E_NO_SERVICE),
             2, 4, "pcscd", 2, first),
        ]
        for name, fail, at, touch, reason, contexts, reader in rows:
            with self.subTest(name):
                self.setUp()
                self.card.on_ga.update({at: fail, touch: "touch"})
                self.assertEqual(self.listen(), 0)
                self.assertEqual(self.kinds(), ["waiting", "paused", "waiting", "result"])
                self.assertEqual(self.entries("paused")[0]["TINYTOUCH_REASON"], reason)
                self.assertEqual(self.out, (RESIDENT_PROMPT + "\n") * 2)
                self.assertEqual(self.scard.reconnects, 0)
                self.assertGreaterEqual(len(self.scard.connects), 2)  # removed: until it answers
                self.assertEqual({share for _, share in self.scard.connects}, {EXCLUSIVE})
                self.assertEqual(self.scard.connects[-1][0], reader)
                self.assertEqual(self.scard.contexts, contexts)  # the first released if lost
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

    def test_a_card_failing_its_challenges_is_backed_off(self):
        self.scard.failing_challenges_until = time.monotonic() + 0.6
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        during = [t for t in self.scard.connect_times if t < self.scard.failing_challenges_until]
        self.assertTrue(3 <= len(during) <= 10, len(during))  # not a spin
        gaps = [b - a for a, b in zip(during, during[1:])]
        for gap, want in zip(gaps, [min(tp.BACKOFF[0] * 2 ** n, tp.BACKOFF[1]) for n in range(9)]):
            self.assertGreaterEqual(gap, want * 0.95, gaps)

    def test_another_client_holding_the_card_is_waited_for_and_told_once(self):
        other = self.scard.hold("tinyTouch 00 00", FakeScard.SCARD_SHARE_SHARED)
        self.later(0.6, lambda: self.scard.let_go(other))
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertGreaterEqual(self.elapsed, 0.6)
        self.assertEqual(self.scard.connects, [("tinyTouch 00 00", EXCLUSIVE)])
        self.assertEqual(self.kinds(), ["paused", "waiting", "result"])
        self.assertEqual(self.entries("paused")[0]["TINYTOUCH_REASON"], "busy")

    def assert_doubling(self, times, refusals):
        gaps = [b - a for a, b in zip(times, times[1:])]
        wanted = [min(tp.BACKOFF[0] * 2 ** n, tp.BACKOFF[1]) for n in range(refusals)]
        self.assertEqual(len(gaps), refusals)
        for gap, want in zip(gaps, wanted):
            self.assertGreaterEqual(gap, want * 0.95, (gaps, wanted))
            self.assertLess(gap, want + 0.1, (gaps, wanted))

    def test_refusals_are_retried_with_a_doubling_back_off(self):
        for knob, refusals, times in (("refuse_contexts", 6, "establish_times"),
                                      ("refuse_connects", 4, "connect_times")):
            with self.subTest(knob):
                self.setUp()
                setattr(self.scard, knob, refusals)
                self.card.on_ga[2] = "touch"
                self.assertEqual(self.listen(), 0)
                self.assert_doubling(getattr(self.scard, times), refusals)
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
        with self.subTest("no certificate"):
            self.enrol_keys(self.card.key)
            self.card.cert = b""
            self.assertEqual(self.listen(), 3)
            self.assertIn("reason=other_key", self.results()[-1])
        with self.subTest("no key file"):
            (self.keys / f"{USER}.pem").unlink()
            self.assertEqual(self.listen(), 3)
            self.assertLess(self.elapsed, 0.05)
        with self.subTest("unsafe key file"):
            self.enrol_keys(self.card.key, mode=0o666)
            self.assertEqual(self.listen(), 4)
            self.assertLess(self.elapsed, 0.05)

    def test_a_bad_reply_is_refused_and_listening_goes_on(self):
        def auth_with_one_left(card):
            card.auth()
            card.window.operations = 1
        for reason, bad in (
                ("bad_signature", lambda card: (setattr(card, "tamper", forged), card.touch())),
                ("malformed", lambda card: (setattr(card, "tamper", lambda r: r[:200]),
                                            card.touch())),
                ("window_kind", auth_with_one_left)):
            with self.subTest(reason):
                self.setUp()
                self.card.on_ga[2] = bad
                self.card.on_ga[6] = lambda card: (setattr(card, "tamper", None), card.touch())
                self.assertEqual(self.listen(), 0)
                refused = self.entries("refused")
                self.assertEqual([e["TINYTOUCH_REASON"] for e in refused], [reason])
                self.assertEqual(refused[0]["PRIORITY"], str(tp.syslog.LOG_ERR))
                self.assertEqual(self.kinds(), ["waiting", "refused", "result"])

    def test_faillock_refuses_a_locked_out_touch_and_listening_goes_on(self):
        self.pam.results = [tp.PAM_AUTH_ERR, 26,
                            OSError("libpam.so.0: cannot open shared object file")]
        for ga in (2, 6, 10, 14):
            self.card.on_ga[ga] = "touch"
        self.assertEqual(self.listen(), 0)
        self.assertEqual(len(self.pam.calls), 4)
        self.assertEqual(self.kinds(), ["waiting"] + ["refused"] * 3 + ["result"])
        refused = self.entries("refused")
        self.assertEqual([e["TINYTOUCH_REASON"] for e in refused],
                         ["locked", "faillock_error", "faillock_error"])
        self.assertEqual(refused[0]["PRIORITY"], str(tp.syslog.LOG_WARNING))

    def test_faillock_service_file_must_be_there_and_root_owned(self):
        cases = {"missing": lambda: self.faillock.unlink(),
                 "writable": lambda: self.faillock.chmod(0o664),
                 "writable directory": lambda: self.confdir.chmod(0o775),
                 "symlink": lambda: (self.faillock.rename(self.confdir / "real"),
                                     self.faillock.symlink_to(self.confdir / "real"))}
        for name, spoil in cases.items():
            with self.subTest(name):
                self.setUp()
                spoil()
                self.assertEqual(self.listen(), 4)
                self.assertLess(self.elapsed, 0.05)
                self.assertEqual(self.scard.calls, [])
                self.assertIn("reason=faillock_file", self.results()[-1])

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

    def test_bad_signatures_back_off_then_stop_but_the_card_stays_held_through_replugs(self):
        touched, held = [], []
        shares = lambda: sorted(self.scard.shares.values())  # noqa: E731

        def replug(name, sysfs):
            gone = self.unplug() if sysfs else self.scard.unplug()
            if sysfs:
                self.later(0.15, lambda: self.plug(gone, name))
            else:  # re-enumerated under the same name, faster than sysfs is looked at
                self.scard.plug(gone, name)

        def touch_forged(card):
            touched.append((time.monotonic(), len(self.alarms)))
            card.tamper = forged
            card.touch()
            if len(touched) == tp.BAD_CAP:  # the last one before the cap
                self.later(0.1, lambda: replug("tinyTouch 01 00", sysfs=True))
                self.later(0.45, lambda: held.append(shares()))
                self.later(0.5, lambda: replug("tinyTouch 01 00", sysfs=False))
                self.later(0.7, lambda: held.append(shares()))
        for n in range(tp.BAD_CAP + 1):
            self.card.on_ga[2 + 4 * n] = touch_forged  # each bad one costs 3 GAs, then a refusal
        self.leave_after(1.3)
        self.assertEqual(self.listen(), 1)
        self.assertEqual(len(touched), tp.BAD_CAP)  # nothing challenged after the cap
        self.assertEqual(self.card.ga_count, 4 * tp.BAD_CAP)
        gaps = [b[0] - a[0] for a, b in zip(touched, touched[1:])]
        self.assertTrue(all(gap >= tp.BAD_PAUSE for gap in gaps), gaps)
        self.assertEqual([e["TINYTOUCH_REASON"] for e in self.entries("refused")],
                         ["bad_signature"] * tp.BAD_CAP)
        self.assertEqual(self.kinds()[-3:], ["refused", "capped", "result"])
        self.assertGreater(len(self.alarms), touched[-1][1] + 10)  # still re-armed when capped
        self.assertEqual(self.scard.connects, [("tinyTouch 00 00", EXCLUSIVE),
                                               ("tinyTouch 01 00", EXCLUSIVE),
                                               ("tinyTouch 01 00", EXCLUSIVE)])
        self.assertEqual(held, [[EXCLUSIVE], [EXCLUSIVE]])  # each new reader held at once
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

    def test_only_a_local_session_gets_the_touch(self):
        """sd-login decides, on a fresh fixture each; any error counts as remote. With
        --timeout 0 a run ends only on 0, 3 or 4."""
        def missing_library():
            raise OSError("libsystemd.so.0: cannot open shared object file")

        def no_library(stack):
            stack.enter_context(mock.patch.object(tp, "systemd", None))
            stack.enter_context(mock.patch.object(tp, "Systemd", missing_library))
        looked = [("pid_get_session", 0), ("session_is_remote", b"4")]
        rows = [  # name, field and value, or a setup, --timeout, exit code, reason, sd-login calls
            ("local", ("remote", 0), "5", 0, "verified", looked),
            ("no login session", ("session", None), "5", 0, "verified",  # polkit, lock screen
             [("pid_get_session", 0)]),
            ("remote", ("remote", 1), "5", 1, "remote", looked),
            ("session lookup fails", ("session_error", -errno.ESRCH), "5", 1, "remote_error", None),
            ("remote lookup fails", ("remote", -errno.ENXIO), "5", 1, "remote_error", None),
            ("no libsystemd", no_library, "5", 1, "remote_error", None),
            ("listener, remote", ("remote", 1), "0", 4, "remote", None),
            ("listener, remote lookup fails", ("remote", -errno.EIO), "0", 4, "remote_error", None),
            ("listener, session lookup fails", ("session_error", -errno.ENOMEM), "0", 4,
             "remote_error", None),
        ]
        for name, change, timeout, code, reason, calls in rows:
            with self.subTest(name), ExitStack() as stack:
                self.setUp()
                self.card.on_ga[2] = "touch"
                if callable(change):
                    change(stack)
                else:
                    setattr(self.systemd, *change)
                self.assertEqual(self.run_main("--timeout", timeout), code)
                self.assertIn(f"reason={reason} ", self.results()[-1])
                if code:
                    self.assertEqual((self.out, self.scard.calls), ("", []))
                    self.assertLess(self.elapsed, 0.05)
                if calls:
                    self.assertEqual(self.systemd.calls, calls)

    def pty(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        return master, slave, os.ttyname(slave)

    def test_sudo_needs_its_terminal(self):
        _, slave, path = self.pty()
        dev = self.tmp / "dev"
        (dev / "pts").mkdir(parents=True)
        (dev / "pts" / "7").write_text("not a terminal")
        (dev / "pts" / "8").symlink_to(path)
        cases = {"none": ("", USER, "/dev"),
                 "regular file": (str(dev / "pts" / "7"), USER, str(dev)),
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
                self.assertIn("reason=no_tty", self.results()[-1])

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
    """What the user sees: polkit's dialog shows one line at a time, a terminal shows them all.
    How each wait ends is in VerifyTest.test_how_a_wait_ends."""

    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)

    def touch_next(self, ga=2):
        self.card.window = None
        self.card.on_ga = {self.card.ga_count + ga: "touch"}

    def test_without_a_terminal_the_prompt_is_the_same_for_any_wait(self):
        for argv, service in ((["--timeout", "10"], "polkit-1"), (["--timeout", "2.5"], "polkit-1"),
                              ([], "polkit-1"), ([], "tinytouch-test")):
            with self.subTest(argv=argv, service=service):
                self.touch_next()
                env = dict(self.env, PAM_SERVICE=service, PAM_TTY=":0")
                self.assertEqual(self.run_main(*argv, env=env), 0)
                self.assertEqual(self.out, "Touch tinyTouch or enter password to continue.\n")

    def test_a_terminal_names_the_service_and_shows_no_closing_line(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        for service, label in (("sudo", "sudo"), ("kde-fingerprint", "kde-fingerprint"),
                               ("x y", "this request")):
            with self.subTest(service=service):
                self.touch_next()
                env = dict(self.env, PAM_SERVICE=service, PAM_TTY=os.ttyname(slave))
                self.assertEqual(self.run_main("--timeout", "5", env=env), 0)
                self.assertEqual(self.out, f"Touch tinyTouch to approve {label}, or press Enter "
                                           "for password.\n")
                self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)
        env = dict(self.env, PAM_SERVICE="sudo", PAM_TTY=os.ttyname(slave))
        self.card.window, self.card.on_ga = None, {}
        self.assertEqual(self.run_main("--timeout", "0.3", env=env), 1)
        self.assertEqual(self.out, SUDO_PROMPT + "\n")
        self.touch_next(3)
        self.card.touch()  # before the wait: discarded
        self.assertEqual(self.run_main("--timeout", "5", env=env), 0)
        self.assertEqual(self.out, "An earlier touch was ignored. " + SUDO_PROMPT + "\n")


class KeyStoreTest(Fixture):
    def setUp(self):
        super().setUp()
        self.path = self.enrol_keys(self.card.key)

    def test_stricter_file_mode_is_fine(self):
        self.path.chmod(0o600)
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)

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

    def test_an_untrusted_key_file_is_a_config_error(self):
        """Each spoil on a fresh fixture: the file and every directory above it must be root's
        (TRUSTED_UID here), not group- or world-writable, and no symlink; the file one block of
        RSA-2048 keys at most 64 KiB."""
        directories = {"keys": lambda: self.keys, "tinytouch": lambda: self.keys.parent,
                       "etc": lambda: self.root / "etc", "root": lambda: self.root}

        def patch(name, value):
            return lambda stack: stack.enter_context(mock.patch.object(tp, name, value))

        def owner(directory):
            return lambda stack: stack.enter_context(mock.patch.object(
                tp.os, "lstat", self.owned_by_someone_else(
                    os.lstat, lambda path, info: Path(path) == directory())))

        def file_owner(stack):
            stack.enter_context(mock.patch.object(tp.os, "fstat", self.owned_by_someone_else(
                os.fstat, lambda fd, info: stat.S_ISREG(info.st_mode))))

        def symlinked(path):
            def spoil(stack):
                real = path().parent / ("real-" + path().name)
                path().rename(real)
                path().symlink_to(real)
            return spoil

        def directory_instead(stack):
            self.path.unlink()
            self.path.mkdir(mode=0o755)

        def contents(data):
            return lambda stack: self.path.write_bytes(data())
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        curve = ec.generate_private_key(ec.SECP256R1())
        broken = b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
        rows = {f"file mode {mode:o}": lambda stack, mode=mode: self.path.chmod(mode)
                for mode in (0o664, 0o646, 0o666, 0o744, 0o755, 0o4644)}
        rows |= {f"{name} mode {mode:o}": lambda stack, d=d, mode=mode: d().chmod(mode)
                 for name, d in directories.items() for mode in (0o775, 0o757, 0o1777)}
        rows |= {f"{name} owner": owner(d) for name, d in directories.items() if name != "etc"}
        rows |= {"owner": patch("TRUSTED_UID", os.getuid() + 1), "file owner": file_owner,
                 "symlinked file": symlinked(lambda: self.path),
                 "symlinked directory": symlinked(lambda: self.keys),
                 "not a regular file": directory_instead,
                 "empty": contents(lambda: b""), "text": contents(lambda: b"hello\n"),
                 "rsa-1024": contents(lambda: spki_pem(small)),
                 "ec": contents(lambda: spki_pem(curve)),
                 "good then broken": contents(lambda: spki_pem(self.card.key) + broken),
                 "too large": contents(lambda: spki_pem(self.card.key) + b"#" * 70000)}
        for name, spoil in rows.items():
            with self.subTest(name), ExitStack() as stack:
                self.setUp()
                spoil(stack)
                self.assertEqual(self.run_main("--timeout", "0.3"), 4)
                self.assertEqual(self.scard.calls, [])
                self.assertIn("reason=key_file", self.results()[-1])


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
                   "math", "os", "pwd", "re", "select", "signal", "stat", "sys",
                   "syslog", "tempfile", "termios", "time", "pathlib", "cryptography",
                   "smartcard"}
        self.assertLessEqual(modules, allowed)


class LibraryTest(unittest.TestCase):
    def test_bindings_load(self):
        """libsystemd's and libpam's prototypes are set; nothing here calls into them (that would
        ask the system)."""
        tp.Systemd()
        tp.Pam()

    def test_iovecs_cover_each_field(self):
        fields = [b"MESSAGE=a b", b"PRIORITY=6", b"TINYTOUCH_TTY="]
        buffers, vector = tp.iovecs(fields)
        self.assertEqual([tp.ctypes.string_at(v.iov_base, v.iov_len) for v in vector], fields)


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
        self.assertEqual(self.entries("stale_window")[0]["PRIORITY"], str(tp.syslog.LOG_WARNING))


class EventTest(Fixture):
    """Journal entries a tray reads: fixed MESSAGE_IDs, structured fields, the text unchanged."""

    def setUp(self):
        super().setUp()
        self.enrol_keys(self.card.key)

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

    def test_syslog_gets_the_same_lines_when_the_journal_fails(self):
        def missing_library():
            raise OSError("libsystemd.so.0: cannot open shared object file")
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        sent = [e["MESSAGE"] for e in self.entries()]
        self.systemd.journal, self.systemd.journal_error = [], -111  # ECONNREFUSED
        self.card.window = None
        self.card.on_ga = {self.card.ga_count + 2: "touch"}
        self.assertEqual(self.run_main("--timeout", "5"), 0)
        self.assertEqual(self.entries(), [])
        self.assertEqual([p for p, _ in self.logs], [tp.syslog.LOG_INFO, tp.syslog.LOG_NOTICE])
        strip_ms = lambda line: re.sub(r" ms=\d+$", "", line)  # noqa: E731
        self.assertEqual([strip_ms(line) for _, line in self.logs], [strip_ms(m) for m in sent])
        self.logs.clear()
        with mock.patch.object(tp, "systemd", None), \
                mock.patch.object(tp, "Systemd", missing_library):
            self.assertEqual(self.run_main("--timeout", "5"), 1)  # remote_error, logged
        self.assertIn("reason=remote_error", self.logs[-1][1])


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
for name, value in config.get("set", {}).items():  # HEARTBEAT, WATCHDOG_MARGIN
    setattr(tp, name, value)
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

    def under_a_parent(self, command, env):
        """Start `command` under a middle process; returns (the middle one, the child's pid)."""
        middle = subprocess.Popen(
            [sys.executable, "-c", "import subprocess, sys\n"
             "p = subprocess.Popen(sys.argv[1:], stdout=subprocess.DEVNULL)\n"
             "print(p.pid, flush=True)\np.wait()\n"] + command,
            env=env, stdout=subprocess.PIPE)
        child = int(middle.stdout.readline())
        middle.stdout.close()
        return middle, child

    def assert_ends_with_its_parent(self, middle, child):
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

    def test_resident_watchdog_kills_a_hang(self):
        # A one-second heartbeat, re-armed on every loop (ResidentTest), kills the hang in the
        # smart-card call within about a second.
        command, env = self.driver(["--timeout", "0"], event="listening", set={"HEARTBEAT": 1},
                                   mark_at=3, hang_at=4)
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE)
        self.wait_for_marker()
        marked = time.monotonic()
        process.wait(timeout=30)
        self.assertEqual(process.returncode, -signal.SIGALRM)
        self.assertLess(time.monotonic() - marked, 3.0)
        self.assertEqual(process.stderr.read(), b"")
        process.stderr.close()

    def test_resident_listener_ends_with_its_parent(self):
        command, env = self.driver(["--timeout", "0"], event="listening", mark_at=3)
        middle, child = self.under_a_parent(command, env)
        self.wait_for_marker()
        self.assert_ends_with_its_parent(middle, child)

    def test_nothing_reaches_stderr(self):
        command, env = self.driver(["--timeout", "5"], event="stderr")
        done = subprocess.run(command, env=env, capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 70)
        self.assertEqual(done.stderr, b"")
        self.assertEqual(done.stdout, b"")

    def test_prompt_is_flushed_while_waiting(self):
        command, env = self.driver(["--timeout", "0.5"])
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
        command, env = self.driver(["--timeout", "1"], event="hang",
                                   set={"WATCHDOG_MARGIN": 0})
        started = time.monotonic()
        done = subprocess.run(command, env=env, capture_output=True, timeout=30,
                              preexec_fn=inherit_ignored_alarm)
        self.assertEqual(done.returncode, -signal.SIGALRM)
        self.assertLess(time.monotonic() - started, 3.5)
        self.assertEqual(done.stderr, b"")

    def test_parent_death_ends_the_verifier_and_restores_echo(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        command, env = self.driver(["--timeout", "60"], event="hang",
                                   env=dict(self.env, PAM_SERVICE="sudo",
                                            PAM_TTY=os.ttyname(slave)))
        middle, child = self.under_a_parent(command, env)
        self.wait_for_marker()  # stuck inside the smart-card call, echo off
        time.sleep(0.1)
        self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
        self.assert_ends_with_its_parent(middle, child)
        self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)

    def test_a_listener_is_not_dumpable_from_its_first_statement(self):
        # isolate() runs before the imports that take most of the start-up (SourceTest).
        cases = {("--timeout", "0"): True, ("--timeout=0",): True, ("--timeout", "0.0"): True,
                 ("--timeout", "10"): False, ("--timeout", "0", "--timeout", "10"): False,
                 (): False, ("--timeout", "abc"): False}
        for argv, resident in cases.items():
            with self.subTest(argv=argv):
                self.assertEqual(tp.resident_argv(list(argv)), resident)
        script = (f"import sys; sys.path.insert(0, {str(LINUX)!r}); import ctypes; "
                  "import tinytouch_piv as tp; prctl = ctypes.CDLL(None).prctl; "
                  "tp.isolate(['--timeout', '10']); print(prctl(3, 0, 0, 0, 0)); "
                  "tp.isolate(['--timeout', '0']); print(prctl(3, 0, 0, 0, 0))")
        done = subprocess.run([sys.executable, "-c", script], env=child_env({}),
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(done.stdout.split(), ["1", "0"], done.stderr)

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
        self.installed = self.root / tp.INSTALLED.relative_to("/")
        self.installed.parent.mkdir(parents=True)
        for directory in self.installed.relative_to(self.root).parents:
            (self.root / directory).chmod(0o755)
        self.installed.write_bytes((LINUX / "tinytouch_piv.py").read_bytes())
        self.installed.chmod(0o755)
        patches = [mock.patch.object(tp, "geteuid", lambda: 0),
                   mock.patch.object(tp, "SELF", self.installed),
                   mock.patch.object(tp, "ENROL_TIMEOUT", 5.0)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.path = self.keys / f"{USER}.pem"

    def pair(self, *extra):
        return self.run_main("--enrol", "--user", USER, *extra, env={})

    def test_pairs_after_a_fresh_touch(self):
        shutil.rmtree(self.keys.parent)  # made as needed
        self.card.on_ga[2] = "touch"
        self.assertEqual(self.pair(), 0)
        for directory in (self.keys, self.keys.parent):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)
        self.assertEqual(self.path.read_bytes(), spki_pem(self.card.key))
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.assertIn(f"SHA256:{tp.key_id(spki_der(self.card.key))}", self.out)
        self.assertIn(f"wrote {self.path}", self.out)
        self.assertEqual(self.card.results, [0x6982, 0x9000, 0x6982, 0x9000])
        self.assertEqual([p.name for p in self.keys.iterdir()], [self.path.name])
        self.assert_card_left_clean()
        # The verifier accepts what pairing wrote.
        self.card.on_ga[6] = "touch"
        self.assertEqual(self.run_main("--timeout", "5"), 0)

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

    def test_already_paired_is_left_alone(self):
        self.enrol_keys(self.card.key)
        before = self.path.stat().st_mtime_ns
        self.assertEqual(self.pair(), 0)
        self.assertIn("already paired", self.out)
        self.assertEqual(self.path.stat().st_mtime_ns, before)
        self.assertEqual(self.card.ga_count, 0)

    def test_refusals_write_nothing(self):
        """On a fresh fixture each; the root-side guards (4) refuse before any challenge."""
        def patch(name, value):
            return lambda stack: stack.enter_context(mock.patch.object(tp, name, value))
        pair = ["--enrol", "--user", USER]
        rows = [  # name, setup, argv, exit code, text shown
            ("not root", patch("geteuid", lambda: 1000), pair, 4, "as root"),
            ("run from a checkout", patch("SELF", LINUX / "tinytouch_piv.py"), pair, 4,
             "installed, root-owned"),
            ("installed copy writable", lambda stack: self.installed.chmod(0o775), pair, 4,
             "installed, root-owned"),
            ("key paired with another user",
             lambda stack: self.enrol_keys(self.card.key, user="someone_else"), pair, 4,
             "someone_else"),
            ("no user", lambda stack: None, ["--enrol"], 4, ""),
            ("empty user", lambda stack: None, ["--enrol", "--user", ""], 4, ""),
            ("bad user name", lambda stack: None, ["--enrol", "--user", "../x"], 4, ""),
            ("no such user", lambda stack: None, ["--enrol", "--user", "no_such_user_tinytouch"],
             4, ""),
            ("no touch", lambda stack: None, pair + ["--timeout", "0.2"], 1, "no touch"),
            ("stale touch", lambda stack: self.card.touch(), pair + ["--timeout", "0.2"], 1,
             "earlier touch was ignored"),
            ("no certificate", lambda stack: setattr(self.card, "cert", b""), pair, 3, ""),
        ]
        for name, setup, argv, code, text in rows:
            with self.subTest(name), ExitStack() as stack:
                self.setUp()
                setup(stack)
                self.assertEqual(self.run_main(*argv, env={}), code)
                self.assertIn(text, self.out)
                self.assertFalse(self.path.exists())
                if code == 4:
                    self.assertEqual(self.card.ga_count, 0)


if __name__ == "__main__":
    unittest.main()
