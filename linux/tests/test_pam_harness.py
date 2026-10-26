"""The ctypes PAM harness against throwaway PAM stacks in a temporary directory (no root, no
/etc): pam_permit, pam_deny, pam_echo for the conversation, and pam_exec as the verifier's PAM
line uses it."""

import ctypes
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

LINUX = Path(__file__).resolve().parents[1]
HARNESS = LINUX / "tools" / "pam_harness.py"
PAM_DIR = LINUX / "pam"
SERVICE = "tinytouch-harness-test"
sys.path.insert(0, str(LINUX))
import tinytouch_piv as tp  # noqa: E402


def verifier_lines(helper: Path) -> dict[str, tuple[str, str]]:
    """Each linux/pam service's pam_exec line, running `helper` instead of the verifier, with
    its control."""
    lines = {}
    for path in sorted(PAM_DIR.iterdir()):
        for line in path.read_text().splitlines():
            words = line.split()
            if "pam_exec.so" in words:
                lines[path.name] = (words[1], " ".join(words[:words.index(str(tp.INSTALLED))]
                                                       + [str(helper)]))
    return lines


def module_exists(name: str) -> bool:
    return any(Path(d, name).exists() for d in ("/usr/lib/security", "/lib/security",
                                                "/usr/lib64/security",
                                                "/usr/lib/x86_64-linux-gnu/security"))


@unittest.skipUnless(module_exists("pam_permit.so"), "Linux-PAM modules not found")
class HarnessTest(unittest.TestCase):
    def setUp(self):
        self.confdir = Path(tempfile.mkdtemp(prefix="tinytouch-pam-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.confdir)])
        # libpam reads `other` from the confdir too, and logs an error without one.
        (self.confdir / "other").write_bytes((LINUX / "pam.d" / "other").read_bytes())

    def run_stack(self, text: str, *extra):
        (self.confdir / SERVICE).write_text(text)
        return subprocess.run([sys.executable, str(HARNESS), SERVICE, "--confdir",
                               str(self.confdir), *extra],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=30)

    def test_symbols_load(self):
        sys.path.insert(0, str(HARNESS.parent))
        try:
            import pam_harness
        finally:
            sys.path.remove(str(HARNESS.parent))
        pam, _ = pam_harness.load()
        for name in ("pam_start_confdir", "pam_authenticate", "pam_end", "pam_set_item"):
            self.assertTrue(hasattr(pam, name))

    def test_conversation_error_is_reported_and_freed(self):
        sys.path.insert(0, str(HARNESS.parent))
        try:
            import pam_harness as ph
        finally:
            sys.path.remove(str(HARNESS.parent))
        _, real = ph.load()
        freed = []

        class Libc:
            calloc, strdup = real.calloc, real.strdup

            @staticmethod
            def free(pointer):
                freed.append(pointer)
                real.free(pointer)
        callback = ph.converse(Libc())
        prompts = [ph.Message(ph.PAM_PROMPT_ECHO_OFF, b"Password: "),
                   ph.Message(ph.PAM_PROMPT_ECHO_ON, b"Name: ")]
        messages = (ctypes.POINTER(ph.Message) * 2)(*(ctypes.pointer(m) for m in prompts))
        responses = ctypes.POINTER(ph.Response)()
        err = io.StringIO()
        with mock.patch.object(ph.getpass, "getpass", return_value="secret"), \
                mock.patch.object(ph, "input", side_effect=RuntimeError("broken"), create=True), \
                redirect_stderr(err):
            result = callback(2, ctypes.cast(messages, ctypes.POINTER(ctypes.POINTER(ph.Message))),
                              ctypes.pointer(responses), None)
        self.assertEqual(result, ph.PAM_CONV_ERR)
        self.assertIn("RuntimeError", err.getvalue())
        self.assertEqual(len(freed), 2)  # the first answer's copy, then the array
        self.assertFalse(responses)  # nothing handed to libpam

    def test_permit(self):
        done = self.run_stack("auth required pam_permit.so\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Success", done.stdout)

    def test_deny(self):
        done = self.run_stack("auth required pam_deny.so\n")
        self.assertEqual(done.returncode, 7)  # PAM_AUTH_ERR

    @unittest.skipUnless(module_exists("pam_echo.so"), "pam_echo not found")
    def test_messages_are_shown(self):
        done = self.run_stack("auth optional pam_echo.so hello from pam\n"
                              "auth required pam_permit.so\n")
        self.assertEqual(done.returncode, 0)
        self.assertIn("hello from pam", done.stdout)

    @unittest.skipUnless(module_exists("pam_exec.so"), "pam_exec not found")
    def test_verifier_lines_pass_stdout_and_the_result(self):
        # The lines of linux/pam with a script in the verifier's place: its output reaches the
        # conversation, its exit 0 ends the stack, anything else falls through to pam_deny
        # (sufficient) or ends it with pam_exec's PAM_SYSTEM_ERR (the lock screen's die).
        script = self.confdir / "helper"
        lines = verifier_lines(script)
        self.assertEqual(set(lines), {"sudo", "polkit-1", "kde-fingerprint"})
        for service, (control, line) in lines.items():
            failed = {"sufficient": 7, "[success=done": 4}[control]
            for code, expected in ((0, 0), (1, failed)):
                with self.subTest(service=service, code=code):
                    script.write_text(f"#!/bin/sh\necho \"PAM_TTY=$PAM_TTY PAM_TYPE=$PAM_TYPE\"\n"
                                      f"exit {code}\n")
                    script.chmod(0o755)
                    done = self.run_stack(f"{line}\nauth required pam_deny.so\n",
                                          "--tty", "/dev/pts/999")
                    self.assertEqual(done.returncode, expected, done.stdout)
                    self.assertIn("PAM_TTY=/dev/pts/999 PAM_TYPE=auth", done.stdout)

    def test_missing_service_file(self):
        done = subprocess.run([sys.executable, str(HARNESS), "absent-service", "--confdir",
                               str(self.confdir)], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 2)
        self.assertIn("has no file", done.stderr)


if __name__ == "__main__":
    unittest.main()
