"""linux/README.md and linux/pam-lines/ against the code: every fact has one source, and each
copy a reader needs is checked against it."""

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
LINUX = TESTS.parent
sys.path.insert(0, str(LINUX))
import fake_pcsc  # noqa: E402
import tinytouch as tt  # noqa: E402
import tinytouch_verify as tp  # noqa: E402

README = (LINUX / "README.md").read_text()
PAM_DIR = LINUX / "pam-lines"  # the lines added to a system PAM service, one file per service
PAM_RULE = re.compile(r"-?(auth|account|password|session)\s")
FIRMWARE = LINUX.parent / "firmware" / "tiny_touch_unified" / "main"  # upstream's source


def code_lines(text: str) -> list[str]:
    """The lines of the Markdown's indented code blocks, without the indent."""
    return [line[4:] for line in text.splitlines() if line.startswith("    ")]


def words(line: str) -> str:
    return " ".join(line.split())


def pam_files() -> dict[str, list[str]]:
    """linux/pam-lines/<service>: the PAM lines tinyTouch adds for that service."""
    return {path.name: [line for line in path.read_text().splitlines() if line.strip()]
            for path in sorted(PAM_DIR.iterdir())}


class PamTextTest(unittest.TestCase):
    def test_readme_shows_exactly_the_lines_it_adds(self):
        shown = {words(line) for line in code_lines(README) if PAM_RULE.match(line)}
        kept = {words(line) for lines in pam_files().values() for line in lines}
        self.assertEqual(shown, kept)

    def temporary_root(self) -> Path:
        """Stand-ins for /etc/pam.d (etc) and /usr/lib/pam.d (usr)."""
        root = Path(tempfile.mkdtemp(prefix="tinytouch-readme-"))
        self.addCleanup(shutil.rmtree, root)
        (root / "etc").mkdir()
        (root / "usr").mkdir()
        return root

    def run_edit(self, name: str, cwd: Path, root: Path) -> int:
        """The README's command for `name`, with /etc/pam.d and /usr/lib/pam.d under `root`
        and without sudo."""
        line = next(line for line in code_lines(README) if f"linux/pam-lines/{name}" in line
                    and "/etc/pam.d/" in line and ("sed " in line or "install " in line))
        line = line.replace("/etc/pam.d/", f"{root}/etc/").replace("/usr/lib/pam.d/",
                                                                     f"{root}/usr/")
        self.assertTrue(line.startswith("sudo sh -c "), line)
        return subprocess.run(line[len("sudo "):], shell=True, cwd=cwd, timeout=30,
                              capture_output=True).returncode

    def test_pam_edits_work_once_and_only_from_the_checkout(self):
        stock = {"sudo": "#%PAM-1.0\nauth\t\tinclude\t\tsystem-auth\n",
                 "polkit-1": "#%PAM-1.0\n\nauth       include      system-auth\n",
                 "kde-fingerprint": "#%PAM-1.0\n\nauth       required   pam_shells.so\n"
                                    "auth       requisite  pam_nologin.so\n"
                                    "auth       requisite  pam_faillock.so      preauth\n"}
        installed = {"sudo": "etc", "polkit-1": "usr", "kde-fingerprint": "usr"}
        for name, text in stock.items():
            with self.subTest(service=name):
                root = self.temporary_root()
                (root / installed[name] / name).write_text(text)
                target = root / "etc" / name
                ours = (PAM_DIR / name).read_text()
                self.assertNotEqual(self.run_edit(name, root, root), 0)  # not the checkout
                if installed[name] == "etc":
                    self.assertEqual(target.read_text(), text)
                else:
                    self.assertFalse(target.exists())
                self.assertEqual(self.run_edit(name, LINUX.parent, root), 0)
                edited = target.read_text()
                self.assertEqual(edited.count(ours), 1)
                anchor = "pam_nologin.so\n" if name == "kde-fingerprint" else "#%PAM-1.0\n"
                self.assertIn(anchor + ours, edited)
                self.assertEqual(edited.replace(ours, "", 1), text)
                self.run_edit(name, LINUX.parent, root)  # again: nothing changes
                self.assertEqual(target.read_text(), edited)
        with self.subTest("missed anchor"):
            root = self.temporary_root()
            (root / "usr" / "kde-fingerprint").write_text("#%PAM-1.0\nauth required pam_env.so\n")
            self.assertNotEqual(self.run_edit("kde-fingerprint", LINUX.parent, root), 0)
            self.assertFalse((root / "etc" / "kde-fingerprint").exists())
            self.assertEqual(sorted(p.name for p in root.rglob("*")), ["etc", "kde-fingerprint",
                                                                      "usr"])

    def test_pam_exec_runs_the_installed_verifier(self):
        for name, lines in pam_files().items():
            for line in lines:
                if "pam_exec.so" not in line:
                    continue
                with self.subTest(service=name):
                    command = line.split()[line.split().index(str(tp.INSTALLED)):]
                    # The touch wait is the verifier's DEFAULT_TIMEOUT, set nowhere else; a line
                    # gives only --timeout 0, which is not a wait but the lock screen's listener.
                    self.assertIn(command[1:], ([], ["--timeout", "0"]))


class PathTest(unittest.TestCase):
    def test_cli_pairs_through_the_installed_verifier(self):
        self.assertEqual(tt.VERIFIER, str(tp.INSTALLED))

class CopiesTest(unittest.TestCase):
    """Values that cannot be imported where they are used, against their one source."""

    def test_copies_match_their_sources(self):
        def defined(file: str, name: str) -> int:
            return int(re.search(rf"#define {name} (\w+)", (FIRMWARE / file).read_text())[1], 0)

        piv = (FIRMWARE / "piv.c").read_text()
        ids = dict(idVendor=tt.VENDOR_ID, idProduct=tt.PRODUCT_ID, manufacturer=tt.NAME,
                   product=tt.NAME)
        rules = {rule.name: dict(re.findall(r'ATTRS?\{(\w+)\}=="([^"]+)"', rule.read_text()))
                 for rule in (LINUX / "udev").glob("*.rules")}
        conf = (LINUX / "pcsc" / "pcscd-tinytouch.conf").read_text()
        pairs = {  # what: (the copy, its source)
            "USB ID": ((int(tt.VENDOR_ID, 16), int(tt.PRODUCT_ID, 16)),
                       (defined("usb_descriptors.c", "USB_VID"),
                        defined("usb_descriptors.c", "USB_PID"))),
            "verifier's USB ID": ((tp.VENDOR, tp.PRODUCT, tp.NAME), tuple(ids.values())[:3]),
            "udev rules": (rules, dict.fromkeys(rules, ids)),
            "driver bundle": (f'"0x{tt.VENDOR_ID.upper()}", "0x{tt.PRODUCT_ID}", "{tt.NAME}"'
                              in (LINUX / "pcsc" / "make-driver-bundle.py").read_text(), True),
            "driver directory": (set(re.findall(r"/etc/tinytouch/pcsc[\w-]*", README)),
                                 {re.search(r"PCSCLITE_HP_DROPDIR=(\S+)", conf)[1]}),
            "finger limits": ((tt.FINGERS, tt.VIEWS, tt.TEMPLATE_LIMIT),
                              tuple(defined("finger_profiles.h", name) for name in (
                                  "FINGER_PROFILE_COUNT", "FINGER_PROFILE_VIEWS",
                                  "FINGER_TEMPLATE_LIMIT"))),
            "OTA chunk": (tt.CHUNK, defined("firmware_update.h", "FIRMWARE_UPDATE_CHUNK_MAX")),
            "fake card's touch window": (fake_pcsc.TOUCH_WINDOW, (
                int(re.search(r"USER_PRESENCE_WINDOW_TICKS = pdMS_TO_TICKS\((\d+)\)", piv)[1])
                / 1000, int(re.search(r"piv_note_user_presence.*?operations_left = (\d+)", piv,
                                      re.S)[1]))),
            "fake card's AUTH window": (fake_pcsc.AUTH_WINDOW, (
                int(re.search(r"CONFIGURATION_PRESENCE_WINDOW_TICKS = pdMS_TO_TICKS\((\d+)\)",
                              piv)[1]) / 1000,
                int(re.search(r"CONFIGURATION_PIV_OPERATION_LIMIT = (\d+)", piv)[1]))),
        }
        for what, (copy, source) in pairs.items():
            with self.subTest(what):
                self.assertEqual(copy, source)


class TextTest(unittest.TestCase):
    def test_readme_quotes_the_code(self):
        prompts = (tp.PROMPT_ENTER.format(label=tp.service_label("sudo")), tp.PROMPT_WAIT,
                   tp.STALE, tp.NO_TOUCH, tp.NOT_AVAILABLE)
        quotes = [f"`{text}`" for text in prompts] + [
            f"the touch wait is {tp.DEFAULT_TIMEOUT:g} seconds", f"journalctl -t {tp.IDENT}",
            f"`SYSLOG_IDENTIFIER={tp.IDENT}`", str(tp.INSTALLED), f"{tp.KEY_DIR}/",
            "linux/pam.d/"]
        quotes += [f"linux/pam-lines/{name}" for name in pam_files()]  # each file is applied
        for quote in quotes:
            with self.subTest(quote=quote):
                self.assertIn(quote, README)

    def test_readme_lists_exactly_the_message_ids(self):
        rows = dict(re.findall(r"^\| (\w+) \| `([0-9a-f]{32})` \|", README, re.M))
        self.assertEqual(rows, tp.MESSAGE_IDS)
        self.assertEqual(set(re.findall(r"\b[0-9a-f]{32}\b", README)), set(tp.MESSAGE_IDS.values()))


if __name__ == "__main__":
    unittest.main()
