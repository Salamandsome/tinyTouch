"""linux/README.md and linux/pam/ against the code: every fact has one source, and each copy a
reader needs is checked against it."""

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
import tinytouch as tt  # noqa: E402
import tinytouch_piv as tp  # noqa: E402

README = (LINUX / "README.md").read_text()
PAM_DIR = LINUX / "pam"  # the lines added to a system PAM service, one file per service
OWN_PAM_DIR = LINUX / "pam.d"  # the verifier's own PAM directory, installed as it is
PAM_RULE = re.compile(r"-?(auth|account|password|session)\s")


def code_lines(text: str) -> list[str]:
    """The lines of the Markdown's indented code blocks, without the indent."""
    return [line[4:] for line in text.splitlines() if line.startswith("    ")]


def words(line: str) -> str:
    return " ".join(line.split())


def pam_files(directory: Path = PAM_DIR) -> dict[str, list[str]]:
    """linux/pam/<service>: the PAM lines tinyTouch adds for that service."""
    return {path.name: [line for line in path.read_text().splitlines() if line.strip()]
            for path in sorted(directory.iterdir())}


class PamTextTest(unittest.TestCase):
    def test_every_line_is_a_pam_rule(self):
        for directory in (PAM_DIR, OWN_PAM_DIR):
            for name, lines in pam_files(directory).items():
                for line in lines:
                    with self.subTest(service=name, line=line):
                        self.assertRegex(line, PAM_RULE)

    def test_readme_shows_exactly_the_lines_of_linux_pam(self):
        shown = {words(line) for line in code_lines(README) if PAM_RULE.match(line)}
        kept = {words(line) for directory in (PAM_DIR, OWN_PAM_DIR)
                for lines in pam_files(directory).values() for line in lines}
        self.assertEqual(shown, kept)

    def test_readme_applies_each_file(self):
        for name in pam_files():
            with self.subTest(service=name):
                self.assertIn(f"linux/pam/{name}", README)
        self.assertIn("linux/pam.d/", README)

    def test_each_pam_edit_is_guarded(self):
        # Run from the wrong directory, twice, or with a missed anchor, no edit may go through.
        edits = [line for line in code_lines(README)
                 if "linux/pam/" in line and ("sed " in line or "install " in line)
                 and "/etc/pam.d/" in line]
        self.assertEqual(len(edits), len(pam_files()))
        for line in edits:
            name = re.search(r"linux/pam/([\w.-]+)", line)[1]
            with self.subTest(service=name):
                self.assertIn(f"test -r linux/pam/{name};", line)
                self.assertRegex(line, rf"grep -q {re.escape(tp.INSTALLED.name)} "
                                       rf"(/etc/pam.d/{name} \|\||\"\$t\";)")

    def run_edit(self, name: str, cwd: Path, root: Path) -> int:
        """The README's command for `name`, with /etc/pam.d and /usr/lib/pam.d under `root`
        and without sudo."""
        line = next(line for line in code_lines(README) if f"linux/pam/{name}" in line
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
                root = Path(tempfile.mkdtemp(prefix="tinytouch-readme-"))
                self.addCleanup(shutil.rmtree, root)
                (root / "etc").mkdir()
                (root / "usr").mkdir()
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
            root = Path(tempfile.mkdtemp(prefix="tinytouch-readme-"))
            self.addCleanup(shutil.rmtree, root)
            (root / "etc").mkdir()
            (root / "usr").mkdir()
            (root / "usr" / "kde-fingerprint").write_text("#%PAM-1.0\nauth required pam_env.so\n")
            self.assertNotEqual(self.run_edit("kde-fingerprint", LINUX.parent, root), 0)
            self.assertFalse((root / "etc" / "kde-fingerprint").exists())
            self.assertEqual(sorted(p.name for p in root.rglob("*")), ["etc", "kde-fingerprint",
                                                                      "usr"])

    def test_own_pam_directory_holds_the_faillock_service(self):
        self.assertEqual(sorted(pam_files(OWN_PAM_DIR)), sorted([tp.FAILLOCK_SERVICE, "other"]))
        self.assertEqual(tp.PAM_CONFDIR.name, OWN_PAM_DIR.name)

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

    def test_readme_names_the_installed_verifier(self):
        self.assertIn(str(tp.INSTALLED), README)
        absolute = r"(?<![\w/.>-])/[\w/.-]*/"  # not "<backup folder>/..."
        for path in re.findall(absolute + re.escape(tp.INSTALLED.name) + r"\b", README):
            self.assertEqual(path, str(tp.INSTALLED))
        for path in re.findall(r"(?<![\w/.-])/(?!var/)[\w/.-]*lib/tinytouch\b[\w/.-]*", README):
            self.assertTrue(path.startswith(str(tp.INSTALLED.parent)), path)

    def test_readme_names_the_key_and_backup_folders(self):
        self.assertIn(f"{tp.KEY_DIR}/", README)
        self.assertNotIn("date -u", README)  # backup folders come from the verifier alone
        self.assertIn(f"`{tp.BACKUP_ROOT}/<UTC time>/`", README)
        for path in re.findall(r"/var/lib/tinytouch\b[\w/.-]*", README):
            self.assertIn(path.rstrip("/"), (str(tp.BACKUP_ROOT), str(tp.BACKUP_ROOT.parent)))


class TextTest(unittest.TestCase):
    def test_prompts_are_quoted_verbatim(self):
        for text in (tp.PROMPT_ENTER.format(label=tp.service_label("sudo")), tp.PROMPT_WAIT,
                     tp.STALE, tp.NO_TOUCH, tp.NOT_AVAILABLE):
            with self.subTest(text=text):
                self.assertTrue(f"`{text}`" in README, text)

    def test_watchdog_margin_is_named_once(self):
        found = re.findall(r"(\d+) seconds after its wait ends", README)
        self.assertEqual(found, [str(tp.WATCHDOG_MARGIN)])

    def test_named_constants_are_quoted_with_their_values(self):
        for text in (f"After {tp.BAD_CAP} signatures", f"within {tp.READER_WAIT:g} seconds",
                     f"the touch wait is {tp.DEFAULT_TIMEOUT:g} seconds"):
            with self.subTest(text=text):
                self.assertIn(text, README)

    def test_journal_identifier(self):
        self.assertIn(f"journalctl -t {tp.IDENT}", README)
        self.assertIn(f"`SYSLOG_IDENTIFIER={tp.IDENT}`", README)

    def test_readme_lists_exactly_the_message_ids(self):
        rows = dict(re.findall(r"^\| (\w+) \| `([0-9a-f]{32})` \|", README, re.M))
        self.assertEqual(rows, tp.MESSAGE_IDS)
        self.assertEqual(set(re.findall(r"\b[0-9a-f]{32}\b", README)), set(tp.MESSAGE_IDS.values()))


if __name__ == "__main__":
    unittest.main()
