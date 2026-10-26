"""linux/README.md and linux/pam/ against the code: every fact has one source, and each copy a
reader needs is checked against it."""

import re
import sys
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
                    self.assertEqual(command[1], "--timeout")
                    tp.timeout_value(command[2])
                    self.assertEqual(len(command), 3)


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
        for text in (f"After {tp.BAD_CAP} signatures", f"within {tp.READER_WAIT:g} seconds"):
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
