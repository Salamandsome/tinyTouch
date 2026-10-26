"""Stand-ins for the C libraries the verifier reaches through ctypes, shaped like its wrapper
classes (tinytouch_piv.Systemd): sd-login answers come from attributes and journal entries are
kept in a list, so no test asks the real logind or writes to the real journal."""

import errno


class FakeSystemd:
    def __init__(self):
        self.session: bytes | None = b"4"  # None: not in a login session (-ENODATA)
        self.session_error = 0  # a negative errno for sd_pid_get_session to return instead
        self.remote = 0  # what sd_session_is_remote returns
        self.calls: list[tuple] = []
        self.journal: list[dict[str, str]] = []  # the entries sent
        self.journal_error: int | Exception = 0  # a negative errno to return, or to raise

    def pid_get_session(self, pid: int) -> tuple[int, bytes | None]:
        self.calls.append(("pid_get_session", pid))
        if self.session_error:
            return self.session_error, None
        if self.session is None:
            return -errno.ENODATA, None
        return 0, self.session

    def session_is_remote(self, session: bytes) -> int:
        self.calls.append(("session_is_remote", session))
        return self.remote

    def journal_sendv(self, fields: list[bytes]) -> int:
        if isinstance(self.journal_error, Exception):
            raise self.journal_error
        if self.journal_error:
            return self.journal_error
        entry = dict(field.decode().split("=", 1) for field in fields)
        assert len(entry) == len(fields), "a field was sent twice"
        self.journal.append(entry)
        return 0
