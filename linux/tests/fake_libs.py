"""Stand-ins for the C libraries the verifier reaches through ctypes, shaped like its wrapper
classes (tinytouch_piv.Systemd): sd-login answers come from attributes, so no test asks the
real logind."""

import errno


class FakeSystemd:
    def __init__(self):
        self.session: bytes | None = b"4"  # None: not in a login session (-ENODATA)
        self.session_error = 0  # a negative errno for sd_pid_get_session to return instead
        self.remote = 0  # what sd_session_is_remote returns
        self.calls: list[tuple] = []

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
