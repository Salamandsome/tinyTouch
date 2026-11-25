#!/usr/bin/python3 -I
"""tinyTouch fingerprint verifier for PAM, and pairing of a user with the attached tinyTouch.

`pam_exec ... stdout seteuid` runs this once per authentication. It asks the tinyTouch's PIV card
to sign a fresh challenge with its 9A key, which the firmware allows only for a few seconds after
an enrolled finger touches the sensor, checks the signature against the public key enrolled for
the user, and checks that the card's window was a touch's (see await_touch). Exit 0 means
verified; any other exit sends PAM on to the password.

    tinytouch-verify [--timeout S]          from PAM: wait for a touch (S s; 0: until PAM goes away)
    tinytouch-verify --enrol --user NAME    as root: pair the attached tinyTouch with NAME
    tinytouch-verify --back-up FILE...      as root: save copies in a new backup folder

Installed root-owned as INSTALLED (below); see linux/README.md.
"""

import os
import sys

PR_SET_PDEATHSIG, PR_SET_DUMPABLE = 1, 4


def resident_argv(argv: list[str]) -> bool:
    """Whether `argv` asks for --timeout 0 (the last --timeout counts, as for argparse)."""
    value = None
    for at, arg in enumerate(argv):
        if arg == "--timeout" and at + 1 < len(argv):
            value = argv[at + 1]
        elif arg.startswith("--timeout="):
            value = arg.partition("=")[2]
    try:
        return value is not None and float(value) == 0
    except ValueError:
        return False


def isolate(argv: list[str] | None = None) -> dict:
    """The first thing the program does. With `stdout`, pam_exec joins stderr to the pipe it
    shows the user, so fd 2 goes to /dev/null before anything can write a traceback there. The
    environment is emptied before any library reads it (libpcsclite honours PCSCLITE_CSOCK_NAME,
    OpenSSL OPENSSL_CONF); the PAM_* values come back for the verifier's own use. A listener
    (--timeout 0) stops being dumpable here, before the imports that take most of its start-up;
    guard() sets it again once the arguments are parsed."""
    if resident_argv(sys.argv[1:] if argv is None else argv):
        import ctypes
        ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 2)
        os.close(null)
    except OSError:
        try:
            os.close(2)  # no /dev/null: then nowhere, rather than the user's terminal
        except OSError:
            pass
    env = dict(os.environ)
    os.environ.clear()
    return env


if __name__ == "__main__":
    ENV = isolate()

import argparse  # noqa: E402
import contextlib  # noqa: E402
import ctypes  # noqa: E402
import datetime  # noqa: E402
import errno  # noqa: E402
import hashlib  # noqa: E402
import importlib  # noqa: E402
import math  # noqa: E402
import pwd  # noqa: E402
import re  # noqa: E402
import select  # noqa: E402
import signal  # noqa: E402
import stat  # noqa: E402
import syslog  # noqa: E402
import tempfile  # noqa: E402
import termios  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

from cryptography import x509  # noqa: E402
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402

# Exit codes; pam_exec turns every one but 0 into a failure, and the PAM line is `sufficient`.
OK, PASSWORD, ABSENT, NO_KEY, CONFIG, BAD_SIGNATURE, INTERNAL = 0, 1, 2, 3, 4, 5, 70
RESULTS = {OK: "ok", PASSWORD: "password", ABSENT: "absent", NO_KEY: "no_key",
           CONFIG: "config", BAD_SIGNATURE: "bad_signature", INTERNAL: "internal"}

# The installed copy, the only one root runs (step 6 moves it); its name is the log identifier.
INSTALLED = Path("/usr/local/lib/tinytouch/tinytouch-verify")
IDENT = INSTALLED.name

# Where the verifier looks; tests point these at temporary copies.
SYS_ROOT = Path("/sys")
KEY_DIR = Path("/etc/tinytouch/keys")
BACKUP_ROOT = Path("/var/lib/tinytouch/backup")
PROC = Path("/proc")
DEV = "/dev"
SELF = Path(__file__)
# The verifier's own PAM directory, linux/pam.d installed beside it, root-owned like it: the
# faillock check's service, and `other`, which libpam reads too (and logs an error without).
PAM_CONFDIR = SELF.parent / "pam.d"
FAILLOCK_SERVICE = "tinytouch-faillock"
TRUSTED_ROOT = Path("/")  # every directory from here down to a trusted file is checked
TRUSTED_UID = 0
POLL = 0.25  # seconds between challenges: about four a second within the firmware's 10 s window
READER_POLL = 0.25  # seconds between looks for the reader while pcscd brings it up
READER_WAIT = 2.0  # pcscd runs --auto-exit, so it often starts cold for this call
DEFAULT_TIMEOUT = 10.0  # seconds: the touch wait, set only here (sudo's and polkit's lines give no
#                         --timeout; a test keeps it so)
WATCHDOG_MARGIN = 5  # seconds the watchdog allows past the wait before it kills the verifier
ENROL_TIMEOUT = 30.0
# --timeout 0, resident: listening until PAM goes away (the lock screen).
ABSENT_POLL = 0.5  # seconds between looks at sysfs while the device is away (2 Hz)
BACKOFF = (0.5, 10.0)  # a refused context or connection is retried after this, doubling
BAD_PAUSE = 2.0  # seconds before the next challenge after a bad signature
BAD_CAP = 5  # bad signatures in one run, after which it sends no more challenges
HEARTBEAT = 30  # seconds of the watchdog alarm, re-armed on every loop
scard = None  # smartcard.scard, imported once the environment is empty
systemd = None  # Systemd, loaded on first use
pam = None  # Pam, loaded on first use
geteuid = os.geteuid
getppid = os.getppid
alarm = signal.alarm

VENDOR, PRODUCT, NAME = "303a", "4001", "tinyTouch"  # as tinytouch_serial.find_ports
USER_NAME = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
# What `tinytouch.py status --check` requires, plus keys: pairing refuses a device without them.
DEVICE_CHECKS = (("protocol", "6"), ("mode", "piv"), ("piv_auto_type", "0"), ("piv_touch", "off"),
                 ("ota", "idle"), ("sensor", "ready"), ("piv", "ready"))

PIV_AID = bytes.fromhex("a00000030800001000")  # piv.c PIV_AID
SELECT = bytes([0x00, 0xA4, 0x04, 0x00, len(PIV_AID)]) + PIV_AID
GET_CERT_9A = bytes.fromhex("00cb3fff055c035fc10500")  # GET DATA 5FC105, Le 256
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
SIGNED_HEADER = bytes.fromhex("7c82010482820100")  # 7C{82 <256-byte signature>}
REFUSED, DONE = 0x6982, 0x9000  # no touch window open; success
SLOT_9A, SLOT_9D = 0x9A, 0x9D  # PIV authentication; key management (piv.c, both RSA-2048)
MAX_GET_RESPONSE = 8
CERT_LIMIT, SIGNED_LIMIT = 4096, 512
KEY_FILE_LIMIT = 65536
PEM_BLOCK = re.compile(rb"-----BEGIN PUBLIC KEY-----[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----")
# What the user is shown (pam_exec passes each line to the application).
PROMPT = "Touch tinyTouch to approve {label}."
PROMPT_ENTER = "Touch tinyTouch to approve {label}, or press Enter for password."
PROMPT_WAIT = "Touch tinyTouch or enter password to continue."
PAIR_PROMPT = "Touch tinyTouch to pair it with {user}."
STALE = "An earlier touch was ignored."  # put before the prompt, on its line
NO_TOUCH = "Touch timed out. Enter password."
NOT_AVAILABLE = "Touch failed. Enter password."
LABELS = {"sudo": "sudo"}  # PAM service: what a touch approves, where the prompt names it


class ConfigError(Exception):
    """A key file or directory that is not safely root-owned, or a key that is not RSA-2048."""


class ParentGone(BaseException):
    """PAM's process went away (Ctrl-C reaches sudo but not this setsid'd child). Not an
    Exception, so no handler meant for errors (a broken journal, a failed faillock check) can
    swallow it and keep a verifier PAM no longer waits for."""


class Retry(Exception):
    """The card was reset or another client holds it: try again at the next tick."""


class Gone(Exception):
    """pcscd or the card went away: for a card handle, the card was removed, reset or does not
    answer, or the reader is unknown."""


class ContextLost(Gone):
    """The pcscd context is no good any more (pcscd stopped or restarted)."""


class Refused(Gone):
    """pcscd refused a context or a connection (its polkit check: an inactive session)."""


class Malformed(Exception):
    """The card answered outside what this firmware sends."""


class NotFound(Exception):
    """No tinyTouch with an enrolled key: the exit code and the logged reason."""

    def __init__(self, code: int, reason: str):
        super().__init__(reason)
        self.code, self.reason = code, reason


# Events: one journal entry each, with a fixed MESSAGE_ID per kind (a tray matches IDs, not
# text), the event's key=value line as MESSAGE and each value as a TINYTOUCH_<KEY> field; the
# syslog line alone if the journal cannot be reached. Never the nonce, the signature or a key.
MESSAGE_IDS = {
    "waiting": "1ec68ffaa9ba47968cdeb372a343db0a",  # the prompt is shown; resident: listening
    "paused": "2b2a629d3f42442ab45e63dbd124e147",  # resident: listening stopped until it can resume
    "refused": "5bafb9f797004f2d8f1c2e42d4c6b315",  # resident: a touch refused, listening goes on
    "capped": "0232df50600947b4909320165b054f26",  # resident: too many bad signatures, no more
    "result": "fb7baa3bb7584ab9b96b41f482e4c30e",  # the run's outcome
    "stale_window": "ac9fe554729a4fbd9322c3faaadaeebc",  # a touch made before the prompt
    "paired": "7284f71682d54774a563af5e3ca2cee5",  # pairing wrote a key file
}


def write_log(priority: int, line: str) -> None:
    syslog.openlog(IDENT, syslog.LOG_PID, syslog.LOG_AUTHPRIV)
    syslog.syslog(priority, line)


def clean(value: object) -> str:
    """A PAM-supplied value made safe for one key=value log line: no control characters, no
    separators, 64 characters at most."""
    text = "".join(c for c in str(value) if c.isprintable())
    return text.replace(" ", "_").replace("=", "_")[:64]


def journal_fields(kind: str, priority: int, text: str, values: dict[str, str]) -> list[bytes]:
    fields = {"MESSAGE": text, "MESSAGE_ID": MESSAGE_IDS[kind], "PRIORITY": priority,
              "SYSLOG_IDENTIFIER": IDENT, "SYSLOG_FACILITY": syslog.LOG_AUTHPRIV >> 3}
    fields.update((f"TINYTOUCH_{key.upper()}", value) for key, value in values.items())
    return [f"{name}={value}".encode() for name, value in fields.items()]


def log(kind: str, priority: int, **fields: object) -> None:
    """One event; a broken journal or logger never changes the result."""
    try:
        values = {key: clean(value) for key, value in fields.items()}
        text = " ".join(f"{key}={value}" for key, value in values.items())
    except Exception:
        return
    try:
        if load_systemd().journal_sendv(journal_fields(kind, priority, text, values)) >= 0:
            return
    except Exception:
        pass
    try:
        write_log(priority, text)
    except Exception:
        pass


# Process guards.

def on_term(signum, frame) -> None:
    raise ParentGone()


def guard(timeout: float, resident: bool = False) -> None:
    """Make sure the verifier can never hold PAM up. Signal dispositions and masks survive
    exec, so SIGALRM is reset and unblocked before the kernel-enforced `alarm`, which kills a
    verifier stuck inside the smart-card library (resident: the HEARTBEAT, which the listener
    re-arms on every loop). PAM's death delivers SIGTERM, which unwinds through the `finally`
    blocks (so the tty's echo comes back); an orphan would otherwise take the user's next
    touch. A resident listener first stops being dumpable, as kscreenlocker's worker does, so
    no other process of the user can attach to it and force a result."""
    libc = ctypes.CDLL(None, use_errno=True)
    if resident:
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    parent = getppid()
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, on_term)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM, signal.SIGTERM})
    if resident:
        alarm(HEARTBEAT)
    elif timeout:
        alarm(math.ceil(timeout) + WATCHDOG_MARGIN)
    libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM, 0, 0, 0)
    if getppid() != parent or parent == 1:  # it died before prctl took effect
        raise ParentGone()


# Who is asking, and from where.

def pam_user(env: dict) -> pwd.struct_passwd | None:
    name = env.get("PAM_USER", "")
    if not USER_NAME.fullmatch(name):
        return None
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


class Systemd:
    """The documented libsystemd calls the verifier makes, through ctypes (no callbacks, so
    nothing needs writable and executable memory)."""

    def __init__(self):
        lib = ctypes.CDLL("libsystemd.so.0")
        libc = ctypes.CDLL(None)
        lib.sd_pid_get_session.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        lib.sd_pid_get_session.restype = ctypes.c_int
        lib.sd_session_is_remote.argtypes = [ctypes.c_char_p]
        lib.sd_session_is_remote.restype = ctypes.c_int
        lib.sd_journal_sendv.argtypes = [ctypes.POINTER(Iovec), ctypes.c_int]
        lib.sd_journal_sendv.restype = ctypes.c_int
        libc.free.argtypes = [ctypes.c_void_p]
        libc.free.restype = None
        self.lib, self.libc = lib, libc

    def pid_get_session(self, pid: int) -> tuple[int, bytes | None]:
        """sd_pid_get_session(3): (0, session id) or (a negative errno, None)."""
        found = ctypes.c_void_p()
        rc = self.lib.sd_pid_get_session(pid, ctypes.byref(found))
        if rc < 0:
            return rc, None
        if not found.value:
            return -errno.EIO, None
        try:
            return 0, ctypes.string_at(found.value)
        finally:
            self.libc.free(found)

    def session_is_remote(self, session: bytes) -> int:
        """sd_session_is_remote(3): positive if remote, 0 if not, a negative errno on error."""
        return self.lib.sd_session_is_remote(session)

    def journal_sendv(self, fields: list[bytes]) -> int:
        """sd_journal_sendv(3), one FIELD=value per item: 0, or a negative errno."""
        buffers, vector = iovecs(fields)
        return self.lib.sd_journal_sendv(vector, len(fields))


class Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


def iovecs(fields: list[bytes]):
    """(the buffers, which must outlive the call; the struct iovec array over them)."""
    buffers = [ctypes.create_string_buffer(field, len(field)) for field in fields]
    vector = (Iovec * len(fields))(*(Iovec(ctypes.addressof(buffer), len(field))
                                     for buffer, field in zip(buffers, fields)))
    return buffers, vector


def load_systemd() -> Systemd:
    global systemd
    if systemd is None:
        systemd = Systemd()
    return systemd


class PamConv(ctypes.Structure):
    _fields_ = [("conv", ctypes.c_void_p), ("appdata_ptr", ctypes.c_void_p)]


PAM_SUCCESS, PAM_AUTH_ERR, PAM_SILENT = 0, 7, 0x8000


class Pam:
    """libpam through ctypes, for an authentication that needs no conversation: the
    conversation function is NULL (libpam refuses any module that asks), so no callback."""

    def __init__(self):
        lib = ctypes.CDLL("libpam.so.0")
        lib.pam_start_confdir.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                          ctypes.POINTER(PamConv), ctypes.c_char_p,
                                          ctypes.POINTER(ctypes.c_void_p)]
        lib.pam_start_confdir.restype = ctypes.c_int
        lib.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.pam_authenticate.restype = ctypes.c_int
        lib.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.pam_end.restype = ctypes.c_int
        self.lib = lib

    def authenticate(self, service: str, user: str, confdir: Path, flags: int) -> int:
        """pam_start_confdir, pam_authenticate, pam_end: the PAM result."""
        conversation = PamConv(None, None)
        handle = ctypes.c_void_p()
        rc = self.lib.pam_start_confdir(service.encode(), user.encode(),
                                        ctypes.byref(conversation), str(confdir).encode(),
                                        ctypes.byref(handle))
        if rc != PAM_SUCCESS:
            return rc
        try:
            rc = self.lib.pam_authenticate(handle, flags)
        finally:
            self.lib.pam_end(handle, rc)
        return rc


def load_pam() -> Pam:
    global pam
    if pam is None:
        pam = Pam()
    return pam


def faillock_gate(user: str):
    """The listener's gate: whether faillock has locked `user` out after too many wrong
    passwords, asked at each verified touch, since the lock screen's PAM line stands before the
    vendor's preauth. The service file holds faillock's preauth alone, so faillock.conf decides;
    an unreadable tally reads as not locked, as for the vendor's line."""
    def gate() -> str | None:
        try:
            rc = load_pam().authenticate(FAILLOCK_SERVICE, user, PAM_CONFDIR, PAM_SILENT)
        except Exception:
            return "faillock_error"
        if rc == PAM_SUCCESS:
            return None
        return "locked" if rc == PAM_AUTH_ERR else "faillock_error"
    return gate


def locality() -> str:
    """"local", "remote" or "remote_error": whether this runs in a remote (SSH) login session,
    which pam_fprintd refuses too, as a touch at the desk must not approve someone else's
    request. Outside any login session counts as local (polkit's helper and the lock screen
    run there, and so do tmux panes and `systemd-run --user`, which makes the check
    best-effort); an error counts as remote."""
    try:
        sd = load_systemd()
        rc, session = sd.pid_get_session(0)
        if rc == -errno.ENODATA:
            return "local"
        if rc < 0:
            return "remote_error"
        rc = sd.session_is_remote(session)
    except Exception:
        return "remote_error"
    return "local" if rc == 0 else "remote" if rc > 0 else "remote_error"


def open_tty(path: str, user: pwd.struct_passwd) -> int | None:
    """The user's terminal, for Enter-to-skip. pam_exec runs the verifier under setsid(), so
    there is no controlling tty; PAM_TTY is opened by path, and only a real terminal the user
    owns is accepted."""
    if not re.fullmatch(re.escape(DEV) + r"/(pts/[0-9]+|tty[0-9]+)", path):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW
                     | os.O_CLOEXEC)
    except OSError:
        return None
    info = os.fstat(fd)
    if stat.S_ISCHR(info.st_mode) and info.st_uid == user.pw_uid and os.isatty(fd):
        return fd
    os.close(fd)
    return None


@contextlib.contextmanager
def echo_off(fd: int | None):
    """No echo while waiting: a password typed early is not shown. Restored on every exit."""
    saved = None
    if fd is not None:
        try:
            saved = termios.tcgetattr(fd)
            quiet = list(saved)
            quiet[3] &= ~termios.ECHO
            termios.tcsetattr(fd, termios.TCSANOW, quiet)
        except termios.error:
            saved = None
    try:
        yield
    finally:
        if saved is not None:
            try:
                now = termios.tcgetattr(fd)
                now[3] |= saved[3] & termios.ECHO
                termios.tcsetattr(fd, termios.TCSANOW, now)
            except termios.error:
                pass


# The key store: /etc/tinytouch/keys/<user>.pem, root-owned all the way down.

def open_trusted(path: Path, allowed_mode: int) -> int | None:
    """A descriptor for `path` (the caller closes it) if it and every directory above it (from
    TRUSTED_ROOT) are owned by TRUSTED_UID, not symlinks and not group- or world-writable, and
    the file is regular with no mode bit beyond `allowed_mode`; None if it does not exist.
    Unsafe raises ConfigError."""
    try:
        parts = path.relative_to(TRUSTED_ROOT).parts
    except ValueError:
        raise ConfigError(f"{path} is outside {TRUSTED_ROOT}") from None
    directory = TRUSTED_ROOT
    for part in (None,) + parts[:-1]:
        directory = directory / part if part else directory
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            return None
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != TRUSTED_UID
                or info.st_mode & 0o022):
            raise ConfigError(f"{directory} is not a root-owned, unwritable directory")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise ConfigError(f"cannot open {path} safely") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != TRUSTED_UID
                or stat.S_IMODE(info.st_mode) & ~allowed_mode):
            raise ConfigError(f"{path} is not a root-owned file of mode {allowed_mode:o}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def is_trusted(path: Path, allowed_mode: int) -> bool:
    """Whether `path` is safely root-owned (open_trusted), from its metadata alone: for files
    the verifier does not read itself (its own copy, the serial module, the faillock service)."""
    try:
        fd = open_trusted(path, allowed_mode)
    except ConfigError:
        return False
    if fd is None:
        return False
    os.close(fd)
    return True


def read_trusted(path: Path, allowed_mode: int = 0o644) -> bytes | None:
    """The bytes of a safely root-owned file (open_trusted) of at most KEY_FILE_LIMIT bytes;
    None if it does not exist."""
    fd = open_trusted(path, allowed_mode)
    if fd is None:
        return None
    try:
        if os.fstat(fd).st_size > KEY_FILE_LIMIT:
            raise ConfigError(f"{path} is too large")
        data = b""
        while chunk := os.read(fd, KEY_FILE_LIMIT + 1 - len(data)):
            data += chunk
            if len(data) > KEY_FILE_LIMIT:
                raise ConfigError(f"{path} is too large")
        return data
    finally:
        os.close(fd)


def parse_keys(data: bytes) -> list[rsa.RSAPublicKey]:
    """One or more SPKI PEM blocks, each an RSA-2048 key (the firmware's only key type)."""
    keys = []
    for block in PEM_BLOCK.findall(data):
        try:
            key = serialization.load_pem_public_key(block)
        except ValueError:
            raise ConfigError("a key block does not parse") from None
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048:
            raise ConfigError("a key is not RSA-2048")
        keys.append(key)
    if not keys:
        raise ConfigError("the key file holds no public key")
    return keys


def load_keys(user: str) -> list[rsa.RSAPublicKey] | None:
    data = read_trusted(KEY_DIR / f"{user}.pem")
    return None if data is None else parse_keys(data)


def spki(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def key_id(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


# Presence and the card.

def device_present() -> bool:
    """A tinyTouch on the USB bus, from sysfs (about a millisecond; no pcscd involved)."""
    try:
        devices = list((SYS_ROOT / "bus" / "usb" / "devices").iterdir())
    except OSError:
        return False
    for device in devices:
        try:
            ids = [(device / name).read_text().strip()
                   for name in ("idVendor", "idProduct", "manufacturer", "product")]
        except OSError:
            continue
        if ids == [VENDOR, PRODUCT, NAME, NAME]:
            return True
    return False


def load_scard():
    global scard
    if scard is None:
        from smartcard import scard as module  # after isolate(): the environment is empty
        scard = module
    return scard


def tlv(buf: bytes, off: int) -> tuple[int, bytes, int]:
    """One BER-TLV with a one-byte tag: (tag, value, offset after it)."""
    if off + 2 > len(buf):
        raise Malformed("truncated TLV")
    tag, first, off = buf[off], buf[off + 1], off + 2
    if first in (0x81, 0x82):
        count = first & 0x7F
        if off + count > len(buf):
            raise Malformed("truncated length")
        length, off = int.from_bytes(buf[off:off + count], "big"), off + count
    elif first < 0x80:
        length = first
    else:
        raise Malformed("bad length")
    if off + length > len(buf):
        raise Malformed("truncated value")
    return tag, buf[off:off + length], off + length


def certificate_from_object(obj: bytes) -> bytes:
    """The DER certificate in the 9A object, 53{70 <cert>, 71 01 00, FE 00} (handle_get_data)."""
    tag, inner, end = tlv(obj, 0)
    if tag != 0x53 or end != len(obj):
        raise Malformed("not a certificate object")
    items, off = [], 0
    while off < len(inner):
        tag, value, off = tlv(inner, off)
        items.append((tag, value))
    if [t for t, _ in items] != [0x70, 0x71, 0xFE] or items[1][1] != b"\x00":
        raise Malformed("unexpected certificate object")
    return items[0][1]


def challenge_block(nonce: bytes) -> bytes:
    """PKCS#1 v1.5 signature padding of SHA-256(nonce), exactly 256 bytes: the card applies the
    raw private-key operation to it (mbedtls_rsa_private)."""
    digest_info = SHA256_DIGEST_INFO + hashlib.sha256(nonce).digest()
    return b"\x00\x01" + b"\xff" * (256 - 3 - len(digest_info)) + b"\x00" + digest_info


def context_lost(rc: int) -> bool:
    return rc in (scard.SCARD_E_NO_SERVICE, scard.SCARD_E_SERVICE_STOPPED,
                  scard.SCARD_E_INVALID_HANDLE, scard.SCARD_F_COMM_ERROR)


def failure(rc: int) -> Gone:
    if context_lost(rc):
        return ContextLost(rc)
    if rc == scard.SCARD_W_SECURITY_VIOLATION:
        return Refused(rc)
    return Gone(rc)


class Card:
    """One tinyTouch reader, shared or (resident) exclusive. Every exchange runs inside a
    transaction: the firmware's chaining and GET RESPONSE buffers are global, so no other client
    may interleave. A shared card reconnects after a reset; an exclusive one reports it as Gone,
    and the listener lists the readers again."""

    def __init__(self, context: int, reader: str, exclusive: bool = False):
        self.reader = reader
        self.handle = None
        self.reset = False
        self.share = scard.SCARD_SHARE_EXCLUSIVE if exclusive else scard.SCARD_SHARE_SHARED
        protocols = scard.SCARD_PROTOCOL_T0 | scard.SCARD_PROTOCOL_T1
        rc, handle, self.protocol = scard.SCardConnect(context, reader, self.share, protocols)
        self.check(rc)
        self.handle = handle

    def check(self, rc: int) -> None:
        if rc == scard.SCARD_S_SUCCESS:
            return
        if rc == scard.SCARD_W_RESET_CARD and self.share == scard.SCARD_SHARE_SHARED:
            self.reset = True  # pcscd resets the card when a holder dies
            raise Retry()
        if rc == scard.SCARD_E_SHARING_VIOLATION:
            raise Retry()
        raise failure(rc)

    def status(self) -> None:
        """Whether the handle still holds the card (SCardStatus: nothing is sent to it)."""
        self.check(scard.SCardStatus(self.handle)[0])

    def close(self) -> None:
        if self.handle is not None:
            try:
                scard.SCardDisconnect(self.handle, scard.SCARD_LEAVE_CARD)
            except Exception:
                pass
            self.handle = None

    @contextlib.contextmanager
    def transaction(self):
        if self.reset:
            self.reset = False
            rc, self.protocol = scard.SCardReconnect(
                self.handle, self.share,
                scard.SCARD_PROTOCOL_T0 | scard.SCARD_PROTOCOL_T1, scard.SCARD_LEAVE_CARD)
            self.check(rc)
        self.check(scard.SCardBeginTransaction(self.handle))
        try:
            yield
        finally:
            scard.SCardEndTransaction(self.handle, scard.SCARD_LEAVE_CARD)

    def transmit(self, apdu: bytes) -> tuple[bytes, int]:
        rc, reply = scard.SCardTransmit(self.handle, self.protocol, list(apdu))
        self.check(rc)
        reply = bytes(reply)
        if len(reply) < 2:
            raise Malformed("no status word")
        return reply[:-2], int.from_bytes(reply[-2:], "big")

    def command(self, apdu: bytes, limit: int) -> tuple[bytes, int]:
        """One command and the rest of its reply through 61xx/GET RESPONSE
        (respond_maybe_chunked), with the rounds and the length bounded."""
        data, sw = self.transmit(apdu)
        rounds = 0
        while sw >> 8 == 0x61:
            if rounds == MAX_GET_RESPONSE:
                raise Malformed("reply never ends")
            rounds += 1
            more, sw = self.transmit(bytes([0x00, 0xC0, 0x00, 0x00, sw & 0xFF]))
            data += more
            if len(data) > limit:
                raise Malformed("reply too long")
        if len(data) > limit:
            raise Malformed("reply too long")
        return data, sw

    def select(self) -> None:
        if self.command(SELECT, 256)[1] != DONE:
            raise Malformed("no PIV applet")

    def read_key(self) -> bytes | None:
        """The 9A certificate's public key (SPKI DER) if it is RSA-2048; None if there is no
        certificate or it holds another kind of key. A reply that does not parse is Malformed."""
        data, sw = self.command(GET_CERT_9A, CERT_LIMIT)
        if sw != DONE:
            return None
        try:
            key = x509.load_der_x509_certificate(certificate_from_object(data)).public_key()
        except UnsupportedAlgorithm:
            return None
        except ValueError:
            raise Malformed("certificate does not parse") from None
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048:
            return None
        return spki(key)

    def sign(self, block: bytes, slot: int = SLOT_9A) -> tuple[int, bytes]:
        """GENERAL AUTHENTICATE on `slot` (9A, or 9D: also RSA-2048) with 7C{82 00, 81 <block>},
        in CLA 10 chained parts of at most 255 bytes, the last with CLA 00 and Le 00."""
        inner = b"\x82\x00\x81\x82\x01\x00" + block
        payload = b"\x7c\x82" + len(inner).to_bytes(2, "big") + inner
        while len(payload) > 255:
            _, sw = self.transmit(bytes([0x10, 0x87, 0x07, slot, 255]) + payload[:255])
            if sw != DONE:
                raise Malformed("chaining refused")
            payload = payload[255:]
        data, sw = self.command(bytes([0x00, 0x87, 0x07, slot, len(payload)]) + payload + b"\x00",
                                SIGNED_LIMIT)
        return sw, data


def open_context(deadline: float) -> int | None:
    while True:
        rc, context = scard.SCardEstablishContext(scard.SCARD_SCOPE_SYSTEM)
        if rc == scard.SCARD_S_SUCCESS:
            return context
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def tinytouch_readers(context: int) -> list[str]:
    """The tinyTouch readers pcscd shows; ContextLost if the context is no good."""
    rc, names = scard.SCardListReaders(context, [])
    if rc == scard.SCARD_S_SUCCESS:
        return [n for n in names if n.startswith(NAME)]
    if context_lost(rc):
        raise ContextLost(rc)
    return []


def wait_for_readers(context: int, seconds: float) -> None:
    """Sleep until pcscd reports a reader change, `seconds` at most."""
    began = time.monotonic()
    scard.SCardGetStatusChange(context, max(1, int(seconds * 1000)),
                               [("\\\\?PnP?\\Notification", scard.SCARD_STATE_UNAWARE)])
    if time.monotonic() - began < 0.01:  # returned at once: don't spin
        time.sleep(min(seconds, 0.05))


def find_card(context: int, keys: dict[bytes, rsa.RSAPublicKey],
              deadline: float) -> tuple[Card, bytes]:
    """The tinyTouch whose 9A key is enrolled. Raises NotFound: NO_KEY if every tinyTouch reader
    holds another key, ABSENT if none answered before `deadline` (reason "busy" if another
    client held the card exclusively: the lock screen, which is listening)."""
    mismatched: set[str] = set()
    busy = False
    while True:
        try:
            names = tinytouch_readers(context)
        except ContextLost:
            raise NotFound(ABSENT, "pcscd") from None
        for name in names:
            if name in mismatched:
                continue
            try:
                card = Card(context, name)
            except Retry:
                busy = True
                continue
            except Gone:
                continue  # the card may not be powered yet
            try:
                with card.transaction():
                    card.select()
                    der = card.read_key()
            except (Retry, Gone):
                card.close()
                continue
            except Malformed:
                der = None
            if der in keys:
                return card, der
            card.close()
            mismatched.add(name)
        if names and mismatched.issuperset(names):
            raise NotFound(NO_KEY, "other_key")
        left = deadline - time.monotonic()
        if left <= 0:
            if mismatched:
                raise NotFound(NO_KEY, "other_key")
            raise NotFound(ABSENT, "busy" if busy else "reader")
        wait_for_readers(context, min(left, READER_POLL))


def challenge(card: Card, check_kind: bool) -> tuple[bytes, int, bytes, str | None]:
    """One attempt: (nonce, status, reply, window kind or None). With `check_kind`, a signature
    is followed in the same transaction by two probes, each on a fresh random block, that tell
    the window that signed it (piv.c handle_general_authenticate):

    - a touch window (piv_note_user_presence) grants two operations, one per slot: the 9A probe
      is refused without consuming anything (slot_already_used), and the 9D probe signs;
    - the serial AUTH window (piv_note_configuration_presence) allows repeated slots: with an
      operation left it signs the 9A probe; with none (the main challenge took the last) the
      window is closed and refuses the 9D probe too.

    Returns "touch" (9A refused, 9D signed with a well-formed reply, whose value is discarded),
    "auth" (9A probe signed) or "other" (anything else)."""
    nonce = os.urandom(32)
    kind = None
    with card.transaction():
        card.select()
        sw, reply = card.sign(challenge_block(nonce))
        if sw == DONE and check_kind:
            again, _ = card.sign(challenge_block(os.urandom(32)))
            if again == DONE:
                kind = "auth"
            elif again != REFUSED:
                kind = "other"
            else:
                other, other_reply = card.sign(challenge_block(os.urandom(32)), SLOT_9D)
                well_formed = len(other_reply) == 264 and other_reply.startswith(SIGNED_HEADER)
                kind = "touch" if other == DONE and well_formed else "other"
    return nonce, sw, reply, kind


class Waiter:
    """The pause between challenges, every POLL seconds, ended early by Enter on the tty, the
    deadline, or PAM going away."""

    def __init__(self, tty: int | None, deadline: float, parent: int):
        self.tty, self.deadline, self.parent = tty, deadline, parent

    def pause(self) -> str | None:
        if getppid() != self.parent:
            raise ParentGone()
        left = self.deadline - time.monotonic()
        if left <= 0:
            return "timeout"
        until = time.monotonic() + min(POLL, left)
        while (step := until - time.monotonic()) > 0:
            if self.tty is None:
                time.sleep(step)
            elif select.select([self.tty], [], [], step)[0]:
                try:
                    typed = os.read(self.tty, 4096)
                except BlockingIOError:
                    typed = b"."
                except OSError:
                    typed = b""
                # A whole line in canonical mode, single keys otherwise; end of file or a
                # hang-up also ends the wait.
                if not typed or b"\n" in typed or b"\r" in typed:
                    return "enter"
        if getppid() != self.parent:
            raise ParentGone()
        return None


def judge(key: rsa.RSAPublicKey, nonce: bytes, reply: bytes, kind: str | None) -> tuple[int, str]:
    """A signature given after a refusal: (OK, "verified") only if it is well-formed, verifies
    with the enrolled key and came from a touch window (challenge); else (BAD_SIGNATURE, why)."""
    if len(reply) != 264 or not reply.startswith(SIGNED_HEADER):
        return BAD_SIGNATURE, "malformed"
    try:
        key.verify(reply[8:], nonce, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return BAD_SIGNATURE, "bad_signature"
    if kind == "auth":
        return BAD_SIGNATURE, "auth_window"
    if kind != "touch":
        return BAD_SIGNATURE, "window_kind"
    return OK, "verified"


class Attempts:
    """The challenges of one wait, under the fresh-touch rule. The first full challenge goes out
    before the prompt: a signature then comes from a window opened earlier (a stray touch, the
    CLI's AUTH) and is discarded. The probe must be full-size, because the firmware spends the
    window before it checks the length. A signature counts only after the card has refused at
    least once in this wait (a Retry is not a refusal), and only from a touch window (judge)."""

    def __init__(self, card: Card, key: rsa.RSAPublicKey, note=lambda event: None):
        self.card, self.key, self.note = card, key, note
        self.refused = False
        self.stale = False  # a signature came before any refusal

    def next(self) -> tuple[int, str] | None:
        """One challenge: None while there is nothing to accept (refused, busy, a stale window),
        else (code, reason)."""
        try:
            nonce, sw, reply, kind = challenge(self.card, check_kind=self.refused)
        except Retry:
            return None
        if sw == REFUSED:
            self.refused = True
            return None
        if sw == DONE and not self.refused:
            self.note("stale_window")
            self.stale = True
            return None
        if sw == DONE:
            return judge(self.key, nonce, reply, kind)
        return BAD_SIGNATURE, "malformed"


class Prompt:
    """What a wait shows: its prompt once, after the first challenge, with a discarded earlier
    touch told on the same line (a polkit dialog shows only its latest line); and with
    `closing` (no terminal, where the password prompt that follows would say it), one line
    when a wait that was shown ends without a verified touch."""

    def __init__(self, text: str, closing: bool = False, shown=lambda: None):
        self.text, self.closing, self.on_show = text, closing, shown
        self.shown = False

    def show(self, stale: bool) -> None:
        print(f"{STALE} {self.text}" if stale else self.text, flush=True)  # pam_exec reads lines
        self.shown = True
        self.on_show()

    def close(self, code: int, reason: str) -> None:
        if self.shown and self.closing and code != OK and reason != "parent_gone":
            print(NO_TOUCH if reason == "timeout" else NOT_AVAILABLE, flush=True)


def await_touch(card: Card, key: rsa.RSAPublicKey, waiter: Waiter, prompt: Prompt,
                note=lambda event: None) -> tuple[int, str]:
    """Challenges until a signature, the end of the wait (Enter, the deadline) or PAM going
    away; the prompt is shown after the first challenge (Attempts)."""
    attempts = Attempts(card, key, note)
    while True:
        outcome = attempts.next()
        if outcome:
            return outcome
        if not prompt.shown:
            prompt.show(attempts.stale)
        event = waiter.pause()
        if event:
            return PASSWORD, event


class Listener:
    """--timeout 0, the lock screen's listener: runs until a verified touch or PAM going away.
    Absence, removal, card resets, pcscd restarts and refusals are waited out: while the device
    is away it looks at sysfs only, every ABSENT_POLL, and holds no pcscd context; a card error
    drops the handle and lists the readers again, a context error drops the context, and pcscd
    refusing a context or a connection (it does while the session is inactive) is waited out:
    each is retried after a back-off from BACKOFF[0] doubling to BACKOFF[1], reset when the
    device comes back or the card answers a challenge. While it listens it holds the card
    exclusively, so no other wait can take the touch (they find it busy). Every loop re-arms the
    HEARTBEAT alarm.

    A bad signature is logged and waited out (BAD_PAUSE); after BAD_CAP in one run it is capped:
    it sends no more challenges but goes on holding the card exclusively until PAM goes away,
    following it through unplugging and replugging as before (its hold checked with
    SCardStatus, which sends the card nothing), so no other wait takes a touch made at the lock
    screen. Ending would only let Plasma start a new listener with a new count. A verified
    touch must also pass `gate`, a callable that returns None or the reason it refuses."""

    def __init__(self, keys: dict[bytes, rsa.RSAPublicKey], prompt: Prompt, fields: dict,
                 gate=lambda: None):
        self.keys, self.prompt, self.fields, self.gate = keys, prompt, fields, gate
        self.parent = getppid()
        self.context = self.card = self.der = self.attempts = None
        self.backoff, self.retry_at = BACKOFF[0], 0.0
        self.away = False
        self.busy = False  # another client held the card at the last look
        self.listening = False
        self.noted: set[str] = set()  # warnings already logged in this listening
        self.bad = 0
        self.capped = False

    def event(self, kind: str, priority: int, **values) -> None:
        log(kind, priority, **self.fields, event=kind, **values)

    def note(self, event: str) -> None:
        if event not in self.noted:
            self.noted.add(event)
            self.event(event, syslog.LOG_WARNING, key=key_id(self.der)[:16])

    def pause(self, seconds: float) -> None:
        if getppid() != self.parent:
            raise ParentGone()
        time.sleep(seconds)
        if getppid() != self.parent:
            raise ParentGone()

    def drop(self, why: str | None, context: bool = False) -> None:
        if self.card is not None:
            self.card.close()
            self.card = None
        if context and self.context is not None:
            scard.SCardReleaseContext(self.context)
            self.context = None
        if self.listening:
            self.listening = False
            if why:  # not at the end, which the result tells
                self.event("paused", syslog.LOG_INFO, reason=why)

    def back_off(self) -> None:
        self.retry_at = time.monotonic() + self.backoff
        self.backoff = min(self.backoff * 2, BACKOFF[1])

    def run(self) -> tuple[int, str, bytes | None]:
        try:
            while True:
                alarm(HEARTBEAT)
                if not device_present():
                    self.drop("absent", context=True)
                    self.away = True
                    self.pause(ABSENT_POLL)
                    continue
                if self.away:
                    self.away, self.backoff, self.retry_at = False, BACKOFF[0], 0.0
                wait = self.retry_at - time.monotonic()
                if wait > 0:
                    self.pause(min(wait, ABSENT_POLL))
                    continue
                try:
                    if self.card is None:
                        self.acquire()
                    elif self.capped:
                        self.card.status()
                        self.pause(ABSENT_POLL)
                    elif self.listen():
                        return OK, "verified", self.der
                except Refused:
                    self.drop(None)
                    self.back_off()
                except ContextLost:
                    self.drop("pcscd", context=True)
                    self.back_off()
                except Gone:
                    self.drop("removed")
                    self.back_off()
        finally:
            self.drop(None, context=True)

    def acquire(self) -> None:
        """Connect to the reader whose key is enrolled, or wait for one; NotFound(NO_KEY) if
        every tinyTouch reader holds another key or no certificate. A reader that does not
        answer, or answers outside what the firmware sends (as right after a resume), is tried
        again after a back-off; one another client holds is tried again, with one `paused`
        event (reason busy) for as long as it stays held."""
        if self.context is None:
            rc, context = scard.SCardEstablishContext(scard.SCARD_SCOPE_SYSTEM)
            if rc != scard.SCARD_S_SUCCESS:
                raise Refused(rc)
            self.context = context
        names = tinytouch_readers(self.context)
        mismatched, busy, failing = set(), False, False
        for name in names:
            try:
                card = Card(self.context, name, exclusive=True)
            except Retry:
                busy = True  # another client holds it (a wait, until its own wait ends)
                continue
            except (Refused, ContextLost):
                raise
            except Gone:
                failing = True  # not powered yet, or gone again
                continue
            try:
                with card.transaction():
                    card.select()
                    der = card.read_key()
            except ContextLost:
                card.close()
                raise
            except (Retry, Gone, Malformed):
                card.close()
                failing = True
                continue
            if der in self.keys:
                self.card, self.der, self.busy = card, der, False
                self.attempts, self.noted = Attempts(card, self.keys[der], self.note), set()
                return
            card.close()
            mismatched.add(name)
        if names and mismatched == set(names):
            raise NotFound(NO_KEY, "other_key")
        if busy and not self.busy:
            self.event("paused", syslog.LOG_INFO, reason="busy")
        self.busy = busy
        if failing:
            self.back_off()
        elif names:
            self.pause(READER_POLL)
        else:
            wait_for_readers(self.context, ABSENT_POLL)
            self.pause(0)

    def listen(self) -> bool:
        """One challenge, then the pause before the next; True for a verified touch that
        passes the gate."""
        try:
            outcome = self.attempts.next()
        except Malformed:
            outcome = BAD_SIGNATURE, "malformed"
        if self.attempts.refused:  # the card answers as it should: back-offs start again
            self.backoff = BACKOFF[0]
        if not self.listening:  # a new wait: after the first challenge, as in await_touch
            self.listening = True
            self.prompt.show(self.attempts.stale)
        if outcome is None:
            self.pause(POLL)
            return False
        code, reason = outcome
        if code == OK:
            refusal = self.gate()
            if refusal is None:
                return True
            self.event("refused", syslog.LOG_WARNING, reason=refusal, key=key_id(self.der)[:16])
            self.pause(POLL)
            return False
        self.bad += 1
        self.event("refused", syslog.LOG_ERR, reason=reason, key=key_id(self.der)[:16])
        if self.bad >= BAD_CAP:
            self.event("capped", syslog.LOG_ERR, bad=self.bad)
            self.capped, self.listening = True, False  # no paused or waiting events after this
            return False
        self.pause(BAD_PAUSE)
        return False


# Verification under PAM.

def service_label(service: str) -> str:
    if service in LABELS:
        return LABELS[service]
    return service if re.fullmatch(r"[A-Za-z0-9._-]{1,32}", service) else "this request"


def prompt_text(service: str, tty: bool, timeout: float) -> str:
    label = service_label(service)
    if tty:
        return PROMPT_ENTER.format(label=label)
    if timeout:
        return PROMPT_WAIT
    return PROMPT.format(label=label)


def result_priority(code: int) -> int:
    return syslog.LOG_NOTICE if code in (OK, PASSWORD, ABSENT, NO_KEY) else syslog.LOG_ERR


def verify(timeout: float, env: dict, fields: dict) -> int:
    """One PAM authentication; `fields` (service, user, tty, mode) go into every event."""
    start = time.monotonic()
    parent = getppid()
    service, tty_path = env.get("PAM_SERVICE", ""), env.get("PAM_TTY", "")

    prompt = None

    def finish(code: int, reason: str, key: str = "") -> int:
        if prompt:
            prompt.close(code, reason)
        log("result", result_priority(code), **fields, result=RESULTS[code], reason=reason,
            key=key[:16], ms=int((time.monotonic() - start) * 1000))
        return code

    if env.get("PAM_TYPE") != "auth":
        return finish(CONFIG, "pam_type")
    user = pam_user(env)
    if user is None:
        return finish(NO_KEY, "user")
    where = locality()
    if where != "local":  # with --timeout 0, a run ends only on 0, 3 or 4 (see Listener)
        return finish(PASSWORD if timeout else CONFIG, where)
    if not timeout:
        if not is_trusted(PAM_CONFDIR / FAILLOCK_SERVICE, 0o644):
            return finish(CONFIG, "faillock_file")
    tty = open_tty(tty_path, user) if tty_path and timeout else None
    prompt = Prompt(prompt_text(service, tty is not None, timeout), closing=tty is None,
                    shown=lambda: log("waiting", syslog.LOG_INFO, **fields, event="waiting",
                                      timeout=f"{timeout:g}"))
    try:
        # sudo without a terminal (sudo -n, a script) must not wait and take the next touch.
        if service == "sudo" and tty is None and timeout:
            return finish(PASSWORD, "no_tty")
        try:
            keys = load_keys(user.pw_name)
        except ConfigError:
            return finish(CONFIG, "key_file")
        if keys is None:
            return finish(NO_KEY, "not_enrolled")
        if not timeout:
            load_scard()
            try:
                code, reason, der = Listener({spki(k): k for k in keys}, prompt, fields,
                                             faillock_gate(user.pw_name)).run()
            except NotFound as missing:
                return finish(missing.code, missing.reason)
            return finish(code, reason, key_id(der))
        if not device_present():
            return finish(ABSENT, "sysfs")
        load_scard()
        context = open_context(start + READER_WAIT)
        if context is None:
            return finish(ABSENT, "pcscd")
        card = None
        try:
            enrolled = {spki(k): k for k in keys}
            try:
                card, der = find_card(context, enrolled, start + READER_WAIT)
            except NotFound as missing:
                return finish(missing.code, missing.reason)
            deadline = start + timeout if timeout else math.inf
            noted = set()

            def note(event: str) -> None:
                if event not in noted:
                    noted.add(event)
                    log(event, syslog.LOG_WARNING, **fields, event=event, key=key_id(der)[:16])

            with echo_off(tty):
                try:
                    code, reason = await_touch(card, enrolled[der],
                                               Waiter(tty, deadline, parent), prompt, note)
                except Malformed:
                    code, reason = BAD_SIGNATURE, "malformed"
                except Gone:
                    code, reason = ABSENT, "removed"
            return finish(code, reason, key_id(der))
        finally:
            if card is not None:
                card.close()
            scard.SCardReleaseContext(context)
    except Exception:
        prompt.close(INTERNAL, "internal")  # main logs it
        raise
    finally:
        if tty is not None:
            os.close(tty)


# Pairing (enrolment), run as root from the installed copy.

def say(text: str) -> None:
    print(text, flush=True)


def port_in_use(path: str) -> bool:
    """Whether another process holds the serial node open. Root passes TIOCEXCL, so the
    exclusive open that protects the CLI cannot be relied on here."""
    target = os.path.realpath(path)
    for fd_dir in PROC.glob("[0-9]*/fd"):
        if fd_dir.parent.name == str(os.getpid()):
            continue
        try:
            links = list(fd_dir.iterdir())
        except OSError:
            continue
        for link in links:
            try:
                if os.readlink(link) == target:
                    return True
            except OSError:
                continue
    return False


def serial_module():
    """tinytouch_serial, installed beside this file (python -I leaves its directory off the
    path; the directory and the file were checked to be root-owned before this runs). Root
    writes no bytecode cache beside it."""
    sys.dont_write_bytecode = True
    try:
        return importlib.import_module("tinytouch_serial")
    except ImportError:
        sys.path.insert(0, str(SELF.parent))
        return importlib.import_module("tinytouch_serial")


def device_problems() -> list[str]:
    """Why the attached device may not be paired: the `status --check` conditions, keys, and at
    least one enrolled finger (with none, the serial AUTH grants windows without a touch)."""
    if not is_trusted(SELF.parent / "tinytouch_serial.py", 0o644):
        return ["tinytouch_serial.py is not installed beside the verifier as a root-owned "
                "file of mode 644 (repeat the install lines in linux/README.md)"]
    try:
        ts = serial_module()
    except ImportError:
        return ["tinytouch_serial.py is not installed beside the verifier"]
    ports = ts.find_ports()
    if len(ports) != 1:
        return ["no tinyTouch serial port found" if not ports
                else "several tinyTouch units are attached; leave only one"]
    if port_in_use(ports[0]):
        return [f"{ports[0]} is in use by another program; close it and try again"]
    try:
        with ts.Port(ports[0]) as port:
            status = port.status()
    except OSError as exc:
        if exc.errno == errno.EBUSY:
            return [f"{ports[0]} is in use by another program; close it and try again"]
        return [f"cannot open {ports[0]}: {exc.strerror}"]
    except ts.DeviceError as exc:
        return [f"cannot read the device's status: {exc}"]
    problems = [f"{key}={status.get(key, '-')} (needs {want})"
                for key, want in DEVICE_CHECKS if status.get(key) != want]
    if not status.get("fingerprints", "0").isdecimal() or int(status["fingerprints"]) < 1:
        problems.append("no finger is enrolled (enroll one first: without one the device "
                        "grants access without a touch)")
    return problems


def enrolled_owners(der: bytes) -> set[str]:
    """Users whose key file already holds this key."""
    owners = set()
    for path in sorted(KEY_DIR.glob("*.pem")) if KEY_DIR.is_dir() else []:
        try:
            blocks = PEM_BLOCK.findall(path.read_bytes())
        except OSError:
            continue
        for block in blocks:
            try:
                if spki(serialization.load_pem_public_key(block)) == der:
                    owners.add(path.stem)
            except (ValueError, AttributeError):
                continue
    return owners


def make_dirs(path: Path, mode: int) -> None:
    missing = []
    while not path.exists():
        missing.append(path)
        path = path.parent
    for directory in reversed(missing):
        directory.mkdir()
        os.chmod(directory, mode)


def write_atomically(path: Path, data: bytes, mode: int) -> None:
    """Temp file in the same directory, fsync, rename over, fsync the directory."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        os.unlink(temp)
        raise
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def read_regular(path: Path) -> tuple[bytes, int]:
    """The bytes and permission bits of a regular file, read through one descriptor opened
    without following a symlink. FileNotFoundError if it does not exist; OSError if it is a
    symlink (ELOOP) or not a regular file."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        chunks = []
        while chunk := os.read(fd, 1 << 20):
            chunks.append(chunk)
        return b"".join(chunks), stat.S_IMODE(info.st_mode)
    finally:
        os.close(fd)


def failed(exc: OSError) -> str:
    return "a symbolic link" if exc.errno == errno.ELOOP else exc.strerror or str(exc)


def back_up(files: list[tuple[str, bytes, int]], under: str = "") -> Path:
    """Copies of `files` (name, bytes, permission bits; read_regular) in a new backup folder
    BACKUP_ROOT/<UTC timestamp>/ (root 0700), under `under` if given; the folder."""
    make_dirs(BACKUP_ROOT, 0o700)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for suffix in [""] + [f"-{n}" for n in range(1, 100)]:
        folder = BACKUP_ROOT / (stamp + suffix)
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            continue
        os.chmod(folder, 0o700)
        target = folder / under if under else folder
        if under:
            target.mkdir(mode=0o700)
        for name, data, mode in files:
            write_atomically(target / name, data, mode & 0o777)
        return folder
    raise OSError(errno.EEXIST, "no free backup folder")


def back_up_files(names: list[str]) -> int:
    """--back-up, run only as the installed copy: save the files root is about to replace (the
    installed verifier, a PAM file). A file that does not exist is noted and skipped."""
    if geteuid() != 0:
        say(f"error: backups go to {BACKUP_ROOT}; run it as root")
        return CONFIG
    if not is_trusted(SELF, 0o755):
        say("error: backups are made only by an installed, root-owned verifier, never from a "
            "checkout")
        return CONFIG
    present = []
    for path in map(Path, names):
        if not path.is_absolute():
            say(f"error: {path} is not an absolute path")
            return CONFIG
        try:
            data, mode = read_regular(path)
        except FileNotFoundError:
            say(f"{path} does not exist; nothing to save")
            continue
        except OSError as exc:
            say(f"error: cannot save {path}: {failed(exc)}")
            return CONFIG
        present.append((path, data, mode))
    if len({path.name for path, _, _ in present}) != len(present):
        say("error: two files have the same name; back them up separately")
        return CONFIG
    if present:
        try:
            folder = back_up([(path.name, data, mode) for path, data, mode in present])
        except OSError as exc:
            say(f"error: could not write the backup in {BACKUP_ROOT}: {failed(exc)}")
            return INTERNAL
        for path, _, _ in present:
            say(f"Saved {path} as {folder / path.name}")
    return OK


def enrol(name: str | None, timeout: float) -> int:
    if geteuid() != 0:
        say(f"error: pairing writes {KEY_DIR}; run it as root")
        return CONFIG
    if not name or not USER_NAME.fullmatch(name):
        say("error: --user needs a valid user name")
        return CONFIG
    try:
        pwd.getpwnam(name)
    except KeyError:
        say(f"error: there is no user {name}")
        return CONFIG
    if not is_trusted(SELF, 0o755):
        say(f"error: pairing runs only from the installed, root-owned verifier ({INSTALLED}), "
            "never from a checkout")
        return CONFIG
    problems = device_problems()
    if problems:
        say("error: the tinyTouch is not ready to pair:")
        for problem in problems:
            say(f"  {problem}")
        return CONFIG
    start = time.monotonic()
    load_scard()
    context = open_context(start + READER_WAIT)
    if context is None:
        say("error: pcscd does not answer")
        return ABSENT
    card = None
    try:
        names = []
        while not names and time.monotonic() < start + READER_WAIT:
            names = tinytouch_readers(context)
            if not names:
                wait_for_readers(context, READER_POLL)
        if len(names) != 1:
            say("error: " + ("no tinyTouch smart card found (is pcscd set up?)" if not names
                             else "several tinyTouch smart cards; leave only one attached"))
            return ABSENT
        card = Card(context, names[0])
        with card.transaction():
            card.select()
            der = card.read_key()
        if der is None:
            say("error: the card has no RSA-2048 key in slot 9A (run piv-create first)")
            return NO_KEY
        say(f"tinyTouch key: SHA256:{key_id(der)}")
        owners = enrolled_owners(der)
        if owners - {name}:
            say(f"error: this key is already paired with {', '.join(sorted(owners - {name}))}; "
                "one key belongs to one user")
            return CONFIG
        if name in owners:
            say(f"This tinyTouch is already paired with {name}; nothing changed.")
            return OK
        key = serialization.load_der_public_key(der)
        waiter = Waiter(None, start + timeout if timeout else math.inf, getppid())
        code, reason = await_touch(card, key, waiter, Prompt(PAIR_PROMPT.format(user=name)))
        if code != OK:
            say({"timeout": "error: no touch in time; nothing changed"}.get(
                reason, f"error: the touch did not verify ({reason}); nothing changed"))
            return code
        path = KEY_DIR / f"{name}.pem"
        try:
            make_dirs(KEY_DIR, 0o755)
            if path.exists():
                copy = back_up([(path.name, *read_regular(path))], "keys") / "keys" / path.name
                say(f"Backed up the previous key file to {copy}")
            write_atomically(path, key.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
                0o644)
        except OSError as exc:
            say(f"error: could not write {path}: {failed(exc)}; the previous key file, if any, "
                "is unchanged")
            return INTERNAL
        try:
            if not load_keys(name):
                raise ConfigError("unreadable")
        except ConfigError as exc:
            say(f"error: wrote {path}, but the verifier will not accept it: {exc}")
            return CONFIG
        log("paired", syslog.LOG_NOTICE, user=name, result="paired", key=key_id(der)[:16])
        say(f"Paired: wrote {path}")
        return OK
    except Malformed:
        say("error: the card gave an unexpected answer")
        return BAD_SIGNATURE
    except (Gone, Retry):
        say("error: the smart card went away or is busy; try again")
        return ABSENT
    finally:
        if card is not None:
            card.close()
        scard.SCardReleaseContext(context)


# Entry points.

class Usage(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # argparse would print to stderr and exit 2 ("absent")
        raise Usage(message)


def timeout_value(text: str) -> float:
    value = float(text)
    if not 0 <= value <= 3600 or math.isnan(value):
        raise ValueError(text)
    return value


def parser() -> Parser:
    top = Parser(prog=IDENT, add_help=False, allow_abbrev=False,  # as resident_argv reads it
                 description=__doc__.splitlines()[0])
    top.add_argument("--timeout", type=timeout_value, default=None,
                     help=f"seconds to wait for a touch (default {DEFAULT_TIMEOUT:g}; "
                          "0: until PAM goes away)")
    top.add_argument("--enrol", action="store_true",
                     help="as root: pair the attached tinyTouch with --user")
    top.add_argument("--user", help="the user to pair (with --enrol)")
    top.add_argument("--back-up", nargs="+", metavar="FILE",
                     help="as root: save copies of FILEs in a new backup folder")
    top.add_argument("--help", action="store_true", help="show this help")
    return top


def main(argv: list[str], env: dict, *, guarded: bool = False) -> int:
    """Run once; `guarded` adds the watchdog and parent-death signal (the installed program)."""
    fields = {"service": env.get("PAM_SERVICE", ""), "user": env.get("PAM_USER", ""),
              "tty": env.get("PAM_TTY", "")}
    try:
        try:
            args = parser().parse_args(argv)
        except Usage:
            log("result", syslog.LOG_ERR, result=RESULTS[CONFIG], reason="arguments")
            return CONFIG
        if args.help:
            print(parser().format_help(), end="", flush=True)
            return PASSWORD if "PAM_TYPE" in env else OK  # never a success under PAM
        if args.back_up:
            if "PAM_TYPE" in env:
                return CONFIG
            return back_up_files(args.back_up)
        if args.enrol:
            timeout = ENROL_TIMEOUT if args.timeout is None else args.timeout
            if guarded:
                guard(timeout + 55 if timeout else 0)  # the serial STATUS may take 20 s
            return enrol(args.user, timeout)
        timeout = DEFAULT_TIMEOUT if args.timeout is None else args.timeout
        fields["mode"] = "timed" if timeout else "resident"
        if guarded:
            guard(timeout, resident=not timeout)
        return verify(timeout, env, fields)
    except ParentGone:
        log("result", result_priority(PASSWORD), **fields, result=RESULTS[PASSWORD],
            reason="parent_gone")
        return PASSWORD
    except BaseException as exc:
        log("result", result_priority(INTERNAL), **fields, result=RESULTS[INTERNAL],
            error=type(exc).__name__)
        return INTERNAL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], ENV, guarded=True))
