"""A stand-in for the parts of pyscard's `smartcard.scard` the verifier uses, with a software
tinyTouch PIV card behind it.

The card follows firmware/tiny_touch_unified/main/piv.c: piv_handle_apdu_locked (CLA checks,
command chaining), handle_select, handle_get_data and respond_maybe_chunked (61xx), and
handle_general_authenticate with the user-presence window of piv_note_user_presence (a touch:
10 s, two operations, one per slot) or piv_note_configuration_presence (serial AUTH: 30 s, eight
operations, slots may repeat). Both slots hold an RSA-2048 key, as piv_init requires: 9A (`key`,
the one the certificate names) and 9D (`key_9d`).
"""

import datetime
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

PIV_AID = bytes.fromhex("a00000030800001000")
PIV_AID_VERSIONED = bytes.fromhex("a000000308000010000100")
FCI = bytes.fromhex("6111" "4f0600001000" "0100" "7907" "4f05a000000308")
GA_TEMPLATE = bytes.fromhex("7c820106" "8200" "81820100")  # then the 256-byte challenge
TOUCH_WINDOW = (10.0, 2)  # seconds, operations: piv.c piv_note_user_presence
AUTH_WINDOW = (30.0, 8)  # piv.c piv_note_configuration_presence

_keys: list = []


def make_key():
    """A fresh RSA-2048 key; generation is slow, so tests share a small pool."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def shared_key(index: int = 0):
    while len(_keys) <= index:
        _keys.append(make_key())
    return _keys[index]


def self_signed(key) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tinyTouch PIV Authentication")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


def spki_pem(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n <= 0xff:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xff])


def sw(word: int) -> bytes:
    return bytes([word >> 8, word & 0xff])


class Window:
    def __init__(self, seconds: float, operations: int, repeated: bool):
        self.until = time.monotonic() + seconds
        self.operations = operations
        self.repeated = repeated
        self.slots = 0


class FakeCard:
    def __init__(self, key=None, cert: bytes | None = None, key_9d=None):
        self.key = key or shared_key()
        self._key_9d = key_9d
        self.cert = self_signed(self.key) if cert is None else cert
        self.window: Window | None = None
        self.chain = b""
        self.chain_of = None  # (INS, P1, P2) of the chain being received
        self.pending = b""
        self.ga_count = 0
        # GA number -> "touch" | "auth" (that window opens just before it runs) or a hook(card)
        self.on_ga: dict = {}
        self.tamper = None  # f(reply data) -> data, for a signed GA reply
        self.select_failures = 0  # SELECTs answered 6A82 (as right after power-up, say)
        self.garbled_certs = 0  # certificate reads answered with an object that does not parse
        self.chunk_ga = False  # return a signed GA reply through 61xx, as a short-Le reader may
        self.endless_61 = False  # GET RESPONSE never finishes
        self.get_responses = 0
        self.blocks: list[bytes] = []  # every challenge block received
        self.signatures: list[bytes] = []
        self.results: list[int] = []  # status word of each GA
        self.ga_slots: list[int] = []  # P2 (0x9A or 0x9D) of each GA

    @property
    def key_9d(self):
        """The 9D key, made on first use (generation is slow)."""
        if self._key_9d is None:
            self._key_9d = shared_key(3)
        return self._key_9d

    # Presence, as touch_pin_hid.c handle_fingerprint_match and config_console.c authorize.
    def touch(self) -> None:
        self.window = Window(*TOUCH_WINDOW, False)

    def auth(self) -> None:
        self.window = Window(*AUTH_WINDOW, True)

    def process(self, apdu: bytes) -> bytes:
        """piv_handle_apdu_locked, for the short APDUs the verifier sends: SELECT, GET DATA,
        GET RESPONSE and GENERAL AUTHENTICATE, whose 10 87 parts are chained."""
        ins, p2 = apdu[1], apdu[3]
        if ins != 0xC0:
            self.pending = b""
        body = apdu[5:5 + apdu[4]]
        if tuple(apdu[1:4]) != self.chain_of:
            self.chain = b""  # a chain is dropped unless the next command continues it
        if apdu[0] == 0x10:
            self.chain, self.chain_of = self.chain + body, tuple(apdu[1:4])
            return sw(0x9000)
        data, self.chain, self.chain_of = self.chain + body, b"", None
        if ins == 0xA4:
            if self.select_failures > 0:
                self.select_failures -= 1
                return sw(0x6A82)
            return FCI + sw(0x9000) if data in (PIV_AID, PIV_AID_VERSIONED) else sw(0x6A82)
        if ins == 0xC0:
            return self.get_response(apdu[4] or 256)
        if ins == 0xCB:
            return self.get_data(data, apdu[-1] or 256)
        return self.general_authenticate(p2, data)

    def chunked(self, data: bytes, le: int) -> bytes:
        """respond_maybe_chunked."""
        if le >= len(data):
            return data + sw(0x9000)
        if (le + 12) % 64 == 0 and le > 1:
            le -= 1
        self.pending = data[le:]
        return data[:le] + sw(0x6100 | (len(self.pending) if len(self.pending) <= 255 else 0))

    def get_response(self, le: int) -> bytes:
        """handle_get_response."""
        self.get_responses += 1
        if self.endless_61:
            return b"\x00" * 16 + sw(0x6110)
        if not self.pending:
            return sw(0x6A86)
        take = min(len(self.pending), le)
        if (take + 12) % 64 == 0 and take > 1:
            take -= 1
        out, self.pending = self.pending[:take], self.pending[take:]
        if not self.pending:
            return out + sw(0x9000)
        return out + sw(0x6100 | (len(self.pending) if len(self.pending) <= 255 else 0))

    def get_data(self, data, le) -> bytes:
        """handle_get_data, the 9A certificate object only."""
        if data != bytes.fromhex("5c035fc105") or not self.cert:
            return sw(0x6A88)
        if self.garbled_certs > 0:
            self.garbled_certs -= 1
            return bytes.fromhex("530a" "7003300100" "710100" "fe00") + sw(0x9000)  # DER: no
        inner = b"\x70" + ber_len(len(self.cert)) + self.cert + b"\x71\x01\x00\xfe\x00"
        return self.chunked(b"\x53" + ber_len(len(inner)) + inner, le)

    def general_authenticate(self, p2: int, data: bytes) -> bytes:
        self.ga_count += 1
        event = self.on_ga.get(self.ga_count)
        if callable(event):
            event(self)
        elif event == "touch":
            self.touch()
        elif event == "auth":
            self.auth()
        reply = self._general_authenticate(p2, data)
        self.ga_slots.append(p2)
        self.results.append(int.from_bytes(reply[-2:], "big"))
        return reply

    def _general_authenticate(self, p2: int, data: bytes) -> bytes:
        """handle_general_authenticate on the verifier's 7C{82 00, 81 <256 bytes>}. The accounting
        is piv.c's: a slot already used is refused only without repeats, and the window closes
        when no operation is left or, without repeats, when both slots are used. Not modeled:
        the firmware spends the window before it checks the challenge's length; this card
        answers 6A80 to anything but a full-size challenge and spends nothing."""
        if data[:10] != GA_TEMPLATE or len(data) != 266:
            return sw(0x6A80)
        challenge = data[10:]
        self.blocks.append(challenge)
        w = self.window
        valid = w is not None and time.monotonic() < w.until
        slot = 0x02 if p2 == 0x9D else 0x01
        if not valid or w.operations == 0 or (not w.repeated and w.slots & slot):
            if not valid:
                self.window = None
            return sw(0x6982)
        w.slots |= slot
        w.operations -= 1
        if w.operations == 0 or (not w.repeated and w.slots == 0x03):
            self.window = None
        k = (self.key_9d if p2 == 0x9D else self.key).private_numbers()
        c = int.from_bytes(challenge, "big")
        m1, m2 = pow(c, k.dmp1, k.p), pow(c, k.dmq1, k.q)  # the CRT form of c^d mod n
        signature = (m2 + k.iqmp * (m1 - m2) % k.p * k.q).to_bytes(256, "big")
        self.signatures.append(signature)
        reply = b"\x7c\x82\x01\x04\x82\x82\x01\x00" + signature
        if self.tamper:
            reply = self.tamper(reply)
        if self.chunk_ga:
            return self.chunked(reply, 256)
        return reply + sw(0x9000)


class Handle:
    """An open connection, the verifier's or another client's; `error` is what every call on it
    gets once its reader went away or pcscd restarted, and it then holds the reader no more."""

    def __init__(self, reader: str, share: int, ours: bool):
        self.reader, self.share, self.ours, self.error = reader, share, ours, None


class FakeScard:
    """Module-shaped: the verifier calls these as scard.SCardX(...). It answers as pcsc-lite's
    client library and pcscd do (winscard_clnt.c, winscard.c, readerfactory.c,
    winscard_msg.c):

    - an exclusive handle refuses every other connection, and an exclusive connection is refused
      while any other handle is open (SCARD_E_SHARING_VIOLATION, at once);
    - another client's transaction (hold_transaction) makes SCardConnect and
      SCardBeginTransaction wait until it ends: the client library polls and never returns a
      sharing violation from SCardBeginTransaction;
    - after pcscd restarts (restart), every call on an old context or handle fails as the
      closed socket does: SCARD_E_NO_SERVICE when the write fails (the usual case for an idle
      client), else SCARD_F_COMM_ERROR;
      SCARD_E_INVALID_HANDLE is only for a context or handle the client never had or released;
    - a handle whose reader went away (unplug) gets SCARD_E_INVALID_VALUE, as pcscd finds no
      reader for it; plug brings a reader back, under a new name if given, and the card with
      no window, chain or pending reply (the firmware clears them whenever it re-enumerates,
      which it also does on every wake from suspend);
    - pcscd refusing a client (its polkit check) closes the socket: SCardEstablishContext fails
      (refuse_contexts); a refused connection is SCARD_W_SECURITY_VIOLATION (refuse_connects).
    """

    SCARD_S_SUCCESS = 0
    SCARD_SCOPE_SYSTEM = 2
    SCARD_SHARE_EXCLUSIVE = 1
    SCARD_SHARE_SHARED = 2
    SCARD_PROTOCOL_T0 = 1
    SCARD_PROTOCOL_T1 = 2
    SCARD_LEAVE_CARD = 0
    SCARD_STATE_UNAWARE = 0
    SCARD_E_INVALID_HANDLE = 0x80100003
    SCARD_E_UNKNOWN_READER = 0x80100009
    SCARD_E_TIMEOUT = 0x8010000A
    SCARD_E_SHARING_VIOLATION = 0x8010000B
    SCARD_E_INVALID_VALUE = 0x80100011
    SCARD_F_COMM_ERROR = 0x80100013
    SCARD_E_NO_SERVICE = 0x8010001D
    SCARD_E_SERVICE_STOPPED = 0x8010001E
    SCARD_E_NO_READERS_AVAILABLE = 0x8010002E
    SCARD_W_UNRESPONSIVE_CARD = 0x80100066
    SCARD_W_RESET_CARD = 0x80100068
    SCARD_W_REMOVED_CARD = 0x80100069
    SCARD_W_SECURITY_VIOLATION = 0x8010006A

    def __init__(self, cards: dict[str, FakeCard] | None = None):
        self.cards = {"tinyTouch 00 00": FakeCard()} if cards is None else cards
        self.lock = threading.Lock()
        self.hidden_polls = 0  # status-change waits before the reader shows (just plugged in)
        self.reset_at: set[int] = set()  # transmit numbers answered with SCARD_W_RESET_CARD
        self.locked_until = 0.0  # another client's transaction holds the card until then
        self.removed_at: int | None = None  # transmit number from which the card is gone
        self.raise_at: int | None = None  # transmit number that raises (an internal error)
        self.hang_at: int | None = None  # transmit number that never returns
        self.failing_challenges_until = 0.0  # GENERAL AUTHENTICATEs fail (card error) until
        self.transmits = 0
        self.calls: list[str] = []
        self.handles: dict[int, Handle] = {}  # every open handle, other clients' included
        self.connects: list[tuple[str, int]] = []  # (reader, share) of every connection made
        self.in_transaction: set[int] = set()
        self.outside_transaction = 0  # APDUs sent outside a transaction (must stay 0)
        self.reconnects = 0
        self.contexts = 0
        self.released = 0
        self.live: set[int] = set()  # contexts pcscd knows
        self.establish_times: list[float] = []
        self.refuse_contexts = 0  # establishments refused (pcscd's polkit check)
        self.refuse_connects = 0  # connections refused (SCARD_W_SECURITY_VIOLATION)
        self.connect_times: list[float] = []
        self.next_handle = 100
        self.next_context = 0
        self.dead_contexts: set[int] = set()  # contexts lost to a restart
        self.dead_error = self.SCARD_E_NO_SERVICE

    @property
    def card(self) -> FakeCard:
        return next(iter(self.cards.values()))

    @property
    def shares(self) -> dict[int, int]:
        """The share mode of every handle that still holds its reader."""
        return {h: x.share for h, x in self.handles.items() if x.error is None}

    def open(self, reader: str, share: int, ours: bool = True) -> int:
        self.next_handle += 1
        self.handles[self.next_handle] = Handle(reader, share, ours)
        return self.next_handle

    # What another client or the system does.
    def hold(self, reader: str, share: int) -> int:
        """Another client connects to `reader` (a sudo waiting, say)."""
        return self.open(reader, share, ours=False)

    def let_go(self, handle: int) -> None:
        self.handles.pop(handle, None)

    def hold_transaction(self, seconds: float) -> None:
        """Another client runs a transaction for `seconds`."""
        self.locked_until = time.monotonic() + seconds

    def wait_for_lock(self) -> None:
        while time.monotonic() < self.locked_until:
            time.sleep(0.01)

    def restart(self, error: int | None = None) -> None:
        """pcscd restarts: every context and handle it knew is gone, and the client library's
        calls on them fail as the closed socket does."""
        self.dead_error = error or self.SCARD_E_NO_SERVICE
        self.dead_contexts |= self.live
        self.live.clear()
        for x in self.handles.values():
            if x.ours:
                x.error = self.dead_error

    def context_error(self, context):
        """The error a call on `context` gets, or None."""
        if context in self.dead_contexts:
            return self.dead_error
        if context not in self.live:
            return self.SCARD_E_INVALID_HANDLE
        return None

    def unplug(self) -> FakeCard:
        """The reader goes away; its card is returned for plug."""
        name = next(iter(self.cards))
        card = self.cards.pop(name)
        for x in self.handles.values():
            if x.reader == name and x.error is None:
                x.error = self.SCARD_E_INVALID_VALUE
        return card

    def plug(self, card: FakeCard, name: str = "tinyTouch 01 00") -> None:
        card.window, card.chain, card.chain_of, card.pending = None, b"", None, b""
        self.cards[name] = card

    def handle_error(self, handle):
        """The error a call on `handle` gets, or None."""
        x = self.handles.get(handle)
        if x is None or not x.ours:
            return self.SCARD_E_INVALID_HANDLE
        return x.error or (None if x.reader in self.cards else self.SCARD_E_INVALID_VALUE)

    def SCardEstablishContext(self, scope):
        self.calls.append("establish")
        self.establish_times.append(time.monotonic())
        if self.refuse_contexts > 0:
            self.refuse_contexts -= 1
            return self.SCARD_F_COMM_ERROR, 0
        self.contexts += 1
        self.next_context += 1
        self.live.add(self.next_context)
        return self.SCARD_S_SUCCESS, self.next_context

    def SCardReleaseContext(self, context):
        self.calls.append("release")
        self.released += 1
        error = self.context_error(context)
        self.live.discard(context)  # the client library forgets it either way
        self.dead_contexts.discard(context)
        return error or self.SCARD_S_SUCCESS

    def SCardListReaders(self, context, groups):
        self.calls.append("list")
        if self.context_error(context):
            return self.context_error(context), []
        if self.hidden_polls > 0 or not self.cards:
            return self.SCARD_E_NO_READERS_AVAILABLE, []
        return self.SCARD_S_SUCCESS, ["Other Reader 00 00"] + list(self.cards)

    def SCardGetStatusChange(self, context, timeout, states):
        self.calls.append("status_change")
        time.sleep(min(timeout, 20) / 1000)
        if self.hidden_polls > 0:
            self.hidden_polls -= 1
        return self.SCARD_E_TIMEOUT, [(name, state, []) for name, state in states]

    def SCardConnect(self, context, reader, share, protocols):
        self.calls.append("connect")
        self.connect_times.append(time.monotonic())
        if self.context_error(context):
            return self.context_error(context), 0, 0
        if reader not in self.cards:
            return self.SCARD_E_UNKNOWN_READER, 0, 0
        assert share in (self.SCARD_SHARE_SHARED, self.SCARD_SHARE_EXCLUSIVE)
        if self.refuse_connects > 0:
            self.refuse_connects -= 1
            return self.SCARD_W_SECURITY_VIOLATION, 0, 0
        others = [x.share for x in self.handles.values() if x.reader == reader and x.error is None]
        if self.SCARD_SHARE_EXCLUSIVE in others:
            return self.SCARD_E_SHARING_VIOLATION, 0, 0
        self.wait_for_lock()  # pcscd waits for another client's transaction to end
        if others and share == self.SCARD_SHARE_EXCLUSIVE:
            return self.SCARD_E_SHARING_VIOLATION, 0, 0
        self.connects.append((reader, share))
        return self.SCARD_S_SUCCESS, self.open(reader, share), self.SCARD_PROTOCOL_T1

    def SCardReconnect(self, handle, share, protocols, initialization):
        self.calls.append("reconnect")
        self.reconnects += 1
        assert initialization == self.SCARD_LEAVE_CARD
        return self.SCARD_S_SUCCESS, self.SCARD_PROTOCOL_T1

    def SCardStatus(self, handle):
        self.calls.append("status")
        error = self.handle_error(handle)
        if error:
            return error, "", 0, 0, []
        return self.SCARD_S_SUCCESS, self.handles[handle].reader, 0x34, self.SCARD_PROTOCOL_T1, []

    def SCardDisconnect(self, handle, disposition):
        self.calls.append("disconnect")
        error = self.handle_error(handle)
        self.handles.pop(handle, None)
        self.in_transaction.discard(handle)
        return error or self.SCARD_S_SUCCESS

    def SCardBeginTransaction(self, handle):
        self.calls.append("begin")
        if self.handle_error(handle):
            return self.handle_error(handle)
        self.wait_for_lock()  # the client library polls until the other transaction ends
        self.in_transaction.add(handle)
        return self.SCARD_S_SUCCESS

    def SCardEndTransaction(self, handle, disposition):
        self.calls.append("end")
        assert disposition == self.SCARD_LEAVE_CARD
        self.in_transaction.discard(handle)
        return self.handle_error(handle) or self.SCARD_S_SUCCESS

    def SCardTransmit(self, handle, protocol, apdu):
        self.transmits += 1
        number = self.transmits
        if handle not in self.in_transaction:
            self.outside_transaction += 1
        if number == self.raise_at:
            raise RuntimeError("injected failure")
        if number == self.hang_at:
            while True:
                time.sleep(60)
        if number in self.reset_at:
            return self.SCARD_W_RESET_CARD, []
        if self.removed_at is not None and number >= self.removed_at:
            return self.SCARD_W_REMOVED_CARD, []
        if self.handle_error(handle):
            return self.handle_error(handle), []
        if apdu[1] == 0x87 and time.monotonic() < self.failing_challenges_until:
            return self.SCARD_W_UNRESPONSIVE_CARD, []
        with self.lock:
            card = self.cards[self.handles[handle].reader]
            return self.SCARD_S_SUCCESS, list(card.process(bytes(apdu)))
