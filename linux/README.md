# tinyTouch on Linux

An unofficial Linux port, maintained in a fork; upstream tinyTouch does not support it. Host
support is in progress. Everything under `linux/` needs Python 3.10 or newer (its `X | None`
annotations are evaluated at runtime); `tinytouch_update.py` (and `tinytouch.py update`) also
needs `python-cryptography`.

## Device access

`udev/70-tinytouch.rules` gives the logged-in user the device's serial port and keeps
ModemManager off it. `udev/93-tinytouch-power.rules` keeps the device out of USB autosuspend:
the firmware reconnects over USB whenever the device wakes from suspend, dropping the smart card
and the serial port for about a second, and the `ccid` package's own rule would otherwise
re-enable autosuspend for it.

    sudo install -m 0644 linux/udev/70-tinytouch.rules linux/udev/93-tinytouch-power.rules /etc/udev/rules.d/
    sudo udevadm control --reload

then replug the tinyTouch. To remove the rule:

    sudo rm /etc/udev/rules.d/70-tinytouch.rules /etc/udev/rules.d/93-tinytouch-power.rules && sudo udevadm control --reload

## Updating the firmware

    python3 linux/tinytouch_update.py 0.1.34 --check   # download, verify, read status; writes nothing
    python3 linux/tinytouch_update.py 0.1.34           # upload, then replug the tinyTouch

The tool downloads the stock release, checks it against the release manifest and checks its
signature against upstream's release key before sending anything. The device writes the image to
its spare slot, checks the hash and signature again, and switches only when both pass. The device
goes back to the old firmware only if the new image fails before it finishes starting; firmware
that starts but then misbehaves stays. Settings, fingerprints and keys are kept. A unit with
fingerprints enrolled asks for a touch first.

The tool refuses a release older than the device's firmware unless given `--allow-downgrade`.

## Smart card (pcscd)

The PC talks to the device's PIV smart card through `pcscd` and the `ccid` driver (packages
`ccid opensc pcsc-tools python-pyscard`). The stock driver does not list the tinyTouch's USB ID,
so `pcsc/make-driver-bundle.py` writes a driver directory with it added, and a `pcscd` drop-in
points there; nothing under `/usr` is changed.

    sudo systemctl enable --now pcscd.socket
    sudo python3 linux/pcsc/make-driver-bundle.py /etc/tinytouch/pcsc-drivers
    sudo install -D -m 0644 linux/pcsc/pcscd-tinytouch.conf /etc/systemd/system/pcscd.service.d/tinytouch.conf
    sudo systemctl daemon-reload
    sudo systemctl restart pcscd.service

Re-run the `python3` line after a `ccid` upgrade, then restart `pcscd.service` again.
`pcsc_scan -r` then lists the reader and `pkcs15-tool --list-certificates` shows the two
certificates. While the drop-in is in place `pcscd` reads drivers only from that directory, so
a reader whose driver is another package would stop working; none is handled yet. To undo:
remove the drop-in and `/etc/tinytouch/pcsc-drivers`, run `daemon-reload` and restart
`pcscd.service`; disable `pcscd.socket` only if it was enabled for this.

## Setting up the device

`tinytouch.py` sets up and inspects the tinyTouch over its serial port. Each command opens the
port, does its job and closes it; close any other program using the port first.

    python3 linux/tinytouch.py status            # state; --json for every field
    python3 linux/tinytouch.py status --check    # fails unless set up as Linux needs
    python3 linux/tinytouch.py fingers           # enrolled fingers and free slots
    python3 linux/tinytouch.py enroll            # enroll the first free finger
    python3 linux/tinytouch.py delete 2          # delete finger 2
    python3 linux/tinytouch.py piv-create        # create the smart-card keys, once
    python3 linux/tinytouch.py config            # all settings; `config NAME [VALUE]`
    python3 linux/tinytouch.py logs              # recent device log
    python3 linux/tinytouch.py update 0.1.34     # same as tinytouch_update.py

`--port /dev/ttyACMn` picks the device when several are attached; the tools refuse a node that is
not an attached tinyTouch. Commands that change something ask for a touch on the sensor first.

After any command that asked for a touch, the device stays authorised for about two minutes.
During that time any program running as you can change the device without a touch.

`piv_touch` and the device mode cannot be set with this tool; both are already right on a stock
unit (`status --check` shows them).

Recommended order on a new device:

1. `status --check` passes, or shows what to change (`config piv_auto_type off` for example).
2. `enroll` twice, with two different fingers. Follow the prompts: four views of the finger,
   each touched twice. Until the first finger is enrolled the device approves changes without
   a touch.
3. `piv-create`, once two fingers are enrolled.

What cannot be undone:

- `piv-create` runs once. New keys need a factory reset, which also erases the fingers and
  settings; this tool does not offer one. It asks you to type `create` first.
- `enroll --replace` deletes the finger's old views before capturing new ones, and `delete`
  removes a finger. Both ask you to type a word first, and refuse to remove the last enrolled
  finger unless given `--force`: with no finger enrolled, the device approves changes without
  a touch.

An enrollment that is interrupted (Ctrl-C, timeout, unplug) is rolled back by the device; the
other fingers are not changed.

## Fingerprint for sudo

With this set up, `sudo` asks for a touch on the tinyTouch before it asks for your password. The
check is done by `tinytouch_piv.py`, run by PAM's stock `pam_exec` module: it sends the device's
smart card a fresh random challenge, which the card signs with its 9A key only in the few
seconds after an enrolled finger touched the sensor, and checks the signature against the public
key paired with your user. The password always works too. Needs `python-pyscard` and
`python-cryptography`, and the smart-card setup above.

### Install

Root runs the verifier, so it is installed as a root-owned copy outside this checkout; it never
runs from the checkout as root. The first time:

    sudo install -d -m 0755 /usr/local/lib/tinytouch /usr/local/lib/tinytouch/pam.d /etc/tinytouch /etc/tinytouch/keys
    sudo install -m 0755 linux/tinytouch_piv.py /usr/local/lib/tinytouch/tinytouch-verify
    sudo install -m 0644 linux/tinytouch_serial.py /usr/local/lib/tinytouch/
    sudo install -m 0644 linux/pam.d/tinytouch-faillock linux/pam.d/other /usr/local/lib/tinytouch/pam.d/

`pam.d/` is the verifier's own PAM directory, used only by the lock screen (below). To update
the installed copy after updating the checkout, install the new verifier beside the old one,
let it save the installed files in a backup folder (Backups, below), then move it into place,
which `sudo` running meanwhile sees as one file or the other, never half of one. Each line runs
only if the one before it worked:

    sudo install -m 0755 linux/tinytouch_piv.py /usr/local/lib/tinytouch/tinytouch-verify.new && \
    sudo /usr/local/lib/tinytouch/tinytouch-verify.new --back-up /usr/local/lib/tinytouch/tinytouch-verify /usr/local/lib/tinytouch/tinytouch_serial.py /usr/local/lib/tinytouch/pam.d/tinytouch-faillock /usr/local/lib/tinytouch/pam.d/other && \
    sudo mv /usr/local/lib/tinytouch/tinytouch-verify.new /usr/local/lib/tinytouch/tinytouch-verify && \
    sudo install -d -m 0755 /usr/local/lib/tinytouch/pam.d && \
    sudo install -m 0644 linux/tinytouch_serial.py /usr/local/lib/tinytouch/ && \
    sudo install -m 0644 linux/pam.d/tinytouch-faillock linux/pam.d/other /usr/local/lib/tinytouch/pam.d/

To go back, put the saved verifier from the backup folder that `--back-up` printed in place the
same way, through a `.new` copy and `mv` (copied over the installed one, a `sudo` started
meanwhile could run half a file), and check it with `cmp` against its saved copy:

    sudo install -m 0755 <backup folder>/tinytouch-verify /usr/local/lib/tinytouch/tinytouch-verify.new && \
    sudo mv /usr/local/lib/tinytouch/tinytouch-verify.new /usr/local/lib/tinytouch/tinytouch-verify && \
    sudo cmp <backup folder>/tinytouch-verify /usr/local/lib/tinytouch/tinytouch-verify

The other saved files go back with `sudo install -m 0644`, each checked with `cmp` too.

### Pair

Pairing records the device's public key as yours in `/etc/tinytouch/keys/USER.pem`:

    python3 linux/tinytouch.py pair --user "$USER"

Run it as yourself: it calls `sudo` itself to start the installed copy
(`sudo /usr/local/lib/tinytouch/tinytouch-verify --enrol --user NAME`, which can also be run
directly), and refuses to run as root, so no code from the checkout runs as root. Pairing refuses unless `status --check` passes, the device has keys and at least one finger
is enrolled, and the serial port is free. It shows the key's SHA-256 fingerprint and asks for one
touch, checked exactly as `sudo` will check it. A key already paired with another user is
refused. An earlier key file for the same user is replaced, and its copy kept in a new backup
folder (below), under `keys/`. After a factory reset the device has new keys: pair again.

To try it without touching PAM (exit status 0 means verified):

    sudo env PAM_TYPE=auth PAM_USER="$USER" PAM_SERVICE=tinytouch-test /usr/local/lib/tinytouch/tinytouch-verify --timeout 10; echo $status

(`$?` instead of `$status` in bash.)

### Backups

A file this setup replaces is first copied into a new backup folder,
`/var/lib/tinytouch/backup/<UTC time>/`, readable by root only, and kept until you delete it.
The installed verifier makes it: `sudo /usr/local/lib/tinytouch/tinytouch-verify --back-up FILE...`
saves each file there with its mode, and prints where each copy went.

### The sudo PAM file

The lines tinyTouch adds to a PAM file are kept in `linux/pam/`, one file per service.

On Arch, `/etc/pam.d/sudo` belongs to the `sudo` package as a backup file: an upgrade then
leaves its new version beside it as `sudo.pacnew`, and `pacman -Qkk sudo` reports it modified.
Before changing it, open a root shell in another terminal (`sudo -i`) and keep it open until
`sudo` has been tried in a new terminal. Save the current file in a backup folder:

    sudo /usr/local/lib/tinytouch/tinytouch-verify --back-up /etc/pam.d/sudo

Then, from the checkout's root, add the lines of `linux/pam/sudo` after the file's first line,
`#%PAM-1.0`. The command stops if `linux/pam/sudo` is not there to read (another directory) and
does nothing if the file already runs the verifier; `grep` then shows the lines in place:

    sudo sh -c 'set -e; test -r linux/pam/sudo; grep -q tinytouch-verify /etc/pam.d/sudo || sed -i "1r linux/pam/sudo" /etc/pam.d/sudo'
    grep -Fxf linux/pam/sudo /etc/pam.d/sudo

These two lines:

    auth		requisite	pam_faillock.so preauth
    auth		sufficient	pam_exec.so quiet quiet_log stdout seteuid /usr/local/lib/tinytouch/tinytouch-verify --timeout 10

`requisite pam_faillock.so preauth` makes a locked-out user (as many wrong passwords in a row as
faillock's `deny`, in `/etc/security/faillock.conf`) fail before the touch is offered.
`sufficient pam_exec.so` lets a verified touch complete the authentication; any other outcome
goes on to the password. `quiet_log` keeps `pam_exec` from logging each fallback to the password
as an error. `--timeout` is the touch wait in seconds: the one place it is set.

### What happens

- With the device plugged in and paired, `sudo` shows
  `Touch tinyTouch to approve sudo, or press Enter for password.` A touch with an enrolled finger
  approves the command. Enter goes straight to the password prompt. When the wait set by
  `--timeout` on the PAM line ends without either, the password prompt appears. Ctrl-C takes
  effect only once the touch wait has ended:
  `pam_exec` runs the verifier detached from the terminal, and sudo acts on the interrupt after
  PAM returns. Press Enter to skip the wait. Anything typed while the touch line is shown is not
  echoed and is discarded: a password typed there must be typed again at the password prompt.
- Device unplugged, or not paired with you: the password prompt appears at once.
- A touch made before the prompt appeared is not used: the prompt then begins
  `An earlier touch was ignored.` Touch again. One touch approves one request.
- After a wrong password, `sudo` runs the stack again, so the touch is offered again for another
  wait.
- A touch starts sudo's timestamp exactly as a password does: later `sudo` commands in the same
  terminal don't ask again for a while.
- During a faillock lockout `sudo` refuses silently, before the touch line, until the lockout
  ends. A timeout or Enter never counts as a failed attempt, and a touch does not reset the
  count of wrong passwords.
- `sudo` in an SSH session, and `sudo` with no terminal (`sudo -n`, scripts, background jobs),
  never offer the touch: they go straight to the password, or fail. The verifier asks
  systemd-logind whether its login session is remote (`sd_session_is_remote`); if that cannot be
  answered, it counts as remote. The check is best-effort: a command that runs outside any login
  session counts as local, and that includes every pane of tmux (even a tmux started over SSH)
  and anything started with `systemd-run --user`.
- If the verifier fails in any way, its watchdog kills it 5 seconds after its wait ends at the
  latest, or it exits when `sudo` is interrupted; either way the password prompt (or nothing,
  after Ctrl-C) follows.

Each run's events go to the system journal (see Events, for trays):
`journalctl -t tinytouch-verify`.

### Undo

From the root shell, put the saved file back from its backup folder:

    cp <backup folder>/sudo /etc/pam.d/sudo

and check that it is the packaged file again: the two hashes match, `cmp` prints nothing, and
`pacman -Qkk sudo` (as root) no longer mentions `/etc/pam.d/sudo`:

    md5sum /etc/pam.d/sudo
    sed -n '/%BACKUP%/,$p' /var/lib/pacman/local/sudo-*/files | grep pam.d/sudo
    cmp /etc/pam.d/sudo <backup folder>/sudo
    pacman -Qkk sudo

To remove everything, first undo each PAM file (sudo's here, polkit's and the lock screen's
below), then `rm -r /usr/local/lib/tinytouch /etc/tinytouch /var/lib/tinytouch` (this also
deletes the backups, including the saved `sudo` file, and the smart-card driver
directory `/etc/tinytouch/pcsc-drivers`: undo the `pcscd` drop-in first, as in Smart card
above, or keep that directory).

If `sudo` stops working and no root shell is open: `run0` (systemd's own elevation, which goes
through polkit's PAM file rather than sudo's) gives a root shell, as does logging in as root on
a text console (Ctrl-Alt-F3) if root has a password.

### Limits

- This is our own code in the authentication path. It is small, single-file and fails toward
  the password, but it has not had an outside review.
- The fingerprint sensor has no liveness detection, and its false-match rate is not published.
- Wrong fingers are not counted or rate-limited by the host, which cannot see them; the device
  only waits its `touch_cooldown_ms` (800 ms by default) between attempts.
- A factory reset makes new keys (the touch then stops working until you pair again) and turns
  `piv_auto_type` back on (`status --check` reports it).
- A `tinytouch.py` command that asks for a touch also lets the card sign for 30 seconds without
  a new one (up to eight signatures, from either key). The verifier tells that window from a
  touch's: after a signature it asks for a second one with the same key, which a touch's window
  refuses and this one gives while it has signatures left, and then one with the card's other
  key, which a touch's window gives and this one, once used up, refuses. A signature from such a
  window is rejected however many it has left, and one given before the touch line appeared is
  discarded, so `sudo` is approved only by a touch made after its prompt. What remains: any
  program running as you with access to the device can run such a command and spend those
  windows, but cannot get a `sudo` approved without that touch. With no finger enrolled, the
  command needs no touch at all.
- If the verifier ever hangs and its watchdog kills it, the terminal may be left not
  showing what you type; `stty sane` (typed blind) or `reset` fixes it.
- Two prompts waiting at once (two terminals, or `sudo` and a polkit dialog) race for one touch:
  whichever asks first after the touch gets it. The lock screen is the exception: while it
  listens, it holds the card alone.

## Fingerprint for polkit

polkit asks for authentication in a dialog, through its PAM service `polkit-1`: `pkexec`,
`run0`, System Settings, Discover and every other KDE administration dialog. With the lines of
`linux/pam/polkit-1` in that service, the dialog offers the touch too. Needs the sudo setup above
(the installed verifier and pairing).

### Install

Keep a root shell open (`sudo -i`) until a polkit dialog has been tried: `run0` goes through
polkit too, so it is no way back if this goes wrong. polkit's own file is
`/usr/lib/pam.d/polkit-1`; a file of the same name in `/etc/pam.d` takes its place, and a stock
system has none. From the checkout's root, write it as polkit's file with the lines of
`linux/pam/polkit-1` after its first line. The command does nothing if `/etc/pam.d/polkit-1`
exists, and installs nothing unless `linux/pam/polkit-1` could be read and its lines went in:

    sudo sh -c 'set -e; test -r linux/pam/polkit-1; test ! -e /etc/pam.d/polkit-1; t=$(mktemp); trap "rm -f $t" EXIT; sed "1r linux/pam/polkit-1" /usr/lib/pam.d/polkit-1 > "$t"; grep -q tinytouch-verify "$t"; install -m 0644 "$t" /etc/pam.d/polkit-1'
    diff /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1

`diff` shows the two added lines:

    auth       requisite    pam_faillock.so preauth
    auth       sufficient   pam_exec.so quiet quiet_log stdout /usr/local/lib/tinytouch/tinytouch-verify --timeout 10

They work as in sudo's file. There is no `seteuid`: polkit's helper runs PAM as root.

### What happens

- With the device plugged in and paired, the dialog's message reads
  `Touch tinyTouch or enter password to continue.`, and the password field is
  ready. A touch approves the action and the dialog closes. When the wait set by the line's
  `--timeout` ends without a touch, the message becomes `Touch timed out. Enter password.`
  and the password works; if the touch fails some other way (the device unplugged during the
  wait, a signature that does not check out), it becomes
  `Touch failed. Enter password.` The dialog shows one message at a time.
- Device unplugged, or not paired with you: the usual password dialog, at once.
- There is no Enter to skip the wait (polkit gives the verifier no terminal). A password typed
  during the wait is kept and checked when the wait ends. Enter on an empty password field
  during the wait counts as one wrong password, toward faillock too.
- A touch made before the message appeared is not used: the message then begins
  `An earlier touch was ignored.` Touch again.
- Cancel closes the dialog, but its wait runs on to its end and grants nothing. Cancel counts as
  one failed attempt toward faillock, as it does without tinyTouch. Each failed try (the dialog
  allows three) starts a new wait. A dialog opened again, or a user switched in the dialog,
  before an earlier wait ended may lose its first touch to that wait: touch again.
- During a faillock lockout the dialog refuses the touch and the password alike until the
  lockout ends.
- polkit cannot tell where a request comes from, so `pkexec` or `run0` typed in an SSH session
  waits for a touch at the desk too. The remote-session skip is a convenience, not a security
  boundary: anyone with a shell as you can route a request to the desk, so polkit over SSH can
  be approved by a touch.

### Undo

    sudo rm /etc/pam.d/polkit-1

polkit then reads its own file again; `pacman -Qkk polkit` (as root) shows nothing altered. If
polkit dialogs stop working and no root shell is open, `sudo` (its own PAM file) still works, and
so does logging in as root on a text console (Ctrl-Alt-F3) if root has a password; `run0` does
not, as it goes through polkit.

### Troubleshooting

polkit runs the PAM stack in a sandboxed service, `polkit-agent-helper@.service`. A PAM module
that the sandbox blocks needs a drop-in, described in `polkit-agent-helper(8)`; the verifier
needs none.

## Fingerprint at the lock screen

Plasma's lock screen checks the password and, beside it, the PAM service `kde-fingerprint`. With
the line of `linux/pam/kde-fingerprint` in that service, the lock screen listens for a touch while
it is locked. Needs the sudo setup above (the installed verifier with its `pam.d/`, and pairing).
The login screen (Plasma Login) uses its own services, so the first login still takes the
password.

### Install

Keep a root shell open on a text console (Ctrl-Alt-F3) while trying it: if the lock screen
misbehaves, `loginctl unlock-session` there unlocks it. Bring the desktop back to the front for
each try, as pcscd serves only the session in front. `/usr/lib/kscreenlocker_greet --testing`
shows the lock screen in a window, without locking. From the checkout's root, write
`/etc/pam.d/kde-fingerprint` as Plasma's file with the line of `linux/pam/kde-fingerprint` after
its `pam_nologin.so` line. The command does nothing if the file exists, and installs nothing
unless `linux/pam/kde-fingerprint` could be read and its line went in after that anchor:

    sudo sh -c 'set -e; test -r linux/pam/kde-fingerprint; test ! -e /etc/pam.d/kde-fingerprint; t=$(mktemp); trap "rm -f $t" EXIT; sed "/pam_nologin\.so/r linux/pam/kde-fingerprint" /usr/lib/pam.d/kde-fingerprint > "$t"; grep -q tinytouch-verify "$t"; install -m 0644 "$t" /etc/pam.d/kde-fingerprint'
    diff /usr/lib/pam.d/kde-fingerprint /etc/pam.d/kde-fingerprint

`diff` shows the one added line:

    auth       [success=done default=die]  pam_exec.so          quiet quiet_log stdout /usr/local/lib/tinytouch/tinytouch-verify --timeout 0

`--timeout 0` makes the verifier listen until the lock screen ends it. `[success=done
default=die]` makes the line decide alone: nothing after it runs, neither Plasma's
`pam_faillock.so preauth` (whose delay after a failure would keep Plasma restarting a listener
that cannot work) nor `-auth required pam_fprintd.so` (absent here, it would mark the listener
unavailable for the whole lock). Faillock is checked by the verifier itself at each touch,
through its own PAM service `tinytouch-faillock` in its `pam.d/`:

    auth required pam_faillock.so preauth silent nodelay

So the limits come from `/etc/security/faillock.conf`: options written on PAM lines elsewhere
are not seen by this check, and belong in `faillock.conf`. The `other` file beside it refuses
everything else:

    auth required pam_deny.so
    account required pam_deny.so
    password required pam_deny.so
    session required pam_deny.so

Leave `[Authenticators] Fingerprint=true` out of `kscreenlockerrc`: it would let you pick
fingerprint as the lock screen's only method, and while it is picked the password is not
checked.

### What happens

- From the first key press, click or mouse move after locking until it unlocks, the lock screen
  listens: touch an enrolled finger to unlock, or type the password as before. Before that first
  wake nothing listens, and a touch then is spent: touch again after waking. Nothing on the lock
  screen mentions the touch (Plasma 6.8.1 shows no hint).
- The device can be unplugged and plugged back, and the PC can sleep and wake, while locked;
  touch works afterwards without unlocking first. A touch made while the device was away is
  spent.
- A faillock lockout (too many wrong passwords) blocks the touch too, until the lockout ends;
  then touch works again within the same lock.
- After 5 signatures in one lock that do not check out (the verifier's `BAD_CAP`), the touch
  stops working for that lock; the password still works. The lock screen goes on holding the
  card, through unplugging and plugging back too, so no other wait can take a touch made there.
- While the lock screen listens, it holds the card alone: a `sudo` or polkit request made while
  locked (a timer, tmux, SSH, a dialog hidden behind the lock screen) finds the card busy and
  goes to the password within 2 seconds (the verifier's `READER_WAIT`; logged `reason=busy`). A
  wait that held the card first is waited for, until it ends.
- The verifier listens as you, and as a process other processes of yours cannot attach to.
  Its events land in your own journal (`journalctl --user -t tinytouch-verify`).

### Undo

    sudo rm /etc/pam.d/kde-fingerprint

The next lock reads Plasma's own file again; `pacman -Qkk kscreenlocker` (as root) shows nothing
altered. If the lock screen ever refuses both touch and password, unlock it from a text console:
`loginctl unlock-session` (as root, or as you for your own session).

### Limits

- Before the first wake nothing holds the card, so a touch then could approve a request hidden
  behind the lock screen.
- `kde-fingerprint` is fprintd's service: a fingerprint reader handled by fprintd would be
  passed over by this line.
- A program that keeps the card open for long (a PC/SC client such as OpenSC through p11-kit,
  or scdaemon) keeps the lock screen from listening until it lets go; the journal then shows a
  `paused` event with reason `busy`.
- Under the lock screen, pcscd lets the verifier in because polkit counts processes outside any
  login session, such as the lock screen's, as part of your graphical session; under polkit's
  sandbox, faillock works because `/run` stays writable there, which systemd does not document.

## Events, for trays

The verifier sends each event to the journal with `SYSLOG_IDENTIFIER=tinytouch-verify` and
facility `authpriv`, so `journalctl -t tinytouch-verify` shows them. Each kind of event has a
fixed `MESSAGE_ID`, so a program can match it without reading the text:

| Event | `MESSAGE_ID` | Sent when |
|---|---|---|
| waiting | `1ec68ffaa9ba47968cdeb372a343db0a` | the prompt is shown: a wait for a touch starts, or a listener starts or resumes listening |
| paused | `2b2a629d3f42442ab45e63dbd124e147` | a listener stops listening until it can go on (`REASON`: `absent`, `removed`, `pcscd`), or finds another program holding the card (`busy`) |
| refused | `5bafb9f797004f2d8f1c2e42d4c6b315` | a listener refuses a touch and goes on listening |
| capped | `0232df50600947b4909320165b054f26` | a listener has had too many bad signatures and sends no more challenges (it keeps the card) |
| result | `fb7baa3bb7584ab9b96b41f482e4c30e` | the run ends |
| stale_window | `ac9fe554729a4fbd9322c3faaadaeebc` | a touch made before the prompt was discarded |
| paired | `7284f71682d54774a563af5e3ca2cee5` | pairing wrote a key file |

A listener is a verifier run with `--timeout 0`: it listens until PAM goes away rather than for
a set time (the lock screen's). `MESSAGE` is the event's `key=value` line, and each key
also comes as its own field, `TINYTOUCH_<KEY>`: `SERVICE`, `USER` and `TTY` (as PAM gave them),
`MODE` (`timed`, or `resident` for a listener), and as the kind has them `EVENT`, `TIMEOUT` (the
wait, in seconds), `RESULT`, `REASON` (for example `verified` or `timeout`), `KEY` (the start of
the paired key's SHA-256), `BAD` (bad signatures so far), `MS` (the run's length) and `ERROR`.
The events of one run share the journal's `_PID`. If the journal cannot be reached, the line
goes to syslog alone, without these fields. Events never hold the challenge, the signature or a
key.

Under `sudo` and polkit the verifier runs as root, so its events land in the system journal,
which members of `wheel`, `adm` and `systemd-journal` can read, for example with
`journalctl -f -t tinytouch-verify -o json`. Under the lock screen it runs as you, so they land
in your own journal (`journalctl --user`).

## Tests

The tests are run by hand, from the repository root:

    python3 -m unittest discover -s linux/tests
