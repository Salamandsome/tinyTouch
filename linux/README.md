# tinyTouch on Linux

An unofficial Linux port, maintained in a fork; upstream tinyTouch does not support it. It sets
up the device over its serial port and lets a touch approve `sudo`, polkit dialogs and Plasma's
lock screen, while the password always still works.

Written for and tested on Arch Linux with KDE Plasma 6; other distributions need other package
names and paths. Needs Python 3.10 or newer and the packages
`ccid opensc pcsc-tools python-pyscard python-cryptography`. Commands are run from the
repository's root.

## Device access

`udev/70-tinytouch.rules` gives the logged-in user the device's serial port and keeps
ModemManager off it. `udev/93-tinytouch-power.rules` keeps the device out of USB autosuspend,
which would drop it for a moment at every wake.

    sudo install -m 0644 linux/udev/70-tinytouch.rules linux/udev/93-tinytouch-power.rules /etc/udev/rules.d/
    sudo udevadm control --reload

then replug the tinyTouch. To remove the rules:

    sudo rm /etc/udev/rules.d/70-tinytouch.rules /etc/udev/rules.d/93-tinytouch-power.rules && sudo udevadm control --reload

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

With several devices attached, name one before the command:
`python3 linux/tinytouch.py --port /dev/ttyACM1 status`. Commands that change something ask for
a touch on the sensor first. After such a touch the device stays authorized for about two
minutes, and during that time any program running as you can change it without a touch.

The tool is written for firmware 0.1.34 (`status` shows the device's). To update older firmware:

    python3 linux/tinytouch.py update 0.1.34 --check   # download, verify, read status; writes nothing
    python3 linux/tinytouch.py update 0.1.34           # upload, then replug the tinyTouch

The release is checked against its manifest and upstream's release key before anything is sent,
and the update does not touch settings, fingerprints or keys. A release older than the device's
firmware needs `--allow-downgrade`.

On a new device:

1. `status --check` passes, or lists what fails (`config piv_auto_type off` fixes
   `piv_auto_type`, for example).
2. `enroll` twice, with two different fingers. Until the first finger is enrolled the device
   approves changes without a touch.
3. `piv-create`, once two fingers are enrolled.

What cannot be undone:

- `piv-create` runs once. New keys need a factory reset, which also erases the fingers and
  settings; this tool does not offer one.
- `enroll --replace` deletes the finger's old views before capturing new ones, and `delete`
  removes a finger. Both refuse to remove the last enrolled finger unless given `--force`: with
  no finger enrolled, the device approves changes without a touch.

## Smart card (pcscd)

The PC talks to the device's smart card through `pcscd` and the `ccid` driver. The stock driver
does not list the tinyTouch, so `pcsc/make-driver-bundle.py` writes a driver directory with it
added, and a `pcscd` drop-in points there; nothing under `/usr` is changed.

    sudo systemctl enable --now pcscd.socket
    sudo python3 linux/pcsc/make-driver-bundle.py /etc/tinytouch/pcsc-drivers
    sudo install -D -m 0644 linux/pcsc/pcscd-tinytouch.conf /etc/systemd/system/pcscd.service.d/tinytouch.conf
    sudo systemctl daemon-reload
    sudo systemctl restart pcscd.service

`pcsc_scan -r` then lists the reader. Re-run the `python3` line after a `ccid` upgrade, then
restart `pcscd.service` again. While the drop-in is in place `pcscd` reads drivers only from
that directory, so a reader whose driver comes from another package stops working. To undo:
remove the drop-in and `/etc/tinytouch/pcsc-drivers`, run `daemon-reload` and restart
`pcscd.service`.

## Fingerprint for sudo

With this set up, `sudo` asks for a touch on the tinyTouch before it asks for your password. The
check is done by `linux/tinytouch_verify.py`, run by PAM's stock `pam_exec` module: it sends the
device's smart card a fresh random challenge, which the card signs only in the few seconds after
an enrolled finger touched the sensor, and checks the signature against the public key paired
with your user. Needs the device set up and the smart-card setup above.

### Install

Root runs the verifier, so it is installed as a root-owned copy outside this checkout, and the
PAM lines name that copy:

    sudo install -d -m 0755 /usr/local/lib/tinytouch /usr/local/lib/tinytouch/pam.d /etc/tinytouch /etc/tinytouch/keys
    sudo install -m 0755 linux/tinytouch_verify.py /usr/local/lib/tinytouch/tinytouch-verify
    sudo install -m 0644 linux/pam.d/tinytouch-faillock linux/pam.d/other /usr/local/lib/tinytouch/pam.d/

### Pair

Pairing records the device's public key as yours in `/etc/tinytouch/keys/USER.pem`:

    python3 linux/tinytouch.py pair --user "$USER"

Run it as yourself, not as root. It checks the device, then runs the installed verifier through
`sudo`, which shows the key's SHA-256 fingerprint and asks for one touch. A key already paired
with another user is refused. After a factory reset, run `piv-create` and pair again.

To try a touch before changing any PAM file:

    sudo env PAM_TYPE=auth PAM_USER="$USER" PAM_SERVICE=tinytouch-test /usr/local/lib/tinytouch/tinytouch-verify; echo $?

It prints its prompt and waits; touch the sensor, and `0` means verified (`$status` instead of
`$?` in fish).

### The sudo PAM file

The lines tinyTouch adds to a PAM file are kept in `linux/pam-lines/`, one file per service.
Before changing `/etc/pam.d/sudo`, open a root shell in another terminal (`sudo -i`) and keep it
open until `sudo` has been tried in a new terminal. Save the current file; the command prints
the backup folder, `/var/lib/tinytouch/backup/<UTC time>/`:

    sudo /usr/local/lib/tinytouch/tinytouch-verify --back-up /etc/pam.d/sudo

Then add the lines of `linux/pam-lines/sudo` after the file's first line. The command stops if
it is run from another directory and does nothing if the file already runs the verifier; `grep`
then shows the lines in place:

    sudo sh -c 'set -e; test -r linux/pam-lines/sudo; grep -q tinytouch-verify /etc/pam.d/sudo || sed -i "1r linux/pam-lines/sudo" /etc/pam.d/sudo'
    grep -Fxf linux/pam-lines/sudo /etc/pam.d/sudo

These two lines:

    auth		requisite	pam_faillock.so preauth
    auth		sufficient	pam_exec.so quiet quiet_log stdout seteuid /usr/local/lib/tinytouch/tinytouch-verify

The first makes a user locked out by faillock (too many wrong passwords) fail before the touch
is offered. The second lets a verified touch approve; anything else goes on to the password.
For sudo and polkit alike the touch wait is 10 seconds, set by `DEFAULT_TIMEOUT` in
`linux/tinytouch_verify.py`; to change it, edit that value and install the verifier again. On
Arch, an upgrade of the `sudo` package that changes this file leaves its version beside it as
`sudo.pacnew`.

### What happens

- With the device plugged in and paired, `sudo` shows
  `Touch tinyTouch to approve sudo, or press Enter for password.` A touch with an enrolled finger
  approves the command. Enter, or the end of the touch wait, brings the password prompt. Ctrl-C
  takes effect when the wait ends. Anything typed while the touch line is shown is discarded:
  type the password at the password prompt.
- Device unplugged, or not paired with you: the password prompt appears at once.
- A touch made before the prompt appeared is not used: the prompt then begins
  `An earlier touch was ignored.` Touch again. One touch approves one request.
- After a wrong password, `sudo` offers the touch again. A touch starts sudo's timestamp exactly
  as a password does.
- During a faillock lockout `sudo` shows neither the touch line nor a password prompt, and
  fails, until the lockout ends. A timeout or Enter never counts as a failed attempt, and a
  touch does not reset the count of wrong passwords.
- `sudo` in an SSH session, and `sudo` with no terminal (cron, a service), never offer the
  touch. The SSH check is best-effort: anything outside a login session counts as local,
  including tmux (even started over SSH) and `systemd-run --user`.
- If the verifier hangs, a watchdog kills it shortly after its wait ends. The terminal may then
  not show what you type; `stty sane` (typed blind) or `reset` fixes it.

### Undo

From the root shell, put the saved file back and check it; `cmp` prints nothing when it is back:

    cp <backup folder>/sudo /etc/pam.d/sudo
    cmp /etc/pam.d/sudo <backup folder>/sudo

If `sudo` stops working and no root shell is open, `run0` gives one: it goes through polkit's
PAM file, not sudo's.

## Fingerprint for polkit

polkit asks for authentication in a dialog, through its PAM service `polkit-1`: `pkexec`,
`run0`, System Settings, Discover and other programs that ask through polkit. With the lines of
`linux/pam-lines/polkit-1` in that service, the dialog offers the touch too. Needs the sudo
setup above (the installed verifier and pairing).

### Install

Keep a root shell open (`sudo -i`) until a polkit dialog has been tried: `run0` goes through
polkit too, so it is no way back if this goes wrong. polkit's own file is
`/usr/lib/pam.d/polkit-1`; a file of the same name in `/etc/pam.d` takes its place. The command
writes that file as polkit's own with the lines of `linux/pam-lines/polkit-1` after its first
line, and does nothing if `/etc/pam.d/polkit-1` exists:

    sudo sh -c 'set -e; test -r linux/pam-lines/polkit-1; test ! -e /etc/pam.d/polkit-1; t=$(mktemp); trap "rm -f $t" EXIT; sed "1r linux/pam-lines/polkit-1" /usr/lib/pam.d/polkit-1 > "$t"; grep -q tinytouch-verify "$t"; install -m 0644 "$t" /etc/pam.d/polkit-1'
    diff /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1

`diff` shows the two added lines, which work as in sudo's file:

    auth       requisite    pam_faillock.so preauth
    auth       sufficient   pam_exec.so quiet quiet_log stdout /usr/local/lib/tinytouch/tinytouch-verify

### What happens

- With the device plugged in and paired, the dialog's message reads
  `Touch tinyTouch or enter password to continue.`, and the password field is ready. A touch
  approves the action and the dialog closes. When the touch wait ends without a touch, the
  message becomes `Touch timed out. Enter password.` and the password works; if the touch fails
  some other way, it becomes `Touch failed. Enter password.`
- Device unplugged, or not paired with you: the usual password dialog, at once.
- There is no Enter to skip the wait. A password typed during the wait is kept and checked when
  the wait ends. Enter on an empty password field during the wait counts as one wrong password,
  toward faillock too.
- A touch made before the message appeared is not used: the message then begins
  `An earlier touch was ignored.` Touch again.
- Cancel closes the dialog, but its wait runs on to its end and grants nothing. Cancel counts as
  one failed attempt toward faillock, as it does without tinyTouch. A dialog opened again before
  an earlier wait ended may lose its first touch to that wait: touch again.
- During a faillock lockout the dialog refuses the touch and the password alike.
- `pkexec` or `run0` typed in an SSH session waits for a touch at the desk too: the verifier
  cannot tell where a polkit request comes from. So a polkit request over SSH can be approved
  by a touch.

### Undo

    sudo rm /etc/pam.d/polkit-1

polkit then reads its own file again. If polkit dialogs stop working and no root shell is open,
`sudo` still works; `run0` does not, as it goes through polkit.

## Fingerprint at the lock screen

Plasma's lock screen checks the password and, beside it, the PAM service `kde-fingerprint`. With
the line of `linux/pam-lines/kde-fingerprint` in that service, the lock screen listens for a
touch while it is locked. Needs the sudo setup above (the installed verifier with its `pam.d/`,
and pairing). The login screen is not changed, so the first login still takes the password.

### Install

Keep a root shell open on a text console (Ctrl-Alt-F3) while trying it: if the lock screen
misbehaves, `loginctl unlock-sessions` there unlocks it. `/usr/lib/kscreenlocker_greet --testing`
shows the lock screen in a window, without locking. The command writes
`/etc/pam.d/kde-fingerprint` as Plasma's file with the line of `linux/pam-lines/kde-fingerprint`
after its `pam_nologin.so` line, and does nothing if the file exists:

    sudo sh -c 'set -e; test -r linux/pam-lines/kde-fingerprint; test ! -e /etc/pam.d/kde-fingerprint; t=$(mktemp); trap "rm -f $t" EXIT; sed "/pam_nologin\.so/r linux/pam-lines/kde-fingerprint" /usr/lib/pam.d/kde-fingerprint > "$t"; test "$(grep -c tinytouch-verify "$t")" = 1; install -m 0644 "$t" /etc/pam.d/kde-fingerprint'
    diff /usr/lib/pam.d/kde-fingerprint /etc/pam.d/kde-fingerprint

`diff` shows the one added line:

    auth       [success=done default=die]  pam_exec.so          quiet quiet_log stdout /usr/local/lib/tinytouch/tinytouch-verify --timeout 0

With `--timeout 0` the verifier listens until the lock screen ends it. The line decides alone,
so the verifier asks faillock itself at each touch, and faillock's own limits apply
(`/etc/security/faillock.conf`).

Leave `[Authenticators] Fingerprint=true` out of `kscreenlockerrc`: it would let you pick
fingerprint as the lock screen's only method, which it then remembers, and while it is picked
the password is not checked.

### What happens

- From the first key press, click or mouse move after locking until it unlocks, the lock screen
  listens: touch an enrolled finger to unlock, or type the password as before. Before that first
  wake nothing listens, and a touch then is spent: touch again after waking. Nothing on the lock
  screen mentions the touch.
- The device can be unplugged and plugged back while locked; touch works afterwards. A touch
  made while the device was away is spent.
- A faillock lockout blocks the touch too, until the lockout ends.
- After several signatures in one lock that do not check out, the touch stops working for that
  lock; the password still works.
- While the lock screen listens, it holds the card alone: a `sudo` or polkit request made then
  finds the card busy and goes to the password after a moment. Another smart-card program that
  keeps the card open keeps the lock screen from listening until it lets go.

### Undo

    sudo rm /etc/pam.d/kde-fingerprint

The next lock reads Plasma's own file again. If the lock screen ever refuses both touch and
password, log in on a text console (Ctrl-Alt-F3) and run `sudo loginctl unlock-sessions`.

## Updating the verifier

After updating the checkout, save the installed copy and swap the new one in whole:

    sudo install -m 0755 linux/tinytouch_verify.py /usr/local/lib/tinytouch/tinytouch-verify.new && \
    sudo /usr/local/lib/tinytouch/tinytouch-verify.new --back-up /usr/local/lib/tinytouch/tinytouch-verify /usr/local/lib/tinytouch/pam.d/tinytouch-faillock /usr/local/lib/tinytouch/pam.d/other && \
    sudo mv /usr/local/lib/tinytouch/tinytouch-verify.new /usr/local/lib/tinytouch/tinytouch-verify && \
    sudo install -m 0644 linux/pam.d/tinytouch-faillock linux/pam.d/other /usr/local/lib/tinytouch/pam.d/

`--back-up` prints the backup folder. To go back, install the saved files from it the same way.
Backup folders are readable by root only and kept until you delete them; pairing saves a key
file it replaces in one too.

## Events

The verifier sends each event to the journal with `SYSLOG_IDENTIFIER=tinytouch-verify`:
`journalctl -t tinytouch-verify` shows those of `sudo` and polkit, and
`journalctl --user -t tinytouch-verify` those of the lock screen. Each kind of event has a fixed
`MESSAGE_ID`, so a program such as a tray can match it without reading the text:

| Event | `MESSAGE_ID` | Sent when |
|---|---|---|
| waiting | `1ec68ffaa9ba47968cdeb372a343db0a` | the prompt is shown: a wait for a touch starts, or the lock screen's listener starts or resumes |
| paused | `2b2a629d3f42442ab45e63dbd124e147` | the listener stops until it can go on (`REASON`: `absent`, `removed`, `pcscd`, or `busy` when another program holds the card) |
| refused | `5bafb9f797004f2d8f1c2e42d4c6b315` | the listener refuses a touch and goes on listening |
| capped | `0232df50600947b4909320165b054f26` | the listener has had too many bad signatures and stops asking |
| result | `fb7baa3bb7584ab9b96b41f482e4c30e` | the run ends |
| stale_window | `ac9fe554729a4fbd9322c3faaadaeebc` | a touch made before the prompt was discarded |
| paired | `7284f71682d54774a563af5e3ca2cee5` | pairing wrote a key file |

`MESSAGE` is the event's `key=value` line, and each key also comes as its own field,
`TINYTOUCH_<KEY>`: `SERVICE`, `USER`, `TTY`, `MODE` (`timed` or `listener`), `EVENT`, `TIMEOUT`,
`RESULT`, `REASON`, `KEY` (the start of the paired key's SHA-256), `BAD`, `MS` and `ERROR`, as
the kind has them. The events of one run share the journal's `_PID`. Events never hold the
challenge, the signature or a key.

## Limits

- This is our own code in the authentication path. It fails toward the password, but it has not
  had an outside review.
- A touch approves whichever request is waiting for one. A program running as you can keep a
  `sudo` of its own waiting, out of sight, and take your next touch; the `waiting` event above
  is how a tray can show each request.
- The fingerprint sensor has no liveness detection, and its false-match rate is not published.
  Wrong fingers are not counted or rate-limited by the host, which cannot see them.
- A `tinytouch.py` command that asks for a touch also lets the card sign for a short time
  without a new one. The verifier tells that window from a touch's and rejects it. With no
  finger enrolled, such a command needs no touch at all.
- Two prompts waiting at once race for one touch: one of them gets it, or neither if one had
  only just started; touch again. Before the lock screen's first wake nothing holds the card, so
  a touch then could approve a request hidden behind it.
- A factory reset erases the keys and turns `piv_auto_type` back on (`status --check` reports
  it).
- `kde-fingerprint` is fprintd's service: a fingerprint reader handled by fprintd would be
  passed over by the lock screen's line.

## Removing everything

Undo each PAM file (sudo, polkit, lock screen), the `pcscd` drop-in and the udev rules as
described above, then `sudo rm -r /usr/local/lib/tinytouch /etc/tinytouch /var/lib/tinytouch`.
This also deletes the backups, including the saved `sudo` file.

## Tests

    python3 -m unittest discover -s linux/tests
