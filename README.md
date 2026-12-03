# Local webchat

An experimental C11 webchat prototype with one shared room, SQLite history,
and an embedded browser interface. It supports invite-only accounts and small
file attachments. No external services or runtime asset directory. Default:
`http://127.0.0.1:8080`.

## Build and run on Debian

Install dependencies once:

```sh
sudo apt install build-essential pkg-config libmicrohttpd-dev libsqlite3-dev libssl-dev python3
make
./webchat --db ./chat.db
```

Open **http://127.0.0.1:8080/** in your browser. Use a second browser profile or a
private window to join as another participant. Stop the daemon with Ctrl-C.
Run it as your ordinary user, with a writable database directory.

The HTTP implementation uses [GNU libmicrohttpd](https://www.gnu.org/software/libmicrohttpd/),
with its internal polling thread and a single serialized application callback.
SQLite uses its C API; OpenSSL libcrypto supplies SHA-256 for session digests.
Random session tokens come from `/dev/urandom`. These dependencies must be
installed for the target. Direct HTTP needs no separate web server or TLS library
configuration. Tested with libmicrohttpd 1.0.x.

The Makefile honors `CC`, `CPPFLAGS`, `CFLAGS`, `LDFLAGS`, `LDLIBS` and
`PKG_CONFIG`. After dependencies are installed, builds are offline. Assets under
`web/` are converted to byte arrays by host `sh`, `od` and `awk`; no target
executable runs during a build. No Node, npm, CDN, fonts or telemetry are needed.

## Identity and persistence

Run the registration command in a second terminal while the daemon is serving,
using the same database:

```sh
./webchat --db ./chat.db --create-registration-url
```

Send the printed URL privately to the intended user. The link allows one
successful registration within one hour. The recipient chooses a nick of
1–24 ASCII letters, digits, underscores or hyphens and a password of at least
6 characters and at most 256 UTF-8 bytes, then logs in. Nick uniqueness is case-insensitive.
For a different public address, pass `--base-url https://chat.example.test`.
The default is loopback on port 8080, or the port given to the CLI.

To replace a forgotten password, issue a link for the existing nick:

```sh
./webchat --db ./chat.db --create-registration-url --reset-nick Alice
```

Issuing it immediately invalidates the account's password, sessions, and
previous reset link. Alice must use the same nick when setting a new password.
The account ID, messages and attachments are preserved. If the link expires,
issue another. There is no self-service password recovery.

On up to 30 login attempts per minute across the daemon, passwords are
verified with salted scrypt. Sessions last 30 days and use a host-only
`HttpOnly; SameSite=Lax; Path=/` cookie. Clearing cookies requires logging
in again. You can log in on multiple devices at once. Logout ends only the
current session. Cookies are scoped to a host, regardless of port. The database
stores digests of session and invite secrets. Invite secrets travel in
the URL fragment and the registration POST body.

Schema v4 preserves existing nicknames and history and invalidates legacy
passwordless sessions. Issue a nick-specific reset link for each existing
participant to activate their account.

Back up the database with SQLite's backup API or stop the daemon before copying
it; WAL files may contain committed data while it runs. Protect the database
and backups: they contain chat history and identity mappings. Newly created
files use a restrictive umask.

## List or delete accounts

Run these commands from a second terminal using the running daemon's database:

```sh
./webchat --db ./chat.db --query-users
./webchat --db ./chat.db --delete-user Alice
```

The list shows nicks and their account status. A locked account needs a
password setup or reset link. Deleting a user revokes their password, all
sessions, and any pending reset link. The nick leaves the participant list and
can be registered again with a new invite. Existing messages and attachments
remain under the original author identity. A new account with the same nick
cannot control the previous account's messages.

## Automatic history retention

Start the daemon with a retention window of 6, 12, 24, or 48 hours.

```sh
./webchat --db ./chat.db --retention-hours 24
```

The daemon purges expired messages and their attachments at startup and checks
again about once a minute while running. The window rolls forward based on each
message’s server timestamp. Accounts, sessions, and registration links stay in
place. Omit the option to keep history indefinitely. Set it in the daemon's
startup command to keep it enabled across restarts.

Open tabs clear and reload the message list on the next successful poll after
a purge. Drafts and in-progress uploads stay in place. SQLite can reuse
the freed space for new data. The database file may stay the same size, and
backups retain whatever they captured.

## Erase your own messages

Click **Erase My Messages** beside **Log out**. The server immediately deletes
all existing messages and attachments from your account. Other participants'
messages stay in place. Every open tab refreshes its history on its next
successful poll.

## Erase all history

Run this one-shot command from a second terminal using the same database as the
running daemon:

```sh
./webchat --db ./chat.db --erase-now
```

It deletes all messages and attachments, then exits. The daemon keeps serving
and accounts, sessions, and registration links stay intact. Open tabs clear
and reload their message lists on the next successful poll, keeping drafts.

To erase history each time the daemon starts, pass `--erase-on-start` to the
daemon's startup command. That flag can be combined with `--retention-hours`.

## Reset chat data

Stop the daemon (Ctrl-C in its terminal), then run:

```sh
./webchat --db ./chat.db --clean
./webchat --db ./chat.db
```

`--clean` permanently deletes **all nicknames, browser sessions, chat history
shared files, and registration links** from the selected database, then exits without starting an
HTTP listener. After restarting, issue new links and have users register again.
The schema remains ready for use, and message IDs keep advancing to avoid
reusing old browser cursors. The command can be repeated. Back up the database
first if you need to keep its contents.

This differs from `make clean`, which only removes compiled build artifacts.

## Trusted LAN HTTP

Bind to the machine's actual LAN IPv4 address, for example:

```sh
./webchat --bind 192.168.1.42 --port 8080 --db ./chat.db
```

Visit `http://192.168.1.42:8080/`. Access requires an account. Use plain HTTP for loopback testing.
Use HTTPS for real accounts over the network to protect passwords and cookies. Keep the default loopback binding otherwise.
IPv4 numeric addresses are supported. The UI uses `crypto.getRandomValues`,
which supports direct LAN HTTP, rather than secure-context-only `randomUUID`.

## HTTPS with client certificates

Keep the daemon on loopback and enable Secure cookies explicitly:

```sh
./webchat --bind 127.0.0.1 --port 8080 --db ./chat.db --secure-cookie
```

Have a reverse proxy require and verify client certificates before forwarding.
For example, with Caddy, a server certificate/key for `chat.example.test` and
a client CA certificate already provisioned:

```caddyfile
chat.example.test {
    tls /etc/caddy/chat.crt /etc/caddy/chat.key {
        client_auth {
            mode require_and_verify
            trust_pool file /etc/caddy/client-ca.pem
        }
    }
    reverse_proxy 127.0.0.1:8080
}
```

This follows Caddy's [client authentication configuration](https://caddyserver.com/docs/caddyfile/directives/tls).
Install the client certificate in each authorized browser and trust the server
certificate issuer. The daemon must be reachable only by the proxy (loopback
assumes local machine users are trusted; use network isolation on shared hosts).
Certificate verification controls entry; account login is independent of the certificate. The daemon ignores forwarded identity headers. Secure
cookies must not be enabled for the plain HTTP deployment.

## Raspberry Pi 4 / Buildroot

Enable libmicrohttpd, SQLite and OpenSSL in the target Buildroot configuration:
`BR2_PACKAGE_LIBMICROHTTPD=y`, `BR2_PACKAGE_SQLITE=y`, and
`BR2_PACKAGE_OPENSSL=y`. Enable threads in the toolchain. With an existing
AArch64 Buildroot SDK/output tree:

```sh
make clean
make CC=/path/to/output/host/bin/aarch64-buildroot-linux-gnu-gcc \
     PKG_CONFIG=/path/to/output/host/bin/pkg-config
file webchat
```

Use the compiler and pkg-config wrapper belonging to the same SDK. Install the
resulting binary and its target shared libraries in the root filesystem. On the
Pi, create a writable data directory owned by an unprivileged chat user and run:

```sh
/usr/bin/webchat --bind 127.0.0.1 --port 8080 --db /var/lib/webchat/chat.db
```

For a read-only Buildroot root filesystem, put `/var/lib/webchat` on a writable,
persistent data partition. Startup supervision is provided by your init system.

## Share files

Drop files into the chat column or select them using **Attach file**. Uploads
start immediately, without a review or second send step. Multiple files upload
sequentially with progress; each becomes a message with a download link.
Up to 16 files can be selected at once. Paste PNG or JPEG images into the message
box to upload them immediately. If the clipboard contains plain text too, the
message box pastes the text. The per-file limit is **2 MiB**, including
binary files; empty files are supported. PNG and JPEG attachments show a small
preview and keep a separate download link. Every participant in the shared room can download them.

Attachments are stored as SQLite BLOBs in the same database as chat history.
Each file and its message commit atomically. Restarting preserves attachments;
no upload directory or new dependency is needed. Existing schema v1–v4 databases
are automatically migrated to v5, preserving sessions and messages. Back up the
database before upgrading; the old daemon cannot open schema v5.

The default total attachment quota is **100 MiB**. To change it:

```sh
./webchat --db ./chat.db --file-quota-mib 250
```

The quota counts stored file bytes, not SQLite page overhead, text history or
WAL growth. Keep additional disk space available. There is no automatic expiry
or deletion UI; increase the quota when storage fills. Lowering the quota never
deletes existing files; downloads and identical retries still work.

Failed uploads keep their original file and idempotency key for **Retry files**.
Keep the tab open to retry an uncertain upload. Clicking **Discard pending** after a failure or reloading
abandons that retry; an upload whose acknowledgement was lost may already be
visible in chat. Reloaded tabs do not resume transfers. Dropped directories,
resumable transfers and previews for other file types are outside this version.

## API and limits

API responses use `Cache-Control: no-store`. Responses are JSON except for
successful file downloads. Every POST requires `X-Webchat: 1`; text/session
POSTs use `Content-Type: application/x-www-form-urlencoded` and file uploads
use `multipart/form-data` with a boundary. CORS is not enabled. Sender identity
comes only from the session cookie. Uploads and downloads both require a session.

| Request | Fields / result |
| --- | --- |
| `GET /api/session` | `{id, nick}`, or 401 |
| `POST /api/session` | `nick`, `password`; returns identity and sets session cookie on successful login |
| `POST /api/register` | `nick`, `password`, `token`; consumes a valid link on successful registration or reset |
| `POST /api/register/check` | `token`; checks whether the invite can be used without consuming it |
| `POST /api/logout` | Revokes the browser session and clears its cookie |
| `GET /api/participants` | All claimed nicks as `{id, nick}` objects, alphabetically sorted; requires a session |
| `GET /api/messages` | Latest 50 messages, ascending server ID |
| `GET /api/messages?after=123` | Up to 50 newer messages, ascending; empty array is success |
| `POST /api/messages` | `text`, `client_message_id`; returns committed message; identical retry returns original, changed text with same key returns 409 |
| `POST /api/messages/erase-mine` | Empty body. Deletes the signed-in account's messages and attachments |
| `POST /api/files` | Multipart fields `client_message_id` and `file`; returns committed attachment message; identical filename and bytes with the same key return the original; changed content or message type returns 409 |
| `GET /api/files/<id>` | Authenticated binary download; attachment ID is the associated message ID; missing file returns 404 |

Message objects contain `id`, `nick`, `text`, `timestamp`. File messages also
contain `attachment: {id, filename, size}`; `size` is the byte count, and `text`
is the filename for compatibility. Polls include only metadata, never file bytes.
Downloads use `application/octet-stream`, `Content-Disposition: attachment`
with a percent-encoded UTF-8 filename, and `X-Content-Type-Options: nosniff`.
Filenames are display data, never filesystem paths; path separators, controls,
invalid UTF-8 and names over 255 UTF-8 bytes are rejected. IDs are decimal JSON
strings, timestamps UTC. The client key is 1–128 ASCII letters, digits,
underscores or hyphens, scoped to the participant. The database enforces unique
nicknames and `(participant_id, client_message_id)` and has schema version 5.

Limits: 8 KiB encoded text request body, 2 KiB decoded UTF-8 message bytes,
32 KiB HTTP connection memory and 64 simultaneous connections. File uploads
allow 2 MiB of file data plus 8 KiB of multipart overhead, with at most four
active uploads and four active downloads. Upload/download buffers are allocated
only for admitted transfers and capped at 2 MiB each (plus bounded parser,
SQLite and HTTP buffers). Excess transfers return 503; excess file size returns
413; exceeding the stored-file quota returns 507. Upload parsing is incremental
through libmicrohttpd. Its multipart POST processor must be enabled when
building that library (the normal Debian/Buildroot builds include it). No database transaction remains open while waiting for
upload or download network data. Connections have a ten-second inactivity
timeout; uploads are also cut off when processing reaches 30 seconds elapsed. Empty or whitespace-only messages, malformed encodings,
embedded NULs in text, invalid UTF-8 text and cursors outside signed 64-bit range are rejected.
Only `/`, `/chat.css` and `/chat.js` serve embedded assets. No filesystem path is
served.

A left sidebar lists all claimed nicks, including participants who have not sent
a message, and marks your own nick. This is a persistent roster, not online
presence; closing a tab does not remove a nick. It refreshes with message polling.

The UI polls about every two seconds with one outstanding receive request per
tab and backs off to 30 seconds after errors. It drains full pages after the
last received ID. Only ordered GET results are rendered or advance the cursor;
POST acknowledgements cannot skip an unseen message. Message text is inserted
with DOM `textContent`. Failed sends retain their key and text for the Retry
button; keep the tab open to retry an uncertain send. Reloading abandons that
pending retry. History is kept indefinitely by default. Message polls include an
`X-Webchat-History-Revision` header that changes after history is purged.

## Possible extensions

A later version could use [NORM (RFC 5740)](https://www.rfc-editor.org/info/rfc5740/)
for file-based delivery of messages and attachments between chat sites. One
approach is to export batches as files, then validate and import complete files
at the receiving site. Use separate origin-site and origin-message IDs to
deduplicate imports, and keep local message IDs as browser cursors. This
prototype uses HTTP and local SQLite storage. Long polling, NORM transport,
and Spacecomd integration are future work.

## Repository hygiene

Keep the SQLite database, its WAL and shared-memory files, backups, TLS
private keys, and generated invite URLs out of Git. The database holds private
chat content, files, password hashes, and session and invite digests. The ignore
rules cover common extensions and the `local/` directory. Put custom database
paths and backups outside the checkout or under `local/` if they use different
names. Review the staged files before committing, especially in an existing
repository where ignore rules do not affect files already tracked.

## Verification

```sh
make check-core   # dispatch/storage tests, no network required
make test         # plain HTTP integration test, Python standard library
make test TEST_ARGS=--browser  # optional real Firefox UI checks
```

`make test` starts a temporary loopback daemon and uses independent cookie jars.
It covers one-time invites, expiry, password reset, legacy activation, nick collision,
persistent identities across restart, chat both ways,
three-page reconnect, concurrent duplicate sends, changed-text conflicts,
missing sessions, malformed input, body/message limits and exact embedded asset
bytes. Attachment tests cover v2 migration, exact binary and empty downloads,
size/quota boundaries, authorization, filename handling, duplicate fields,
concurrent retries, interrupted uploads, four active transfers while text chat
continues, tiny chunked requests and persistence across restart. The full reset is verified to invalidate
sessions, release names and remove all messages and attachments. Temporary
databases and daemons are cleaned up.

The optional browser suite requires locally installed Firefox. It uses the
browser's built-in Marionette protocol, with a temporary profile, and checks
an insecure HTTP origin named `webchat.test` mapped to loopback inside that
profile. No hosts file change, Selenium, geckodriver or npm is needed.

Manual browser check: in two independent profiles, register and log in with two nicks, send both
ways, enter `<img src=x onerror=alert(1)>` and confirm it displays literally.
Use a disposable test account for any plain HTTP LAN checks. Disconnect a
tab, send more than 100 messages using the API, reconnect and check ordering.
For mTLS, also confirm no-certificate and untrusted-certificate clients cannot
enter.

Verification recorded during prototype development:

- Native Debian build with C11 warnings enabled: passed, no warnings.
- In-process dispatch/storage tests: passed, including UTF-8 validation, JSON
  escaping, session lookup, nick collision, retries and multi-page cursors.
- AddressSanitizer and UndefinedBehaviorSanitizer: passed on core tests and the
  full HTTP/browser suite. Core tests used `ASAN_OPTIONS=detect_leaks=0` because
  the restricted execution sandbox prevents leak checking there.
- JavaScript syntax check: passed.
- Buildroot 2026.11-rc1 AArch64 cross-build using the existing rpi4console SDK:
  passed and linked against target libraries. Pi hardware execution was not tested.
- Plain HTTP integration (`make test`): passed, including the participant roster,
  independent cookie jars, restart persistence, reconnect pagination, duplicate
  sends, oversized-request rejection and attachment integration tests.
- Firefox browser smoke test: passed on an insecure HTTP origin, including
  invite registration and reuse rejection, logout, image paste, drag/drop,
  byte-exact download, literal filename rendering, retry after losing
  a successful acknowledgement, file-picker size validation and narrow layout.
- Physical LAN/Pi hardware and proxy mTLS: **not tested**.

The native executable is `./webchat`. Rebuild after changing UI assets, then
restart the daemon and refresh the browser to load the embedded interface.
