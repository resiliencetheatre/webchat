#!/usr/bin/env python3
"""Real HTTP tests, independent cookie jars, isolated persistent database."""
import concurrent.futures
import hashlib
from contextlib import closing
import http.cookiejar
import http.client
import uuid
import json
from pathlib import Path
import socket
import sys
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]

class Browser:
    def __init__(self, base):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.base = base

    def request(self, path, fields=None, raw=None, headers=None, expected=200):
        h = {'X-Webchat': '1', 'Content-Type': 'application/x-www-form-urlencoded'} if fields is not None or raw is not None else {}
        if headers is not None:
            h = headers
        data = urllib.parse.urlencode(fields).encode() if fields is not None else raw
        req = urllib.request.Request(self.base + path, data=data, headers=h)
        try:
            response = self.opener.open(req, timeout=5)
        except urllib.error.HTTPError as e:
            response = e
        with response:
            self.last_headers = response.headers
            body = response.read()
            assert response.status == expected, (path, response.status, expected, body)
            if path.startswith('/api/'):
                assert response.headers['Cache-Control'] == 'no-store'
                assert not response.headers.get('Access-Control-Allow-Origin')
                if response.headers.get_content_type() == 'application/octet-stream':
                    assert int(response.headers['Content-Length']) == len(body)
                    assert response.headers['X-Content-Type-Options'] == 'nosniff'
                    assert response.headers['Content-Disposition'].startswith('attachment;')
                    return body
                return json.loads(body)
            assert int(response.headers['Content-Length']) == len(body)
            return body

    def multipart(self, parts, expected=200, finish=True):
        boundary = 'webchat-' + uuid.uuid4().hex
        body = bytearray()
        for field, filename, data in parts:
            disposition = 'Content-Disposition: form-data; name="' + field + '"'
            if filename is not None:
                disposition += '; filename="' + filename + '"'
            body.extend(('--' + boundary + '\r\n' + disposition + '\r\n\r\n').encode())
            body.extend(data)
            body.extend(b'\r\n')
        if finish:
            body.extend(('--' + boundary + '--\r\n').encode())
        return self.request('/api/files', raw=bytes(body), headers={'X-Webchat': '1', 'Content-Type': 'multipart/form-data; boundary=' + boundary}, expected=expected)

    def upload(self, name, data, key, expected=200, finish=True):
        return self.multipart([('client_message_id', None, key.encode()), ('file', name, data)], expected=expected, finish=finish)


def main():
    with tempfile.TemporaryDirectory(prefix='webchat-test-') as directory:
        db = str(Path(directory) / 'chat.db')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        base = f'http://127.0.0.1:{port}'
        process = None

        def start(quota=None, retention=None, erase=False):
            nonlocal process
            command = [str(ROOT / 'webchat'), '--port', str(port), '--db', db]
            if quota is not None:
                command += ['--file-quota-mib', str(quota)]
            if retention is not None:
                command += ['--retention-hours', str(retention)]
            if erase:
                command.append('--erase-on-start')
            process = subprocess.Popen(command, stdout=subprocess.DEVNULL)
            for _ in range(100):
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.1):
                        return
                except OSError:
                    if process.poll() is not None:
                        raise RuntimeError('Daemon exited')
                    time.sleep(.03)
            raise RuntimeError('Daemon did not start')

        def stop():
            process.terminate()
            assert process.wait(timeout=5) == 0

        password = 'abc+é!'
        replacement = 'replacement password'
        def invite(nick=None):
            args = [str(ROOT / 'webchat'), '--db', db, '--create-registration-url', '--base-url', base]
            if nick:
                args += ['--reset-nick', nick]
            url = subprocess.check_output(args, text=True, timeout=5).strip()
            assert url.startswith(base + '/#register=')
            secret = url.partition('#register=')[2].encode()
            with closing(sqlite3.connect(db)) as connection:
                digests = [row[0] for row in connection.execute('SELECT digest FROM invites')]
                assert hashlib.sha256(secret).digest() in digests
            assert secret not in Path(db).read_bytes()
            wal = Path(db + '-wal')
            if wal.exists():
                assert secret not in wal.read_bytes()
            return url

        def register(browser, nick, url, expected=200, secret=password):
            token = url.split('#register=')[1]
            return browser.request('/api/register', {'nick': nick, 'password': secret, 'token': token}, expected=expected)

        def login(browser, nick, secret=password, expected=200):
            return browser.request('/api/session', {'nick': nick, 'password': secret}, expected=expected)

        try:
            start()
            alice, bob, guest = [Browser(base) for _ in range(3)]
            guest.request('/api/session', expected=401)
            assert guest.last_headers['X-Webchat-Retention-Hours'] == '0'
            guest.request('/api/participants', expected=401)
            guest.request('/api/messages', expected=401)
            guest.request('/api/messages', {'text': 'intruder', 'client_message_id': 'x'}, expected=401)
            login(alice, 'Alice', expected=401)
            first = invite()
            register(alice, 'Alice', first, expected=400, secret='ééééé')
            registered = register(alice, 'Alice', first)
            register(guest, 'Another', first, expected=410)
            a = login(alice, 'ALICE')
            assert a == registered
            other_device = Browser(base)
            assert login(other_device, 'Alice') == a
            assert alice.request('/api/session') == a
            assert other_device.request('/api/session') == a
            other_device.request('/api/logout', {})
            assert alice.request('/api/session') == a
            cookie = next(iter(alice.jar))
            assert cookie.path == '/' and not cookie.domain_specified and not cookie.secure
            assert cookie.has_nonstandard_attr('HttpOnly') and cookie.get_nonstandard_attr('SameSite') == 'Lax'
            assert cookie.expires > time.time() + 86400
            second = invite()
            register(guest, 'aLiCe', second, expected=409)
            for nick in ['', 'a' * 25, '<script>', 'é', 'has space']:
                register(guest, nick, second, expected=400)
            b = register(bob, 'Bob', second)
            assert login(bob, 'Bob') == b
            assert a['id'] != b['id']
            assert alice.request('/api/participants') == [a, b]
            assert bob.request('/api/participants') == [a, b]
            alice.request('/api/participants', {'nick': 'Mallory'}, expected=405)
            login(guest, 'Alice', 'wrong password', expected=401)
            html = '<img src=x onerror=alert(1)> & "quoted"\nhello 🐧'
            m = alice.request('/api/messages', {'text': html, 'client_message_id': 'literal'})
            assert m['text'] == html and isinstance(m['id'], str)
            assert bob.request('/api/messages') == [m]
            n = bob.request('/api/messages', {'text': 'Hi Alice', 'client_message_id': 'reply'})
            assert alice.request('/api/messages?after=' + m['id']) == [n]
            assert alice.request('/api/messages', {'text': html, 'client_message_id': 'literal'}) == m
            alice.request('/api/messages', {'text': 'changed', 'client_message_id': 'literal'}, expected=409)
            alice.request('/api/messages', {'text': 'spoof', 'client_message_id': 'bad', 'sender': 'Bob'}, expected=400)
            alice.request('/api/messages', {'text': 'bad', 'client_message_id': 'bad'}, headers={}, expected=403)
            for raw in [b'text=%00&client_message_id=x', b'text=%ff&client_message_id=x', b'text=%C0%80&client_message_id=x', b'text=%ED%A0%80&client_message_id=x', b'text=%&client_message_id=x', b'text=&client_message_id=x', b'text=++&client_message_id=x', b'text=a&text=b&client_message_id=x']:
                alice.request('/api/messages', raw=raw, expected=400)
            alice.request('/api/messages', {'text': 'é' * 1025, 'client_message_id': 'big'}, expected=400)
            alice.request('/api/messages', raw=b'x' * 9000, expected=413)
            for cursor in ['', '-1', '+1', '1x', '9223372036854775808']:
                alice.request('/api/messages?after=' + urllib.parse.quote(cursor), expected=400)
            for path, local in [('/', 'index.html'), ('/chat.css', 'chat.css'), ('/chat.js', 'chat.js')]:
                assert guest.request(path) == (ROOT / 'web' / local).read_bytes()
            guest.request('/unknown', expected=404)
            # Disconnect Bob, produce enough messages for three cursor pages.
            for i in range(125):
                alice.request('/api/messages', {'text': f'backlog {i}', 'client_message_id': f'page-{i}'})
            cursor = n['id']
            received, sizes = [], []
            while True:
                page = bob.request('/api/messages?after=' + cursor)
                sizes.append(len(page))
                received.extend(page)
                if page:
                    cursor = page[-1]['id']
                if len(page) < 50:
                    break
            assert sizes == [50, 50, 25] and len(received) == 125
            assert [int(x['id']) for x in received] == sorted(int(x['id']) for x in received)
            assert bob.request('/api/messages?after=' + cursor) == []
            assert len(bob.request('/api/messages')) == 50
            # Independent HTTP connections race with the same participant and key.
            token = next(iter(alice.jar)).value
            def duplicate(_):
                return Browser(base).request('/api/messages', {'text': 'once', 'client_message_id': 'concurrent'}, headers={'X-Webchat': '1', 'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': 'webchat_session=' + token})
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(duplicate, range(16)))
            assert len({r['id'] for r in results}) == 1
            stop()
            start()
            assert alice.request('/api/session') == a
            assert bob.request('/api/session') == b
            assert bob.request('/api/participants') == [a, b]
            assert alice.request('/api/messages', {'text': html, 'client_message_id': 'literal'}) == m
            with closing(sqlite3.connect(db)) as connection, connection:
                assert connection.execute('SELECT count(*) FROM messages').fetchone()[0] == 128
                assert connection.execute('SELECT count(*) FROM sessions WHERE length(digest)=32').fetchone()[0] == 2
                assert token.encode() not in Path(db).read_bytes()
            # Simulate upgrading a populated v2 database, preserving identities/history.
            stop()
            with closing(sqlite3.connect(db)) as connection, connection:
                connection.execute('DROP TABLE invites')
                connection.execute('DROP TABLE history_state')
                connection.execute('ALTER TABLE sessions DROP COLUMN expires')
                connection.execute('ALTER TABLE participants DROP COLUMN credential')
                connection.execute('DROP INDEX participants_active_nick')
                connection.execute('ALTER TABLE participants DROP COLUMN retired')
                connection.execute('CREATE UNIQUE INDEX legacy_nick ON participants(nick COLLATE NOCASE)')
                connection.execute('PRAGMA user_version=2')
            start()
            alice.request('/api/session', expected=401)
            login(alice, 'Alice', expected=401)
            register(guest, 'Alice', invite(), expected=409)
            assert register(alice, 'Alice', invite('Alice')) == a
            assert register(bob, 'Bob', invite('Bob')) == b
            assert login(alice, 'Alice') == a
            assert login(bob, 'Bob') == b
            old_reset = invite('Alice')
            alice.request('/api/session', expected=401)
            login(alice, 'Alice', expected=401)
            new_reset = invite('Alice')
            register(alice, 'Alice', old_reset, expected=410)
            register(alice, 'Bob', new_reset, expected=400)
            assert register(alice, 'Alice', new_reset, secret=replacement) == a
            assert login(alice, 'Alice', replacement) == a
            token = next(iter(alice.jar)).value
            expired = invite()
            with closing(sqlite3.connect(db)) as connection, connection:
                connection.execute("UPDATE invites SET expires=unixepoch() WHERE participant_id IS NULL")
            register(guest, 'Expired', expired, expected=410)
            assert alice.request('/api/messages', {'text': html, 'client_message_id': 'literal'}) == m
            payload = bytes(range(256)) * 512 + b'\x00\xff\r\n--looks-like-a-boundary\r\n'
            filename = '<notes> café%.bin'
            guest.upload('no.bin', b'no', 'guest-file', expected=401)
            alice.request('/api/files', raw=b'bad', headers={'Content-Type': 'multipart/form-data; boundary=x'}, expected=403)
            alice.request('/api/files', {'text': 'bad'}, expected=415)
            uploaded = alice.upload(filename, payload, 'file-one')
            assert uploaded['attachment']['filename'] == filename
            assert uploaded['attachment']['size'] == len(payload)
            file_path = '/api/files/' + uploaded['attachment']['id']
            assert bob.request(file_path) == payload
            disposition = bob.last_headers['Content-Disposition']
            assert "filename*=UTF-8''" in disposition and '%C3%A9' in disposition and '<' not in disposition
            guest.request(file_path, expected=401)
            bob.request('/api/files/9223372036854775808', expected=400)
            bob.request('/api/files/0', expected=400)
            bob.request('/api/files/1oops', expected=400)
            bob.request('/api/files/999999', expected=404)
            bob.request('/api/files', expected=405)
            assert alice.upload(filename, payload, 'file-one') == uploaded
            alice.upload(filename, payload + b'x', 'file-one', expected=409)
            alice.upload('renamed.bin', payload, 'file-one', expected=409)
            alice.request('/api/messages', {'text': filename, 'client_message_id': 'file-one'}, expected=409)
            alice.upload('text-key.bin', b'x', 'literal', expected=409)
            for name in ['', '../escape', 'a/b', 'a\\b', '.', '..', 'x' * 256]:
                alice.upload(name, b'x', 'invalid-name', expected=400)
            alice.upload('truncated.bin', b'x', 'truncated', finish=False, expected=400)
            alice.upload('too-big.bin', b'x' * (2 * 1024 * 1024 + 1), 'large', expected=413)
            for parts in [
                [('file', 'a', b'x')],
                [('client_message_id', None, b'no-file')],
                [('client_message_id', None, b'bad'), ('client_message_id', None, b'bad'), ('file', 'a', b'x')],
                [('client_message_id', None, b'bad'), ('file', 'a', b'x'), ('file', 'b', b'y')],
                [('client_message_id', None, b'bad'), ('file', 'a', b'x'), ('sender', None, b'Bob')],
                [('client_message_id', None, b'bad\x00key'), ('file', 'a', b'x')],
            ]:
                alice.multipart(parts, expected=400)
            # Four incomplete uploads occupy bounded buffers but never a DB transaction.
            held = []
            try:
                for i in range(4):
                    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                    conn.putrequest('POST', '/api/files')
                    conn.putheader('Cookie', 'webchat_session=' + token)
                    conn.putheader('X-Webchat', '1')
                    conn.putheader('Content-Type', 'multipart/form-data; boundary=held')
                    conn.putheader('Content-Length', '10000')
                    conn.endheaders()
                    conn.send(b'--held\r\nContent-Disposition: form-data; name="file"; filename="unfinished.bin"\r\n\r\nx')
                    held.append(conn)
                # Barrier: the daemon has processed preceding sockets.
                assert bob.request('/api/session') == b
                alice.upload('busy.bin', b'x', 'busy', expected=503)
                assert alice.request('/api/messages', {'text': html, 'client_message_id': 'literal'}) == m
            finally:
                for conn in held:
                    conn.close()
            assert bob.request('/api/session') == b
            assert alice.upload(filename, payload, 'file-one') == uploaded
            # Many tiny chunked reads exercise boundary splits and lack of Content-Length.
            boundary = 'tiny-chunks'
            chunked = (b'--tiny-chunks\r\nContent-Disposition: form-data; name="file"; filename="chunked.bin"\r\n\r\n' + bytes(range(256)) + b'\r\n--tiny-chunks\r\nContent-Disposition: form-data; name="client_message_id"\r\n\r\nchunked-key\r\n--tiny-chunks--\r\n')
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            try:
                conn.request('POST', '/api/files', body=(chunked[i:i+3] for i in range(0, len(chunked), 3)), headers={'Cookie': 'webchat_session=' + token, 'X-Webchat': '1', 'Content-Type': 'multipart/form-data; boundary=' + boundary}, encode_chunked=True)
                response = conn.getresponse()
                assert response.status == 200, response.read()
                chunked_message = json.loads(response.read())
                assert bob.request('/api/files/' + chunked_message['id']) == bytes(range(256))
            finally:
                conn.close()
            empty = alice.upload('empty.bin', b'', 'empty')
            assert bob.request('/api/files/' + empty['attachment']['id']) == b''
            # Same key concurrently: one attachment and one timeline entry.
            def duplicate_file(_):
                browser = Browser(base)
                for cookie in alice.jar:
                    browser.jar.set_cookie(cookie)
                return browser.upload(filename, payload, 'parallel-file')
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                files = list(pool.map(duplicate_file, range(8)))
            assert len({f['id'] for f in files}) == 1
            last_text_id = str(int(uploaded['id']) - 1)
            timeline = bob.request('/api/messages?after=' + last_text_id)
            assert [x['id'] for x in timeline] == [uploaded['id'], chunked_message['id'], empty['id'], files[0]['id']]
            stop()
            start(quota=1)
            assert bob.request(file_path) == payload
            # New cap is checked atomically, while identical retries still succeed.
            assert alice.upload(filename, payload, 'file-one') == uploaded
            alice.upload('quota.bin', b'q' * (1024 * 1024), 'quota', expected=507)
            stop()
            start()
            maximum = alice.upload('maximum.bin', b'z' * (2 * 1024 * 1024), 'maximum')
            assert bob.request('/api/files/' + maximum['id']) == b'z' * (2 * 1024 * 1024)
            stop()
            start()
            assert bob.request('/api/files/' + maximum['id']) == b'z' * (2 * 1024 * 1024)
            with closing(sqlite3.connect(db)) as connection, connection:
                assert connection.execute('PRAGMA user_version').fetchone()[0] == 5
                assert connection.execute('SELECT count(*) FROM messages').fetchone()[0] == 133
                assert connection.execute('SELECT count(*) FROM attachments').fetchone()[0] == 5
                assert connection.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
            stop()
            with closing(sqlite3.connect(db)) as connection, connection:
                for message, hours in ((uploaded, 49), (empty, 25), (maximum, 13), (chunked_message, 7)):
                    connection.execute(
                        "UPDATE messages SET created=strftime('%Y-%m-%dT%H:%M:%fZ','now',?) WHERE id=?",
                        (f'-{hours} hours', message['id']),
                    )
            start()
            assert bob.request(file_path) == payload
            bob.request('/api/messages')
            revision = int(bob.last_headers['X-Webchat-History-Revision'])
            stop()
            for hours, removed, kept in (
                (48, uploaded, empty), (24, empty, maximum), (12, maximum, chunked_message),
                (6, chunked_message, files[0])
            ):
                start(retention=hours)
                assert bob.request('/api/session') == b
                assert bob.last_headers['X-Webchat-Retention-Hours'] == str(hours)
                bob.request('/api/messages?after=' + maximum['id'])
                revision += 1
                assert int(bob.last_headers['X-Webchat-History-Revision']) == revision
                bob.request('/api/files/' + removed['id'], expected=404)
                bob.request('/api/files/' + kept['id'])
                with closing(sqlite3.connect(db)) as connection:
                    assert connection.execute('SELECT 1 FROM messages WHERE id=?', (removed['id'],)).fetchone() is None
                    assert connection.execute('PRAGMA foreign_key_check').fetchall() == []
                stop()
            start(erase=True)
            assert bob.request('/api/session') == b
            assert bob.request('/api/messages') == []
            assert int(bob.last_headers['X-Webchat-History-Revision']) == revision + 1
            bob.request('/api/files/' + files[0]['id'], expected=404)
            stop()
            cleaned = subprocess.run([str(ROOT / 'webchat'), '--db', db, '--clean'], capture_output=True, text=True, timeout=5)
            assert cleaned.returncode == 0, cleaned.stderr
            assert 'chat history and shared files removed' in cleaned.stderr
            assert subprocess.run([str(ROOT / 'webchat'), '--clean', '--db', db], capture_output=True, timeout=5).returncode == 0
            with closing(sqlite3.connect(db)) as connection, connection:
                assert connection.execute('SELECT count(*) FROM sessions').fetchone()[0] == 0
                assert connection.execute('SELECT count(*) FROM participants').fetchone()[0] == 0
                assert connection.execute('SELECT count(*) FROM messages').fetchone()[0] == 0
                assert connection.execute('SELECT count(*) FROM attachments').fetchone()[0] == 0
                assert connection.execute('PRAGMA foreign_key_check').fetchall() == []
            start()
            alice.request('/api/session', expected=401)
            renewed = register(alice, 'aLiCe', invite())
            assert login(alice, 'Alice') == renewed
            assert alice.request('/api/participants') == [renewed]
            alice.request(file_path, expected=404)
            assert alice.request('/api/messages') == []
            assert alice.request('/api/messages?after=' + last_text_id) == []
            after_clean = alice.request('/api/messages', {'text': 'New history', 'client_message_id': 'after-clean'})
            assert int(after_clean['id']) > int(maximum['id'])
            register(guest, 'ALICE', invite(), expected=409)
            if '--browser' in sys.argv:
                from browser import run
                def purge_browser_message():
                    stop()
                    with closing(sqlite3.connect(db)) as connection, connection:
                        connection.execute("UPDATE messages SET created='2000-01-01T00:00:00.000Z' WHERE text='picker.txt'")
                    start(retention=6)

                def erase_browser_history():
                    subprocess.run([str(ROOT / 'webchat'), '--db', db, '--erase-now'],
                                   check=True, timeout=5)
                    assert process.poll() is None

                run(invite(), purge_browser_message, erase_browser_history)
            erase_path = '/api/messages/erase-mine'
            guest.request(erase_path, {}, expected=401)
            b = register(bob, 'Bob', invite())
            login(bob, 'Bob')
            own_text = alice.request('/api/messages', {'text': 'Alice contribution', 'client_message_id': 'erase-test'})
            own_file = alice.upload('alice.bin', b'alice', 'erase-file')
            keep_text = bob.request('/api/messages', {'text': 'Bob contribution', 'client_message_id': 'erase-test'})
            keep_file = bob.upload('bob.bin', b'bob', 'erase-file')
            bob.request('/api/messages')
            revision = int(bob.last_headers['X-Webchat-History-Revision'])
            alice.request(erase_path, {}, headers={}, expected=403)
            alice.request(erase_path, {'nick': 'Bob'}, expected=400)
            alice.request(erase_path, {})
            for viewer in (alice, bob):
                assert viewer.request('/api/messages') == [keep_text, keep_file]
                assert int(viewer.last_headers['X-Webchat-History-Revision']) == revision + 1
                viewer.request('/api/files/' + own_file['id'], expected=404)
                assert viewer.request('/api/files/' + keep_file['id']) == b'bob'
            assert alice.request('/api/session') == renewed
            with closing(sqlite3.connect(db)) as connection:
                assert connection.execute('SELECT 1 FROM messages WHERE id=?', (own_text['id'],)).fetchone() is None
                assert connection.execute('PRAGMA foreign_key_check').fetchall() == []
            assert bob.request('/api/session') == b
            assert bob.request('/api/messages') == [keep_text, keep_file]
            subprocess.run([str(ROOT / 'webchat'), '--db', db, '--erase-now'], check=True, timeout=5)
            assert process.poll() is None
            assert bob.request('/api/session') == b
            assert bob.request('/api/messages') == []
            assert int(bob.last_headers['X-Webchat-History-Revision']) == revision + 2
            bob.request('/api/files/' + keep_file['id'], expected=404)
            old_cookie = next(iter(alice.jar)).value
            alice.request('/api/logout', {}, headers={}, expected=403)
            alice.request('/api/logout', {})
            alice.request('/api/session', expected=401)
            guest.request('/api/session', headers={'Cookie': 'webchat_session=' + old_cookie}, expected=401)
            shared_link = invite()
            def redeem(nick):
                try:
                    register(Browser(base), nick, shared_link)
                except AssertionError as error:
                    path, actual, expected, _ = error.args[0]
                    assert (path, actual, expected) == ('/api/register', 410, 200)
                    return False
                return True
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                assert sum(pool.map(redeem, ('RaceOne', 'RaceTwo'))) == 1
            admin = [str(ROOT / 'webchat'), '--db', db]
            listing = subprocess.check_output(admin + ['--query-users'], text=True, timeout=5)
            assert 'Bob\tactive' in listing.splitlines()
            historical = bob.upload('keep-after-delete.bin', b'keep', 'delete-user-test')
            subprocess.run(admin + ['--delete-user', 'bOB'], check=True, timeout=5)
            assert process.poll() is None
            bob.request('/api/session', expected=401)
            login(bob, 'Bob', expected=401)
            login(alice, 'Alice')
            assert all(p['nick'] != 'Bob' for p in alice.request('/api/participants'))
            assert alice.request('/api/messages') == [historical]
            assert alice.request('/api/files/' + historical['id']) == b'keep'
            new_bob = register(bob, 'Bob', invite())
            assert new_bob['id'] != b['id']
            reset_link = invite('Bob')
            listing = subprocess.check_output(admin + ['--query-users'], text=True, timeout=5)
            assert 'Bob\tlocked' in listing.splitlines()
            subprocess.run(admin + ['--delete-user', 'Bob'], check=True, timeout=5)
            register(bob, 'Bob', reset_link, expected=410)
            missing = subprocess.run(admin + ['--delete-user', 'Bob'], capture_output=True, timeout=5)
            assert missing.returncode != 0
            assert 'Bob' not in subprocess.check_output(admin + ['--query-users'], text=True, timeout=5)
            print('PASS: password login, invite expiry and concurrent redemption, account reset, chat, migration, binary and empty attachments, size/quota limits, safe downloads, concurrent retries, restart persistence and full database reset')
        finally:
            if process is not None and process.poll() is None:
                stop()

if __name__ == '__main__':
    main()
