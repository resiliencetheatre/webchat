"""Optional real Firefox smoke test using its built-in Marionette protocol.
No Selenium, geckodriver, Node, or downloaded dependencies required.
"""
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time


def run(registration_url, purge_message, erase_history):
    firefox = shutil.which('firefox')
    if not firefox:
        raise RuntimeError('Firefox is required for --browser')
    with tempfile.TemporaryDirectory(prefix='webchat-firefox-') as directory:
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        profile = Path(directory)
        prefs = {'marionette.port': port, 'network.dns.localDomains': 'webchat.test',
                 'network.proxy.type': 0, 'dom.security.https_only_mode': False,
                 'browser.shell.checkDefaultBrowser': False, 'browser.startup.page': 0,
                 'datareporting.policy.dataSubmissionEnabled': False,
                 'toolkit.telemetry.enabled': False}
        (profile / 'user.js').write_text('\n'.join('user_pref(' + json.dumps(k) + ', ' + json.dumps(v) + ');' for k, v in prefs.items()))
        with (profile / 'firefox.log').open('w') as log:
            process = subprocess.Popen([firefox, '--headless', '--no-remote', '--marionette', '--profile', str(profile)], stdout=log, stderr=log)
            conn = None
            try:
                for _ in range(200):
                    try:
                        conn = socket.create_connection(('127.0.0.1', port), timeout=.2)
                        break
                    except OSError:
                        if process.poll() is not None:
                            raise RuntimeError((profile / 'firefox.log').read_text())
                        time.sleep(.1)
                if conn is None:
                    raise RuntimeError('Firefox Marionette startup timed out: ' + (profile / 'firefox.log').read_text())
                conn.settimeout(20)
                stream = conn.makefile('rb')

                def receive():
                    prefix = bytearray()
                    while True:
                        byte = stream.read(1)
                        if not byte:
                            raise RuntimeError('Firefox closed the connection')
                        if byte == b':':
                            break
                        prefix.extend(byte)
                    return json.loads(stream.read(int(prefix)))

                receive()  # protocol greeting
                sequence = 0

                def command(name, parameters):
                    nonlocal sequence
                    sequence += 1
                    data = json.dumps([0, sequence, name, parameters]).encode()
                    conn.sendall(str(len(data)).encode() + b':' + data)
                    response = receive()
                    assert response[1] == sequence
                    if response[2]:
                        raise RuntimeError(str(response[2]))
                    result = response[3]
                    return result.get('value', result) if isinstance(result, dict) else result

                def script(code):
                    return command('WebDriver:ExecuteScript', {'script': code, 'args': [], 'newSandbox': False})

                def wait(code):
                    for _ in range(100):
                        value = script('return (' + code + ');')
                        if value:
                            return value
                        time.sleep(.1)
                    raise AssertionError('Browser wait timed out: ' + code)

                command('WebDriver:NewSession', {'capabilities': {'alwaysMatch': {}}})
                # A non-localhost name mapped to loopback exercises an insecure HTTP origin.
                command('WebDriver:Navigate', {'url': registration_url.replace('127.0.0.1', 'webchat.test')})
                wait("document.getElementById('auth-submit').textContent === 'Register'")
                assert script('return window.isSecureContext;') is False
                script("document.getElementById('nick').value='BrowserTester'; document.getElementById('password').value='browser test password'; document.getElementById('nick-form').requestSubmit();")
                wait("document.getElementById('status').textContent.includes('Password set')")
                script("document.getElementById('password').value='browser test password'; document.getElementById('nick-form').requestSubmit();")
                wait("!document.getElementById('room').hidden")
                assert script("return location.pathname === '/' && location.hash === '';")
                assert script(r"""
                    const composer = document.getElementById('text');
                    composer.value = 'First line\nSecond line';
                    const pressEnter = options => composer.dispatchEvent(new KeyboardEvent(
                        'keydown', {key: 'Enter', cancelable: true, ...options}
                    ));
                    return pressEnter({shiftKey: true}) &&
                        pressEnter({isComposing: true}) && !pressEnter({});
                """)
                wait(r"Array.from(document.querySelectorAll('#messages p')).some(p => p.textContent === 'First line\nSecond line')")
                script("const transfer = new DataTransfer(); transfer.items.add(new File([new Uint8Array([0,255,17,128,10])], '<sample> café.bin')); document.getElementById('drop-zone').dispatchEvent(new DragEvent('drop', {dataTransfer:transfer,bubbles:true,cancelable:true}));")
                wait("!document.getElementById('attach').disabled && !document.getElementById('upload-status').textContent")
                wait("Array.from(document.querySelectorAll('#messages a')).some(a => a.download === '<sample> café.bin')")
                assert script("return document.querySelectorAll('#messages img, #messages script').length;") == 0
                script("const link=Array.from(document.querySelectorAll('#messages a')).find(a => a.download === '<sample> café.bin'); fetch(link.href).then(r => r.arrayBuffer()).then(b => {window.downloadBytes=Array.from(new Uint8Array(b));});")
                wait('window.downloadBytes')
                assert script('return window.downloadBytes;') == [0, 255, 17, 128, 10]
                script("""
                    const canvas = document.createElement('canvas');
                    canvas.width = canvas.height = 16;
                    for (const [mime, filename] of [['image/png', 'preview.png'], ['image/jpeg', 'preview.jpg']]) {
                        window[filename] = new Promise(resolve => canvas.toBlob(resolve, mime));
                    }
                """)
                for filename in ('preview.png', 'preview.jpg'):
                    script(f"""
                        window[{filename!r}].then(blob => {{
                            const transfer = new DataTransfer();
                            transfer.items.add(new File([blob], {filename!r}));
                            const picker = document.getElementById('file-picker');
                            picker.files = transfer.files;
                            picker.dispatchEvent(new Event('change'));
                        }});
                    """)
                    wait(f"Array.from(document.querySelectorAll('.attachment-preview')).some(img => img.alt === {filename!r} && img.naturalWidth === 16)")
                    assert script(f"return Array.from(document.querySelectorAll('#messages a')).some(a => a.download === {filename!r} && !a.search);")
                script("""
                    window['preview.png'].then(blob => {
                        const composer = document.getElementById('text');
                        composer.value = 'Draft stays here';
                        const clipboard = new DataTransfer();
                        clipboard.items.add(new File([blob], 'image', {type: 'image/png'}));
                        const event = new Event('paste', {cancelable: true, bubbles: true});
                        Object.defineProperty(event, 'clipboardData', {value: clipboard});
                        composer.dispatchEvent(event);
                    });
                """)
                wait("Array.from(document.querySelectorAll('.attachment-preview')).some(img => img.alt === 'pasted-image.png' && img.naturalWidth === 16)")
                assert script("return document.getElementById('text').value === 'Draft stays here';")
                script("""
                    const clipboard = new DataTransfer();
                    clipboard.items.add(new File(['not a PNG'], 'invalid.png', {type: 'image/png'}));
                    const event = new Event('paste', {cancelable: true, bubbles: true});
                    Object.defineProperty(event, 'clipboardData', {value: clipboard});
                    document.getElementById('text').dispatchEvent(event);
                """)
                wait("document.getElementById('upload-status').textContent.includes('does not match')")
                # Lose one successful acknowledgement: Retry must reuse the original key.
                script("window.dropAckOnce=true; const OriginalXHR=window.XMLHttpRequest; window.XMLHttpRequest=class extends OriginalXHR { addEventListener(type, listener, options) { if(type==='load') return super.addEventListener(type, event => { if(window.dropAckOnce && this.status===200) {window.dropAckOnce=false; this.dispatchEvent(new Event('error'));} else listener.call(this,event); }, options); return super.addEventListener(type,listener,options); } }; const transfer=new DataTransfer(); transfer.items.add(new File(['retry bytes'], 'retry.bin')); document.getElementById('drop-zone').dispatchEvent(new DragEvent('drop',{dataTransfer:transfer,bubbles:true,cancelable:true})); ")
                wait("document.getElementById('upload-status').textContent.includes('Connection interrupted')")
                assert script("return !document.getElementById('upload').hidden;")
                script("document.getElementById('upload').click();")
                wait("!document.getElementById('attach').disabled && !document.getElementById('upload-status').textContent")
                script("fetch('/api/messages').then(r => r.json()).then(messages => {window.retryCount=messages.filter(m => m.attachment?.filename==='retry.bin').length;});")
                wait('window.retryCount === 1')
                # Selection sends immediately, without a second send button.
                script("const transfer=new DataTransfer(); transfer.items.add(new File(['picker bytes'], 'picker.txt')); document.getElementById('file-picker').files=transfer.files; document.getElementById('file-picker').dispatchEvent(new Event('change'));")
                wait("!document.getElementById('attach').disabled && !document.getElementById('upload-status').textContent")
                wait("Array.from(document.querySelectorAll('#messages a')).some(a => a.download === 'picker.txt')")
                assert script("return document.getElementById('file-queue') === null && document.getElementById('upload').hidden;")
                # Client-side size validation, without opening a system dialog.
                script("const transfer = new DataTransfer(); transfer.items.add(new File([new Uint8Array(2097153)], 'oversized.bin')); document.getElementById('file-picker').files=transfer.files; document.getElementById('file-picker').dispatchEvent(new Event('change')); ")
                assert script("return document.getElementById('upload').hidden;")
                assert script("return document.getElementById('upload-status').textContent.includes('exceeds 2 MiB');")
                command('WebDriver:SetWindowRect', {'width': 500, 'height': 900})
                assert script('return document.documentElement.scrollWidth <= window.innerWidth;')
                script("document.getElementById('text').value='Keep this draft';")
                assert script("return document.getElementById('retention').textContent === 'Auto-erase off';")
                purge_message()
                wait("document.getElementById('retention').textContent === 'Auto-erase: 6 h'")
                wait("!Array.from(document.querySelectorAll('#messages a')).some(a => a.download === 'picker.txt')")
                wait("Array.from(document.querySelectorAll('#messages a')).some(a => a.download === 'preview.png')")
                assert script("return document.getElementById('text').value === 'Keep this draft';")
                erase_history()
                wait("document.getElementById('messages').children.length === 0")
                assert script("return document.getElementById('text').value === 'Keep this draft';")
                script("document.getElementById('logout').click();")
                wait("!document.getElementById('join').hidden && document.getElementById('room').hidden")
                assert script("return location.pathname === '/' && location.hash === '';")
                command('WebDriver:Navigate', {'url': registration_url.replace('127.0.0.1', 'webchat.test')})
                wait("!document.getElementById('join').hidden")
                wait("document.getElementById('auth-submit').textContent === 'Log in' && document.getElementById('status').textContent.includes('already used')")
                command('WebDriver:DeleteSession', {})
                stream.close()
                print('PASS: Firefox insecure HTTP, drop upload, binary download, literal filename, retry after lost acknowledgement, picker size check and narrow layout')
            finally:
                if conn is not None:
                    conn.close()
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
