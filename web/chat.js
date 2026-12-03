'use strict';
const $ = id => document.getElementById(id);
let cursor = null, polling = false, joined = false, pending = null;
let historyRevision = null;
let delay = 2000, pollTimer = null;
const seen = new Set();
let ownId = null, rosterSnapshot = null;
function renderParticipants(people) {
  const snapshot = JSON.stringify(people);
  if (snapshot === rosterSnapshot) return;
  rosterSnapshot = snapshot;
  const items = people.map(person => {
    const li = document.createElement('li');
    li.textContent = person.nick + (person.id === ownId ? ' (you)' : '');
    if (person.id === ownId) li.classList.add('self');
    return li;
  });
  $('participant-list').replaceChildren(...items);
}
function status(text) { $('status').textContent = text; }
async function api(path, fields, readHistoryRevision = false) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const options = {credentials: 'same-origin', cache: 'no-store', signal: controller.signal};
    if (fields) Object.assign(options, {method: 'POST', headers: {'X-Webchat': '1', 'Content-Type': 'application/x-www-form-urlencoded'}, body: new URLSearchParams(fields).toString()});
    const response = await fetch(path, options);
    const hours = response.headers.get('X-Webchat-Retention-Hours');
    if (hours !== null) {
      $('retention').textContent = hours === '0' ? 'Auto-erase off' : 'Auto-erase: ' + hours + ' h';
      $('retention').hidden = false;
    }
    const body = await response.json();
    if (!response.ok) { const e = new Error(body.error || 'Request failed'); e.code = response.status; throw e; }
    if (readHistoryRevision) return {messages: body, revision: response.headers.get('X-Webchat-History-Revision')};
    return body;
  } finally { clearTimeout(timer); }
}
function render(m) {
  if (seen.has(m.id)) return;
  seen.add(m.id);
  const li = document.createElement('li'), nick = document.createElement('strong');
  const time = document.createElement('time'), text = document.createElement('p');
  nick.textContent = m.nick;
  time.dateTime = m.timestamp;
  time.textContent = new Date(m.timestamp).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'});
  time.title = m.timestamp;
  text.textContent = m.attachment ? 'Shared a file' : m.text;
  if (m.attachment) {
    const link = document.createElement('a');
    link.href = '/api/files/' + m.attachment.id;
    link.download = m.attachment.filename;
    link.textContent = m.attachment.filename + ' · ' + fileSize(m.attachment.size) + ' · Download';
    if (/\.(png|jpe?g)$/i.test(m.attachment.filename)) {
      const preview = document.createElement('img');
      preview.className = 'attachment-preview';
      preview.alt = m.attachment.filename;
      preview.loading = 'lazy';
      preview.addEventListener('error', () => preview.remove(), {once: true});
      preview.src = link.href + '?preview=1';
      text.append(preview);
    }
    link.className = 'attachment-download';
    text.append(link);
  }
  li.append(nick, time, text);
  $('messages').append(li);
  $('messages').scrollTop = $('messages').scrollHeight;
}
function enter(person) {
  joined = true;
  ownId = person.id;
  rosterSnapshot = null;
  $('identity').textContent = person.nick;
  $('logout').hidden = false;
  $('erase-mine').hidden = false;
  status('');
  $('join').hidden = true;
  $('room').hidden = false;
  $('text').focus();
  poll();
}
async function poll() {
  if (polling || !joined) return;
  clearTimeout(pollTimer);
  polling = true;
  try {
    for (;;) {
      const after = cursor === null ? '' : '?after=' + cursor;
      const {messages, revision} = await api('/api/messages' + after, undefined, true);
      if (historyRevision !== null && revision !== historyRevision) {
        historyRevision = revision;
        cursor = null;
        seen.clear();
        $('messages').replaceChildren();
        continue;
      }
      historyRevision = revision;
      for (const m of messages) { render(m); cursor = m.id; }
      // An empty initial history still establishes a cursor for reconnects.
      if (cursor === null) cursor = '0';
      if (messages.length < 50) break;
    }
    renderParticipants(await api('/api/participants'));
    delay = 2000;
    $('connection').textContent = 'Connected';
  } catch (e) {
    if (e.code === 401) {
      joined = false; $('join').hidden = false; $('room').hidden = true;
      $('connection').textContent = '';
      $('identity').textContent = '';
      $('logout').hidden = true;
      $('erase-mine').hidden = true;
      status('Session expired. Log in again.');
    } else { $('connection').textContent = 'Reconnecting…'; delay = Math.min(delay * 2, 30000); }
  } finally {
    polling = false;
    if (joined) pollTimer = setTimeout(poll, delay);
  }
}
const FILE_LIMIT = 2 * 1024 * 1024;
let fileQueue = [], uploading = false, uploadWarnings = '';
function fileSize(bytes) {
  return bytes < 1024 ? bytes + ' B' : bytes < 1024 * 1024 ? (bytes / 1024).toFixed(1) + ' KiB' : (bytes / (1024 * 1024)).toFixed(1) + ' MiB';
}
function sendKey() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}
function showTransferState() {
  const failed = !uploading && fileQueue.length > 0;
  $('upload').hidden = !failed;
  $('discard-files').hidden = !failed;
  $('attach').disabled = uploading || failed;
}
function chooseFiles(files, errors = []) {
  if (!joined || uploading || fileQueue.length) return;
  for (const file of files) {
    if (file.size > FILE_LIMIT) { errors.push(file.name + ': exceeds 2 MiB.'); continue; }
    if (fileQueue.length >= 16) { errors.push('Maximum 16 files at once.'); break; }
    fileQueue.push({file, key: sendKey()});
  }
  uploadWarnings = errors.join(' ');
  $('upload-status').textContent = uploadWarnings;
  if (fileQueue.length) sendFiles();
  else showTransferState();
}
function transfer(entry) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open('POST', '/api/files');
    request.setRequestHeader('X-Webchat', '1');
    request.responseType = 'json'; request.timeout = 30000;
    request.upload.addEventListener('progress', event => {
      const progress = event.lengthComputable ? ' · ' + Math.round(event.loaded / event.total * 100) + '%' : '';
      $('upload-status').textContent = 'Uploading ' + entry.file.name + progress;
    });
    request.addEventListener('load', () => {
      if (request.status >= 200 && request.status < 300) resolve(request.response);
      else reject(new Error(request.response?.error || 'Upload failed (' + request.status + ')'));
    });
    request.addEventListener('error', () => reject(new Error('Connection interrupted')));
    request.addEventListener('timeout', () => reject(new Error('Upload timed out')));
    request.addEventListener('abort', () => reject(new Error('Upload interrupted')));
    const form = new FormData();
    form.append('client_message_id', entry.key);
    form.append('file', entry.file, entry.file.name);
    request.send(form);
  });
}
$('attach').addEventListener('click', () => $('file-picker').click());
$('file-picker').addEventListener('change', event => {
  chooseFiles(event.target.files); event.target.value = '';
});
const clipboardFormats = {
  'image/png': {extension: /\.png$/i, filename: 'pasted-image.png', signature: [137, 80, 78, 71, 13, 10, 26, 10]},
  'image/jpeg': {extension: /\.jpe?g$/i, filename: 'pasted-image.jpg', signature: [255, 216, 255]}
};
$('text').addEventListener('paste', async event => {
  const clipboard = event.clipboardData;
  if (!clipboard || clipboard.getData('text/plain')) return;
  const images = Array.from(clipboard.files).filter(file => file.type.startsWith('image/'));
  if (!images.length) return;
  event.preventDefault();
  if (!joined || uploading || fileQueue.length) {
    status('Finish the current file transfer before pasting an image.');
    return;
  }

  const files = [], errors = [];
  if (images.length > 16) errors.push('Maximum 16 files at once.');
  for (const image of images.slice(0, 16)) {
    const format = clipboardFormats[image.type];
    if (!format) {
      errors.push('Paste a PNG or JPEG image.');
      continue;
    }
    if (image.size > FILE_LIMIT) {
      errors.push('Pasted image exceeds 2 MiB.');
      continue;
    }
    try {
      const header = new Uint8Array(await image.slice(0, format.signature.length).arrayBuffer());
      if (!format.signature.every((byte, index) => byte === header[index])) {
        errors.push('Pasted image does not match its format.');
        continue;
      }
      files.push(format.extension.test(image.name) ? image :
        new File([image], format.filename, {type: image.type}));
    } catch {
      errors.push('Could not read the pasted image.');
    }
  }
  if (uploading || fileQueue.length) {
    status('Finish the current file transfer before pasting an image.');
    return;
  }
  chooseFiles(files, errors);
});
// Prevent the browser from navigating away when files miss the drop zone.
for (const name of ['dragover', 'drop']) {
  window.addEventListener(name, event => {
    if (Array.from(event.dataTransfer.types).includes('Files')) event.preventDefault();
  });
}
$('drop-zone').addEventListener('dragover', event => {
  if (!Array.from(event.dataTransfer.types).includes('Files')) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = uploading ? 'none' : 'copy';
  if (!uploading) $('drop-zone').classList.add('dragging');
});
$('drop-zone').addEventListener('dragleave', event => {
  if (!$('drop-zone').contains(event.relatedTarget)) $('drop-zone').classList.remove('dragging');
});
$('drop-zone').addEventListener('drop', event => {
  event.preventDefault(); $('drop-zone').classList.remove('dragging');
  chooseFiles(event.dataTransfer.files);
});
async function sendFiles() {
  if (uploading || !fileQueue.length) return;
  uploading = true; showTransferState();
  try {
    while (fileQueue.length) {
      const entry = fileQueue[0];
      $('upload-status').textContent = 'Uploading ' + entry.file.name;
      await transfer(entry);
      fileQueue.shift(); poll();
    }
    $('upload-status').textContent = uploadWarnings;
  } catch (error) {
    $('upload-status').textContent = error.message + '. Retry keeps the same file and key. Keep this tab open to retry.';
  } finally { uploading = false; showTransferState(); }
}
$('upload').addEventListener('click', sendFiles);
$('discard-files').addEventListener('click', () => {
  fileQueue = []; uploadWarnings = '';
  $('upload-status').textContent = '';
  showTransferState();
});
$('erase-mine').addEventListener('click', async () => {
  const button = $('erase-mine');
  button.disabled = true;
  try {
    await api('/api/messages/erase-mine', {});
    status('');
    poll();
  } catch (e) {
    status(e.message);
  } finally {
    button.disabled = false;
  }
});
$('logout').addEventListener('click', async () => {
  const button = $('logout');
  button.disabled = true;
  try {
    await api('/api/logout', {});
    location.replace('/');
  } catch (e) {
    status(e.message);
    button.disabled = false;
  }
});
// Opening another invite from the chat URL may only change the fragment.
window.addEventListener('hashchange', () => {
  if (new URLSearchParams(location.hash.slice(1)).has('register')) location.reload();
});
let registrationToken = new URLSearchParams(location.hash.slice(1)).get('register');
if (registrationToken !== null) history.replaceState(null, '', location.pathname + location.search);
function showLogin() {
  registrationToken = null;
  $('auth-submit').textContent = 'Log in';
  $('password').autocomplete = 'current-password';
}
$('nick-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = $('auth-submit');
  button.disabled = true;
  const fields = {nick: $('nick').value, password: $('password').value};
  try {
    if (registrationToken !== null) {
      await api('/api/register', {...fields, token: registrationToken});
      showLogin();
      status('Password set. Log in to continue.');
    } else {
      enter(await api('/api/session', fields));
    }
  } catch (e) {
    if (registrationToken !== null && e.code === 410) showLogin();
    status(e.message);
  } finally {
    button.disabled = false;
    $('password').value = '';
    if (!joined) $('password').focus();
  }
});
const desktopComposer = window.matchMedia('(hover: hover) and (pointer: fine)');
$('text').addEventListener('keydown', event => {
  if (!desktopComposer.matches || event.key !== 'Enter' || event.shiftKey ||
      event.ctrlKey || event.altKey || event.metaKey || event.isComposing ||
      event.keyCode === 229) return;
  event.preventDefault();
  if (!event.repeat && !$('send').disabled) $('send-form').requestSubmit($('send'));
});
$('send-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!pending) {
    const text = $('text').value;
    if (!text.trim() || new TextEncoder().encode(text).length > 2048) { status('Enter a message of at most 2 KiB.'); return; }
    pending = {text, client_message_id: sendKey()};
  }
  $('send').disabled = true; $('text').disabled = true;
  try {
    await api('/api/messages', pending);
    pending = null; $('text').value = ''; $('send').textContent = 'Send';
    $('text').disabled = false; $('text').focus();
    status('');
    // Display only ordered GET results. POST acknowledgements never move the cursor.
    poll();
  } catch (e) {
    status(e.message + '. Retry sends the same message.');
    $('send').textContent = 'Retry send';
  } finally { $('send').disabled = false; }
});
(async () => {
  if (registrationToken !== null) {
    try {
      await api('/api/register/check', {token: registrationToken});
      $('auth-submit').textContent = 'Register';
      $('password').autocomplete = 'new-password';
      status('Enter your nick and a password of at least 6 characters.');
    } catch (e) {
      showLogin();
      status(e.code === 410 ? e.message : 'Could not check the registration link. Open it again to retry.');
    }
  } else {
    try { enter(await api('/api/session')); return; }
    catch (e) { status(e.code === 401 ? '' : 'Unable to connect. Try logging in again.'); }
  }
  $('join').hidden = false;
  $('nick').focus();
})();
