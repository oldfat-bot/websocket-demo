import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.APP_PORT || process.env.PORT || 8080);
const ID = process.env.NODE_ID || '11111111-2222-3333-4444-555555555555';
const UUID = Buffer.from(ID.replace(/-/g, ''), 'hex');
const PATH = process.env.VLESS_PATH || '/vless';
const TARGET_HOST = 'example.com';

// ---- VNC relay (additive; VLESS path/UUID/entry untouched) ----
// Browser (noVNC) <-> this relay <-> local relay-client <-> x11vnc.
// Pure byte piping over WebSocket; the relay never parses RFB.
// Token is required on both sides; unset VNC_RELAY_TOKEN disables the relay.
const RELAY_TOKEN = process.env.VNC_RELAY_TOKEN || '';
const RELAY_PATH = '/vnc-relay';
const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const NOVNC_DIR = path.join(ROOT_DIR, 'public', 'novnc');

function wsAccept(key) {
  return crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}

function encodeFrame(data, opcode) {
  const op = opcode === undefined ? 2 : opcode;
  const len = data.length;
  let head;
  if (len < 126) {
    head = Buffer.alloc(2);
    head[1] = len;
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = 0x80 | op;
  return Buffer.concat([head, data]);
}

function encodeClientFrame(data) {
  const mask = crypto.randomBytes(4);
  const len = data.length;
  let head;
  if (len < 126) {
    head = Buffer.alloc(2);
    head[1] = 0x80 | len;
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[1] = 0x80 | 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[1] = 0x80 | 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = 0x82;
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = data[i] ^ mask[i & 3];
  return Buffer.concat([head, mask, masked]);
}

function parseFrame(buf) {
  if (buf.length < 2) return null;
  const fin = (buf[0] & 0x80) !== 0;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let off = 2;
  if (len === 126) {
    if (buf.length < 4) return null;
    len = buf.readUInt16BE(2);
    off = 4;
  } else if (len === 127) {
    if (buf.length < 10) return null;
    const big = buf.readBigUInt64BE(2);
    if (big > BigInt(268435456)) return null;
    len = Number(big);
    off = 10;
  }
  const maskLen = masked ? 4 : 0;
  if (buf.length < off + maskLen + len) return null;
  let payload = buf.subarray(off + maskLen, off + maskLen + len);
  if (masked) {
    const mask = buf.subarray(off, off + 4);
    const out = Buffer.alloc(len);
    for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
    payload = out;
  }
  return { fin: fin, opcode: opcode, payload: payload, rest: buf.subarray(off + maskLen + len) };
}

function handleWs(sock) {
  let buf = Buffer.alloc(0);
  let msgBuf = Buffer.alloc(0);
  let pending = Buffer.alloc(0);
  let tcp = null;
  let headerDone = false;
  let ver = 0;
  let firstSent = false;
  let closed = false;

  function closeAll() {
    if (closed) return;
    closed = true;
    try { if (tcp) tcp.destroy(); } catch (e) {}
    try { sock.destroy(); } catch (e) {}
  }

  function tryHeader() {
    if (headerDone) {
      if (pending.length) {
        const d = pending;
        pending = Buffer.alloc(0);
        if (tcp && !tcp.destroyed) tcp.write(d);
      }
      return;
    }
    if (pending.length < 18) return;
    if (!pending.subarray(1, 17).equals(UUID)) { closeAll(); return; }
    const addLen = pending[17];
    let p = 18 + addLen;
    if (pending.length < p + 4) return;
    const cmd = pending[p];
    p += 1;
    if (cmd !== 1) { closeAll(); return; }
    const port = pending.readUInt16BE(p);
    p += 2;
    const atype = pending[p];
    p += 1;
    let host = '';
    if (atype === 1) {
      if (pending.length < p + 4) return;
      host = Array.from(pending.subarray(p, p + 4)).join('.');
      p += 4;
    } else if (atype === 2) {
      if (pending.length < p + 1) return;
      const l = pending[p];
      p += 1;
      if (pending.length < p + l) return;
      host = pending.subarray(p, p + l).toString('utf8');
      p += l;
    } else if (atype === 3) {
      if (pending.length < p + 16) return;
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push(pending.readUInt16BE(p + i).toString(16));
      host = parts.join(':');
      p += 16;
    } else {
      closeAll();
      return;
    }
    ver = pending[0];
    const rest = pending.subarray(p);
    pending = Buffer.alloc(0);
    headerDone = true;
    tcp = net.connect(port, host);
    tcp.on('error', closeAll);
    tcp.on('close', closeAll);
    tcp.on('data', (chunk) => {
      if (closed) return;
      let out = chunk;
      if (!firstSent) {
        firstSent = true;
        out = Buffer.concat([Buffer.from([ver, 0]), chunk]);
      }
      try { sock.write(encodeFrame(out, 2)); } catch (e) {}
    });
    if (rest.length) tcp.write(rest);
  }

  sock.on('error', closeAll);
  sock.on('close', closeAll);
  sock.on('data', (chunk) => {
    if (closed) return;
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      const f = parseFrame(buf);
      if (!f) break;
      buf = f.rest;
      if (f.opcode === 9) {
        try { sock.write(encodeFrame(f.payload, 10)); } catch (e) {}
        continue;
      }
      if (f.opcode === 8) { closeAll(); return; }
      msgBuf = Buffer.concat([msgBuf, f.payload]);
      if (f.fin) {
        const m = msgBuf;
        msgBuf = Buffer.alloc(0);
        pending = Buffer.concat([pending, m]);
        tryHeader();
        if (closed) return;
      }
    }
  });
}

// ---- VNC relay: one desktop connection + one browser connection, byte-piped ----
let relayDesktop = null;
let relayBrowser = null;

function makeRelaySide(sock, role) {
  const side = { sock, role, buf: Buffer.alloc(0), msgBuf: Buffer.alloc(0), closed: false, peer: null, pending: Buffer.alloc(0) };
  // Keepalive: the Amverum ingress kills idle WebSocket connections after
  // ~50s (1006). Ping every 20s so neither side ever idles out.
  side.pingTimer = setInterval(() => {
    if (side.closed) return;
    try { sock.write(encodeFrame(Buffer.alloc(0), 9)); } catch (e) {}
  }, 20000);
  function closeAll() {
    if (side.closed) return;
    side.closed = true;
    clearInterval(side.pingTimer);
    const peer = side.peer;
    side.peer = null;
    if (peer && !peer.closed) {
      peer.closed = true;
      peer.peer = null;
      clearInterval(peer.pingTimer);
      try { peer.sock.destroy(); } catch (e) {}
    }
    try { sock.destroy(); } catch (e) {}
    if (role === 'desktop' && relayDesktop === side) relayDesktop = null;
    if (role === 'browser' && relayBrowser === side) relayBrowser = null;
  }
  side.closeAll = closeAll;
  sock.on('error', closeAll);
  sock.on('close', closeAll);
  sock.on('data', (chunk) => {
    if (side.closed) return;
    side.buf = Buffer.concat([side.buf, chunk]);
    while (true) {
      const f = parseFrame(side.buf);
      if (!f) break;
      side.buf = f.rest;
      if (f.opcode === 9) { try { sock.write(encodeFrame(f.payload, 10)); } catch (e) {} continue; }
      if (f.opcode === 8) { closeAll(); return; }
      side.msgBuf = Buffer.concat([side.msgBuf, f.payload]);
      if (f.fin) {
        const m = side.msgBuf;
        side.msgBuf = Buffer.alloc(0);
        const peer = side.peer;
        if (peer && !peer.closed) {
          try { peer.sock.write(encodeFrame(m, f.opcode === 1 ? 1 : 2)); } catch (e) {}
        } else {
          // No peer yet (RFB is server-speaks-first: x11vnc sends its version
          // as soon as the desktop connects). Hold it for the peer that pairs later.
          side.pending = Buffer.concat([side.pending, m]);
        }
      }
    }
  });
  return side;
}

// Pair a waiting browser with a (re)connected desktop, flushing anything
// the desktop already sent (x11vnc's RFB version string).
function pairSides() {
  if (!relayDesktop || relayDesktop.closed || !relayBrowser || relayBrowser.closed) return;
  if (relayDesktop.peer || relayBrowser.peer) return;
  relayBrowser.peer = relayDesktop;
  relayDesktop.peer = relayBrowser;
  for (const [from, to] of [[relayDesktop, relayBrowser], [relayBrowser, relayDesktop]]) {
    if (from.pending.length) {
      const m = from.pending;
      from.pending = Buffer.alloc(0);
      try { to.sock.write(encodeFrame(m, 2)); } catch (e) {}
    }
  }
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url || '/', 'http://x');
  // Shortcut: /vnc -> noVNC page prefilled with the relay URL (token from env)
  // NOTE: noVNC's host defaults to '' so it resolves `path` relative to the
  // page URL (/novnc/vnc.html) -> wss://host/novnc/vnc-relay (wrong). Pass
  // host explicitly so it builds the absolute wss://host/vnc-relay URL.
  if (u.pathname === '/vnc' && RELAY_TOKEN) {
    const target = '/novnc/vnc.html?path=' + encodeURIComponent('vnc-relay?role=browser&token=' + RELAY_TOKEN) + '&host=' + encodeURIComponent(req.headers.host || '') + '&autoconnect=1&reconnect=1&reconnect_delay=3';
    res.writeHead(302, { Location: target });
    res.end();
    return;
  }
  // Static noVNC files (additive; the plain 'ok' root is untouched)
  if (u.pathname === '/novnc' || u.pathname === '/novnc/') {
    res.writeHead(302, { Location: '/novnc/vnc.html' });
    res.end();
    return;
  }
  if (u.pathname.startsWith('/novnc/')) {
    const rel = decodeURIComponent(u.pathname.slice('/novnc/'.length));
    const file = path.normalize(path.join(NOVNC_DIR, rel));
    if (!file.startsWith(NOVNC_DIR)) { res.writeHead(403); res.end('forbidden'); return; }
    fs.readFile(file, (err, data) => {
      if (err) { res.writeHead(404); res.end('not found'); return; }
      const ext = path.extname(file).toLowerCase();
      const mime = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.map': 'application/json' }[ext] || 'application/octet-stream';
      res.writeHead(200, { 'content-type': mime });
      res.end(data);
    });
    return;
  }
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ok');
});

server.on('upgrade', (req, sock, head) => {
  const u = new URL(req.url || '/', 'http://x');
  const key = req.headers['sec-websocket-key'];
  if (!key) { try { sock.destroy(); } catch (e) {} return; }
  // VNC relay branch (additive). Also accept /novnc/vnc-relay: noVNC with an
  // empty host resolves `path` relative to /novnc/vnc.html, so a directly
  // opened page URL connects here instead of /vnc-relay.
  if (u.pathname === RELAY_PATH || u.pathname === '/novnc' + RELAY_PATH) {
    const token = u.searchParams.get('token') || '';
    const role = u.searchParams.get('role') || '';
    if (!RELAY_TOKEN || token !== RELAY_TOKEN || (role !== 'desktop' && role !== 'browser')) {
      try { sock.destroy(); } catch (e) {} return;
    }
    try {
      sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + wsAccept(key) + '\r\n\r\n');
    } catch (e) { return; }
    if (role === 'desktop') {
      if (relayDesktop && !relayDesktop.closed) {
        try { relayDesktop.sock.destroy(); } catch (e) {}
      }
      relayDesktop = makeRelaySide(sock, 'desktop');
      pairSides(); // a browser may already be waiting
    } else {
      if (relayBrowser && !relayBrowser.closed) { try { sock.destroy(); } catch (e) {} return; } // one browser at a time
      relayBrowser = makeRelaySide(sock, 'browser');
      pairSides(); // pairs at once if a desktop is up, else waits for it
    }
    if (head && head.length) sock.emit('data', head);
    return;
  }
  if (req.url !== PATH) { try { sock.destroy(); } catch (e) {} return; }
  try {
    sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + wsAccept(key) + '\r\n\r\n');
  } catch (e) { return; }
  handleWs(sock);
  if (head && head.length) sock.emit('data', head);
});

server.on('error', (e) => console.error('server error', e));
process.on('uncaughtException', (e) => console.error('uncaught', e));
server.listen(PORT, () => console.log('listening on ' + PORT));
