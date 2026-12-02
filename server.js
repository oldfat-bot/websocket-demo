import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';

const PORT = Number(process.env.APP_PORT || process.env.PORT || 8080);
const ID = process.env.NODE_ID || '11111111-2222-3333-4444-555555555555';
const UUID = Buffer.from(ID.replace(/-/g, ''), 'hex');
const PATH = '/vless';
const TARGET_HOST = 'example.com';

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

function wsTest(target) {
  return new Promise((resolve) => {
    const out = { target: target.label, ws101: false, handshake: false, exampleStatus: null, snippet: '', error: '' };
    const key = crypto.randomBytes(16).toString('base64');
    const req = 'GET ' + PATH + ' HTTP/1.1\r\nHost: ' + target.hostHeader + '\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n\r\n';
    let sock;
    try {
      sock = target.useTls ? tls.connect(443, target.hostname, { servername: target.hostname }) : net.connect(PORT, '127.0.0.1');
    } catch (e) {
      out.error = String(e && e.message || e);
      resolve(out);
      return;
    }
    let done = false;
    const timer = setTimeout(() => finish('timeout'), 12000);
    let buf = Buffer.alloc(0);
    let stage = 'http';
    const payloads = [];
    let sent = false;
    function sendReq() {
      if (sent) return;
      sent = true;
      try { sock.write(req); } catch (e) { finish(String(e && e.message || e)); }
    }
    function finish(err) {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch (e) {}
      if (err) out.error = err;
      const all = Buffer.concat(payloads);
      if (all.length >= 2) {
        out.handshake = true;
        const httpBuf = all.subarray(2);
        const text = httpBuf.toString('utf8', 0, Math.min(httpBuf.length, 4000));
        const m = text.match(/HTTP\/1\.[01] (\d{3})/);
        if (m) out.exampleStatus = Number(m[1]);
        const idx = text.indexOf('\r\n\r\n');
        out.snippet = (idx === -1 ? text : text.slice(idx + 4)).slice(0, 300);
        out.hasHtml = text.indexOf('<html') !== -1 || text.indexOf('Example Domain') !== -1;
      }
      resolve(out);
    }
    sock.on('error', (e) => finish(String(e && e.message || e)));
    sock.on('connect', sendReq);
    sock.on('secureConnect', sendReq);
    sock.on('data', (chunk) => {
      if (done) return;
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'http') {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const head = buf.subarray(0, idx).toString('utf8');
        out.ws101 = head.indexOf('101') !== -1;
        if (!out.ws101) { finish('no 101, got: ' + head.split('\r\n')[0]); return; }
        buf = buf.subarray(idx + 4);
        stage = 'ws';
        const portBuf = Buffer.alloc(2);
        portBuf.writeUInt16BE(80, 0);
        const header = Buffer.concat([Buffer.from([0]), UUID, Buffer.from([0, 1]), portBuf, Buffer.from([2, TARGET_HOST.length]), Buffer.from(TARGET_HOST)]);
        const body = Buffer.from('GET / HTTP/1.1\r\nHost: ' + TARGET_HOST + '\r\nConnection: close\r\n\r\n');
        try { sock.write(encodeClientFrame(Buffer.concat([header, body]))); } catch (e) { finish(String(e && e.message || e)); return; }
      }
      while (stage === 'ws') {
        const f = parseFrame(buf);
        if (!f) break;
        buf = f.rest;
        if (f.opcode === 2 || f.opcode === 1) payloads.push(f.payload);
        if (f.opcode === 8) { finish(''); return; }
        const total = payloads.reduce((n, b) => n + b.length, 0);
        if (total > 4096) { finish(''); return; }
      }
    });
    sock.on('close', () => { if (!done) finish(payloads.length ? '' : 'closed before data'); });
  });
}

const server = http.createServer((req, res) => {
  if (req.url === '/check') {
    const host = req.headers.host || '';
    const primary = { label: 'wss-public', useTls: true, hostname: host.split(':')[0], hostHeader: host };
    wsTest(primary).then((r1) => {
      if (r1.exampleStatus === 200) {
        sendCheck(r1, null);
      } else {
        wsTest({ label: 'ws-local', useTls: false, hostname: '127.0.0.1', hostHeader: '127.0.0.1:' + PORT }).then((r2) => sendCheck(r1, r2));
      }
    });
    function sendCheck(r1, r2) {
      const ok = (r1.exampleStatus === 200) || (r2 && r2.exampleStatus === 200);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: ok, host: host, path: PATH, primary: r1, fallback: r2 }, null, 2));
    }
    return;
  }
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ok');
});

server.on('upgrade', (req, sock, head) => {
  if (req.url !== PATH) { try { sock.destroy(); } catch (e) {} return; }
  const key = req.headers['sec-websocket-key'];
  if (!key) { try { sock.destroy(); } catch (e) {} return; }
  try {
    sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + wsAccept(key) + '\r\n\r\n');
  } catch (e) { return; }
  handleWs(sock);
  if (head && head.length) sock.emit('data', head);
});

server.on('error', (e) => console.error('server error', e));
process.on('uncaughtException', (e) => console.error('uncaught', e));
server.listen(PORT, () => console.log('listening on ' + PORT));
