#!/usr/bin/env node
// quick-wisp: a single-file, zero-dependency Wisp v1 server for Node.js,
// plus a CORS proxy (/https://site/...) and an HTTPS (CONNECT) forward proxy.
// Protocol: https://github.com/MercuryWorkshop/wisp-protocol
//
//   curl -fsSL https://cdn.jsdelivr.net/gh/ltorl/quick-wisp/wisp.js | node
//   curl -fsSL https://cdn.jsdelivr.net/gh/ltorl/quick-wisp/wisp.js | node - --port 8080
//
// Options (flags or env): --port/PORT (default 8080), --host/HOST (default 0.0.0.0),
//   TLS_CERT + TLS_KEY (paths to PEM files) to serve over https/wss.
'use strict';

const http = require('http');
const https = require('https');
const net = require('net');
const dgram = require('dgram');
const dns = require('dns');
const crypto = require('crypto');
const os = require('os');
const fs = require('fs');

// ---------- config ----------
const argv = process.argv.slice(2);
function arg(name) {
  const i = argv.indexOf('--' + name);
  if (i !== -1 && argv[i + 1] !== undefined) return argv[i + 1];
  const eq = argv.find((a) => a.startsWith('--' + name + '='));
  return eq ? eq.slice(name.length + 3) : undefined;
}
const bare = argv.find((a) => /^\d+$/.test(a));
const PORT = parseInt(arg('port') || bare || process.env.PORT || '8080', 10);
const HOST = arg('host') || process.env.HOST || '0.0.0.0';
const TLS_CERT = arg('cert') || process.env.TLS_CERT;
const TLS_KEY = arg('key') || process.env.TLS_KEY;

const BUFFER = 128;                 // packets the server buffers per TCP stream
const MAX_FRAME = 16 * 1024 * 1024; // max websocket message size
const CONNECT_TIMEOUT = 10000;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

// ---------- wisp constants ----------
const CONNECT = 0x01, DATA = 0x02, CONTINUE = 0x03, CLOSE = 0x04;
const TCP = 0x01, UDP = 0x02;
const R = {
  UNKNOWN: 0x01, VOLUNTARY: 0x02, NETWORK: 0x03,
  INVALID: 0x41, UNREACHABLE: 0x42, TIMEOUT: 0x43, REFUSED: 0x44,
};

function errReason(err) {
  switch (err && err.code) {
    case 'ENOTFOUND': case 'EAI_AGAIN': case 'EHOSTUNREACH': case 'ENETUNREACH': return R.UNREACHABLE;
    case 'ECONNREFUSED': return R.REFUSED;
    case 'ETIMEDOUT': return R.TIMEOUT;
    case 'ERR_SOCKET_BAD_PORT': case 'ERR_INVALID_ARG_VALUE': return R.INVALID;
    default: return R.NETWORK;
  }
}

// ---------- minimal websocket (RFC 6455) ----------
class WebSocket {
  constructor(sock) {
    this.sock = sock;
    this.chunks = [];
    this.size = 0;
    this.frags = [];
    this.fragOp = 0;
    this.closed = false;
    this.onmessage = () => {};
    this.onclose = () => {};
    this.ondrain = () => {};
    sock.setNoDelay(true);
    sock.setKeepAlive(true, 30000);
    sock.on('data', (d) => this.feed(d));
    sock.on('drain', () => this.ondrain());
    sock.on('error', () => sock.destroy());
    sock.on('close', () => this.finish());
  }

  feed(d) {
    if (this.closed) return;
    this.chunks.push(d);
    this.size += d.length;
    while (!this.closed && this.parse());
  }

  peek(n) {
    if (this.chunks[0].length < n && this.chunks.length > 1) {
      this.chunks = [Buffer.concat(this.chunks, this.size)];
    }
    return this.chunks[0];
  }

  take(n) {
    if (n === 0) return Buffer.alloc(0);
    const b = this.peek(n);
    const out = b.subarray(0, n);
    if (b.length === n) this.chunks.shift();
    else this.chunks[0] = b.subarray(n);
    this.size -= n;
    return out;
  }

  parse() {
    if (this.size < 2) return false;
    let b = this.peek(Math.min(this.size, 14));
    const fin = b[0] & 0x80, op = b[0] & 0x0f, masked = b[1] & 0x80;
    let len = b[1] & 0x7f, off = 2;
    if (len === 126) {
      if (b.length < 4) return false;
      len = b.readUInt16BE(2); off = 4;
    } else if (len === 127) {
      if (b.length < 10) return false;
      if (b.readUInt32BE(2) !== 0) return this.close(1009);
      len = b.readUInt32BE(6); off = 10;
    }
    if (len > MAX_FRAME) return this.close(1009);
    const hdr = off + (masked ? 4 : 0);
    if (this.size < hdr + len) return false;

    const head = Buffer.from(this.take(hdr));
    const payload = Buffer.from(this.take(len)); // own copy, safe to unmask in place
    if (masked) {
      const m = head.subarray(off, off + 4);
      for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3];
    }

    if (op === 0x8) return this.close(1000), false;
    if (op === 0x9) { this.frame(0xA, [payload]); return true; }
    if (op === 0xA) return true;
    if (op !== 0x0 && op !== 0x1 && op !== 0x2) return this.close(1002);

    if (op !== 0) { this.frags = []; this.fragOp = op; }
    this.frags.push(payload);
    if (fin) {
      const msg = this.frags.length === 1 ? this.frags[0] : Buffer.concat(this.frags);
      this.frags = [];
      if (this.fragOp === 0x2) this.onmessage(msg);
    }
    return true;
  }

  frame(op, parts) {
    if (this.closed || this.sock.destroyed) return false;
    let len = 0;
    for (const p of parts) len += p.length;
    let h;
    if (len < 126) { h = Buffer.allocUnsafe(2); h[1] = len; }
    else if (len < 65536) { h = Buffer.allocUnsafe(4); h[1] = 126; h.writeUInt16BE(len, 2); }
    else { h = Buffer.allocUnsafe(10); h[1] = 127; h.writeUInt32BE(0, 2); h.writeUInt32BE(len, 6); }
    h[0] = 0x80 | op;
    this.sock.cork();
    this.sock.write(h);
    let ok = true;
    for (const p of parts) ok = this.sock.write(p);
    this.sock.uncork();
    return ok;
  }

  send(parts) { return this.frame(0x2, parts); }

  close(code) {
    if (this.closed) return false;
    const c = Buffer.allocUnsafe(2);
    c.writeUInt16BE(code || 1000);
    this.frame(0x8, [c]);
    this.sock.end();
    this.finish();
    return false;
  }

  finish() {
    if (this.closed) return;
    this.closed = true;
    this.chunks = [];
    this.onclose();
  }
}

// ---------- wisp server ----------
function packetHeader(type, id, extra) {
  const h = Buffer.allocUnsafe(5 + (extra || 0));
  h[0] = type;
  h.writeUInt32LE(id >>> 0, 1);
  return h;
}

function handleWisp(ws) {
  const streams = new Map();
  const paused = new Set();

  const sendContinue = (id, n) => {
    const p = packetHeader(CONTINUE, id, 4);
    p.writeUInt32LE(n, 5);
    ws.send([p]);
  };
  const sendClose = (id, reason) => {
    const p = packetHeader(CLOSE, id, 1);
    p[5] = reason;
    ws.send([p]);
  };
  const sendData = (id, data, s) => {
    const ok = ws.send([packetHeader(DATA, id), data]);
    if (!ok && s && s.type === TCP && !s.sock.isPaused()) {
      s.sock.pause();
      paused.add(s);
    }
  };

  const closeStream = (id, reason, notify) => {
    const s = streams.get(id);
    if (!s) return;
    streams.delete(id);
    paused.delete(s);
    s.closed = true;
    try { s.sock.destroy ? s.sock.destroy() : s.sock.close(); } catch {}
    if (notify) sendClose(id, reason);
  };

  ws.ondrain = () => {
    for (const s of paused) if (!s.closed) s.sock.resume();
    paused.clear();
  };

  ws.onclose = () => {
    for (const id of [...streams.keys()]) closeStream(id, R.UNKNOWN, false);
  };

  function openTcp(id, host, port) {
    const sock = net.connect({ host, port });
    const s = { type: TCP, sock, recv: 0, waiting: false, closed: false };
    streams.set(id, s);
    sock.setNoDelay(true);
    sock.setTimeout(CONNECT_TIMEOUT, () => {
      closeStream(id, R.TIMEOUT, true);
    });
    sock.once('connect', () => sock.setTimeout(0));
    sock.on('data', (d) => { if (!s.closed) sendData(id, d, s); });
    sock.on('error', (err) => { if (!s.closed) closeStream(id, errReason(err), true); });
    sock.on('close', () => { if (!s.closed) closeStream(id, R.VOLUNTARY, true); });
  }

  function openUdp(id, host, port) {
    const s = { type: UDP, sock: null, queue: [], ready: false, closed: false };
    streams.set(id, s);
    dns.lookup(host, (err, addr, family) => {
      if (s.closed) return;
      if (err) return closeStream(id, errReason(err), true);
      const sock = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
      s.sock = sock;
      sock.on('error', (e) => { if (!s.closed) closeStream(id, errReason(e), true); });
      sock.on('message', (m) => { if (!s.closed) sendData(id, m, s); });
      sock.connect(port, addr, () => {
        if (s.closed) return;
        s.ready = true;
        for (const q of s.queue) sock.send(q);
        s.queue = null;
      });
    });
  }

  ws.onmessage = (msg) => {
    if (msg.length < 5) return;
    const type = msg[0];
    const id = msg.readUInt32LE(1);
    const payload = msg.subarray(5);

    if (type === CONNECT) {
      if (id === 0 || payload.length < 3) return sendClose(id, R.INVALID);
      if (streams.has(id)) closeStream(id, R.VOLUNTARY, false);
      const stype = payload[0];
      const port = payload.readUInt16LE(1);
      let host = payload.subarray(3).toString('utf8').trim();
      if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
      if (!host || port === 0 || (stype !== TCP && stype !== UDP)) return sendClose(id, R.INVALID);
      try {
        if (stype === TCP) openTcp(id, host, port);
        else openUdp(id, host, port);
      } catch (err) {
        if (streams.has(id)) closeStream(id, errReason(err), true);
        else sendClose(id, errReason(err));
      }
      return;
    }

    const s = streams.get(id);
    if (!s) return;

    if (type === DATA) {
      if (s.type === UDP) {
        if (s.ready) s.sock.send(payload);
        else s.queue.push(payload);
        return;
      }
      s.sock.write(payload);
      if (++s.recv >= BUFFER / 2 && !s.waiting) {
        if (s.sock.writableNeedDrain) {
          s.waiting = true;
          s.sock.once('drain', () => {
            s.waiting = false;
            if (!s.closed) { s.recv = 0; sendContinue(id, BUFFER); }
          });
        } else {
          s.recv = 0;
          sendContinue(id, BUFFER);
        }
      }
    } else if (type === CLOSE) {
      closeStream(id, payload[0] || R.VOLUNTARY, false);
    }
  };

  // initial CONTINUE on stream 0 tells the client the per-stream buffer size
  sendContinue(0, BUFFER);
}

// ---------- http(s) server ----------
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS',
  'access-control-expose-headers': '*',
  'access-control-max-age': '86400',
};
const HOP = new Set([
  'host', 'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'origin', 'referer',
]);

// CORS proxy target: /https://example.com/x, /?url=https://example.com/x,
// or an absolute-form request from a client using this as a plain http proxy.
function proxyTarget(req) {
  const raw = req.url || '/';
  let m = raw.match(/^\/?(https?):\/+(.+)$/i);
  if (m) return m[1].toLowerCase() + '://' + m[2];
  const q = raw.indexOf('?');
  if (q !== -1) {
    const u = new URLSearchParams(raw.slice(q)).get('url');
    if (u && /^https?:\/\//i.test(u)) return u;
  }
  return null;
}

function onRequest(req, res) {
  const target = proxyTarget(req);

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      ...CORS,
      'access-control-allow-headers': req.headers['access-control-request-headers'] || '*',
    });
    return res.end();
  }

  if (!target) {
    res.writeHead(200, { ...CORS, 'content-type': 'text/plain; charset=utf-8', 'content-length': 2 });
    return res.end(':D');
  }

  let url;
  try { url = new URL(target); } catch {
    res.writeHead(400, { ...CORS, 'content-type': 'text/plain' });
    return res.end('bad url');
  }

  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) headers[k] = v;
  headers.host = url.host;

  const lib = url.protocol === 'https:' ? https : http;
  const up = lib.request(url, { method: req.method, headers }, (ures) => {
    const out = {};
    for (const [k, v] of Object.entries(ures.headers)) {
      if (HOP.has(k) || k.startsWith('access-control-')) continue;
      out[k] = v;
    }
    if (ures.headers.location) {
      try { out.location = '/' + new URL(ures.headers.location, url).href; } catch {}
    }
    res.writeHead(ures.statusCode, ures.statusMessage, { ...out, ...CORS });
    ures.pipe(res);
  });
  up.setTimeout(30000, () => up.destroy(new Error('upstream timed out')));
  up.on('error', (err) => {
    if (res.headersSent) return res.destroy();
    res.writeHead(502, { ...CORS, 'content-type': 'text/plain' });
    res.end('proxy error: ' + err.message);
  });
  req.on('aborted', () => up.destroy());
  req.pipe(up);
}

// HTTPS forward proxy: CONNECT host:port tunnels (browser / curl -x proxy setting).
function onConnect(req, sock, head) {
  const m = String(req.url).match(/^\[?([^\]]+?)\]?:(\d+)$/);
  if (!m) return sock.end('HTTP/1.1 400 Bad Request\r\n\r\n');
  const up = net.connect(+m[2], m[1], () => {
    sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) up.write(head);
    up.pipe(sock);
    sock.pipe(up);
  });
  up.setTimeout(CONNECT_TIMEOUT, () => up.destroy());
  up.once('connect', () => up.setTimeout(0));
  up.on('error', () => {
    if (sock.writable) sock.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');
    else sock.destroy();
  });
  up.on('close', () => sock.destroy());
  sock.on('error', () => up.destroy());
  sock.on('close', () => up.destroy());
}

function onUpgrade(req, sock, head) {
  const key = req.headers['sec-websocket-key'];
  if (!key || String(req.headers.upgrade).toLowerCase() !== 'websocket') {
    sock.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    return;
  }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  const lines = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    'Sec-WebSocket-Accept: ' + accept,
  ];
  const proto = req.headers['sec-websocket-protocol'];
  if (proto) lines.push('Sec-WebSocket-Protocol: ' + proto.split(',')[0].trim());
  sock.write(lines.join('\r\n') + '\r\n\r\n');
  const ws = new WebSocket(sock);
  handleWisp(ws);
  if (head && head.length) ws.feed(head);
}

const tls = TLS_CERT && TLS_KEY;
const server = tls
  ? https.createServer({ cert: fs.readFileSync(TLS_CERT), key: fs.readFileSync(TLS_KEY) }, onRequest)
  : http.createServer(onRequest);

server.on('upgrade', onUpgrade);
server.on('connect', onConnect);
server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') console.error(`[quick-wisp] port ${PORT} is already in use, try --port <other>`);
  else console.error('[quick-wisp]', err.message);
  process.exit(1);
});
server.on('clientError', (err, sock) => { try { sock.destroy(); } catch {} });
process.on('uncaughtException', (err) => console.error('[quick-wisp]', err && err.message));

server.listen(PORT, HOST, () => {
  const wss = tls ? 'wss' : 'ws';
  const addrs = new Set(['localhost', '127.0.0.1']);
  if (HOST !== '0.0.0.0' && HOST !== '::') { addrs.clear(); addrs.add(HOST); }
  else {
    for (const list of Object.values(os.networkInterfaces())) {
      for (const a of list || []) if (a.family === 'IPv4' || a.family === 4) addrs.add(a.address);
    }
  }
  console.log(`quick-wisp listening on ${HOST}:${PORT}`);
  for (const a of addrs) console.log(`  ${wss}://${a}:${PORT}/`);
  console.log(`cors proxy: ${tls ? 'https' : 'http'}://localhost:${PORT}/https://example.com`);
});
