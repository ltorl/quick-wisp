#!/usr/bin/env node
// quick-wisp: a single-file, zero-dependency Wisp v1 server for Node.js,
// plus a CORS proxy (/https://site/...) and an HTTPS (CONNECT) forward proxy.
// Protocol: https://github.com/MercuryWorkshop/wisp-protocol
//
//   curl -fsSL https://cdn.jsdelivr.net/gh/ltorl/quick-wisp/wisp.js | node
//   curl -fsSL https://cdn.jsdelivr.net/gh/ltorl/quick-wisp/wisp.js | node - --port 8080
//
// Options (flags or env): --port/PORT (default 8080), --host/HOST (default 0.0.0.0),
//   --workers/WORKERS (default: one per CPU core, max 4; 1 = single process),
//   TLS_CERT + TLS_KEY (paths to PEM files) to serve over https/wss.
'use strict';

function main() {
  'use strict';

  const http = require('http');
  const https = require('https');
  const net = require('net');
  const dgram = require('dgram');
  const dns = require('dns');
  const crypto = require('crypto');
  const os = require('os');
  const fs = require('fs');
  const path = require('path');
  const cluster = require('cluster');

  // ---------- config ----------
  const argv = process.argv.slice(2);
  function arg(name) {
    const i = argv.indexOf('--' + name);
    if (i !== -1 && argv[i + 1] !== undefined) return argv[i + 1];
    const eq = argv.find((a) => a.startsWith('--' + name + '='));
    return eq ? eq.slice(name.length + 3) : undefined;
  }
  const bare = argv.find((a, i) => /^\d+$/.test(a) && !(i > 0 && /^--[^=]+$/.test(argv[i - 1])));
  const PORT = parseInt(arg('port') || bare || process.env.PORT || '8080', 10);
  const HOST = arg('host') || process.env.HOST || '0.0.0.0';
  const TLS_CERT = arg('cert') || process.env.TLS_CERT;
  const TLS_KEY = arg('key') || process.env.TLS_KEY;
  const CORES = os.availableParallelism ? os.availableParallelism() : os.cpus().length;
  const WORKERS = Math.max(1, parseInt(arg('workers') || process.env.WORKERS, 10) || Math.min(CORES, 4));

  // more threads for getaddrinfo (dns.lookup); must be set before the pool starts
  if (!process.env.UV_THREADPOOL_SIZE) process.env.UV_THREADPOOL_SIZE = WORKERS > 1 ? '16' : '64';

  const BUFFER = 256;                  // packets the client may send per TCP stream before a CONTINUE
  const CONTINUE_EVERY = BUFFER / 4;   // top the client back up early so it never stalls
  const WS_HIGH = 4 * 1024 * 1024;     // pause remote reads when this much is queued to the client
  const REMOTE_HIGH = 1024 * 1024;     // hold CONTINUE when this much is queued to a remote socket
  const SMALL = 1024;                  // payloads up to this size are copied into the frame header
  const MAX_FRAME = 16 * 1024 * 1024;  // max websocket message size
  const CONNECT_TIMEOUT = 10000;
  const DNS_TTL = 30000;
  const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
  const LE = os.endianness() === 'LE';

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

  // ---------- cached dns lookup (drop-in for dns.lookup) ----------
  const dnsCache = new Map();
  const dnsPending = new Map();
  function lookup(host, opts, cb) {
    if (typeof opts === 'function') { cb = opts; opts = {}; }
    else if (typeof opts === 'number') opts = { family: opts };
    else if (!opts) opts = {};
    const fam = opts.family === 4 || opts.family === 'IPv4' ? 4 : opts.family === 6 || opts.family === 'IPv6' ? 6 : 0;
    const reply = (addrs) => {
      if (opts.all) cb(null, addrs);
      else cb(null, addrs[0].address, addrs[0].family);
    };
    const ip = net.isIP(host);
    if (ip) return process.nextTick(reply, [{ address: host, family: ip }]);
    const key = fam + host;
    const hit = dnsCache.get(key);
    if (hit && hit.exp > Date.now()) return process.nextTick(reply, hit.addrs);
    let waiters = dnsPending.get(key);
    if (waiters) return void waiters.push([reply, cb]);
    dnsPending.set(key, (waiters = [[reply, cb]]));
    dns.lookup(host, { family: fam, all: true }, (err, addrs) => {
      dnsPending.delete(key);
      if (!err && (!addrs || !addrs.length)) err = Object.assign(new Error('ENOTFOUND ' + host), { code: 'ENOTFOUND' });
      if (!err) {
        if (dnsCache.size > 2000) dnsCache.clear();
        dnsCache.set(key, { exp: Date.now() + DNS_TTL, addrs });
      }
      for (const [ok, fail] of waiters) err ? fail(err) : ok(addrs);
    });
  }

  // ---------- websocket (RFC 6455) ----------
  // XOR-unmask in place, 4 bytes at a time
  function unmask(buf, m) {
    const len = buf.length;
    let i = 0;
    if (len >= 32) {
      const lead = (4 - (buf.byteOffset & 3)) & 3;
      for (; i < lead; i++) buf[i] ^= m[i & 3];
      const b0 = m[i & 3], b1 = m[(i + 1) & 3], b2 = m[(i + 2) & 3], b3 = m[(i + 3) & 3];
      const mw = LE ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) : (b3 | (b2 << 8) | (b1 << 16) | (b0 << 24));
      const words = (len - i) >>> 2;
      const u32 = new Uint32Array(buf.buffer, buf.byteOffset + i, words);
      for (let w = 0; w < words; w++) u32[w] ^= mw;
      i += words << 2;
    }
    for (; i < len; i++) buf[i] ^= m[i & 3];
  }

  class WebSocket {
    constructor(sock) {
      this.sock = sock;
      this.chunks = [];
      this.size = 0;
      this.frags = [];
      this.fragOp = 0;
      this.closed = false;
      this.corked = false;
      this.onmessage = () => {};
      this.onbatch = () => {};
      this.onclose = () => {};
      this.ondrain = () => {};
      this.uncork = () => { this.corked = false; this.sock.uncork(); };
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
      this.onbatch();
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
      const b = this.peek(this.size < 14 ? this.size : 14);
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

      // socket chunks are never reused by node, so unmasking in place is safe
      const head = this.take(hdr);
      const payload = this.take(len);
      if (masked) unmask(payload, head.subarray(off, off + 4));

      if (op === 0x2 && fin) { this.onmessage(payload); return true; } // fast path
      if (op === 0x8) return this.close(1000);
      if (op === 0x9) { this.raw(0xA, payload); return true; }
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

    // writes are corked and flushed once per event-loop turn (one writev syscall)
    write(buf) {
      if (!this.corked) {
        this.corked = true;
        this.sock.cork();
        setImmediate(this.uncork);
      }
      this.sock.write(buf);
    }

    // a binary frame holding one wisp packet; returns false when the client is backed up
    packet(type, id, payload) {
      if (this.closed || this.sock.destroyed) return false;
      const plen = payload ? payload.length : 0;
      const len = 5 + plen;
      const hl = len < 126 ? 2 : len < 65536 ? 4 : 10;
      const inline = plen <= SMALL;
      const h = Buffer.allocUnsafe(hl + 5 + (inline ? plen : 0));
      h[0] = 0x82;
      if (hl === 2) h[1] = len;
      else if (hl === 4) { h[1] = 126; h.writeUInt16BE(len, 2); }
      else { h[1] = 127; h.writeUInt32BE(0, 2); h.writeUInt32BE(len, 6); }
      h[hl] = type;
      h.writeUInt32LE(id >>> 0, hl + 1);
      if (inline) {
        if (plen) payload.copy(h, hl + 5);
        this.write(h);
      } else {
        this.write(h);
        this.write(payload);
      }
      return this.sock.writableLength < WS_HIGH;
    }

    raw(op, payload) {
      if (this.closed || this.sock.destroyed) return;
      const h = Buffer.allocUnsafe(2 + payload.length);
      h[0] = 0x80 | op;
      h[1] = payload.length; // control frames are <= 125 bytes
      payload.copy(h, 2);
      this.write(h);
    }

    close(code) {
      if (this.closed) return false;
      const c = Buffer.allocUnsafe(2);
      c.writeUInt16BE(code || 1000);
      this.raw(0x8, c);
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
  function handleWisp(ws) {
    const streams = new Map();
    const paused = new Set();
    const corked = [];

    const sendContinue = (id) => {
      const p = Buffer.allocUnsafe(4);
      p.writeUInt32LE(BUFFER, 0);
      ws.packet(CONTINUE, id, p);
    };
    const sendClose = (id, reason) => ws.packet(CLOSE, id, Buffer.from([reason]));

    const closeStream = (id, reason, notify) => {
      const s = streams.get(id);
      if (!s) return;
      streams.delete(id);
      paused.delete(s);
      s.closed = true;
      try { if (s.sock) s.type === TCP ? s.sock.destroy() : s.sock.close(); } catch {}
      if (notify) sendClose(id, reason);
    };

    ws.ondrain = () => {
      for (const s of paused) if (!s.closed) s.sock.resume();
      paused.clear();
    };

    // flush everything written to remote sockets while parsing one chunk from the client
    ws.onbatch = () => {
      for (let i = 0; i < corked.length; i++) {
        const s = corked[i];
        s.corked = false;
        if (!s.closed) s.sock.uncork();
      }
      corked.length = 0;
    };

    ws.onclose = () => {
      for (const id of [...streams.keys()]) closeStream(id, R.UNKNOWN, false);
    };

    function openTcp(id, host, port) {
      const sock = net.connect({ host, port, lookup, noDelay: true });
      const s = { type: TCP, sock, recv: 0, waiting: false, corked: false, closed: false };
      streams.set(id, s);
      sock.setTimeout(CONNECT_TIMEOUT, () => closeStream(id, R.TIMEOUT, true));
      sock.once('connect', () => sock.setTimeout(0));
      sock.on('data', (d) => {
        if (s.closed) return;
        if (!ws.packet(DATA, id, d)) {
          sock.pause();
          paused.add(s);
        }
      });
      sock.on('error', (err) => { if (!s.closed) closeStream(id, errReason(err), true); });
      sock.on('close', () => { if (!s.closed) closeStream(id, R.VOLUNTARY, true); });
    }

    function openUdp(id, host, port) {
      const s = { type: UDP, sock: null, queue: [], ready: false, closed: false };
      streams.set(id, s);
      lookup(host, {}, (err, addr, family) => {
        if (s.closed) return;
        if (err) return closeStream(id, errReason(err), true);
        const sock = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
        s.sock = sock;
        sock.on('error', (e) => { if (!s.closed) closeStream(id, errReason(e), true); });
        sock.on('message', (m) => { if (!s.closed) ws.packet(DATA, id, m); });
        sock.connect(port, addr, () => {
          if (s.closed) return;
          s.ready = true;
          for (const q of s.queue) sock.send(q);
          s.queue = null;
        });
      });
    }

    function onTcpData(id, s, payload) {
      if (!s.corked) {
        s.corked = true;
        s.sock.cork();
        corked.push(s);
      }
      s.sock.write(payload);
      if (++s.recv >= CONTINUE_EVERY && !s.waiting) {
        if (s.sock.writableLength > REMOTE_HIGH) {
          s.waiting = true;
          s.sock.once('drain', () => {
            s.waiting = false;
            if (!s.closed) { s.recv = 0; sendContinue(id); }
          });
        } else {
          s.recv = 0;
          sendContinue(id);
        }
      }
    }

    ws.onmessage = (msg) => {
      if (msg.length < 5) return;
      const type = msg[0];
      const id = msg.readUInt32LE(1);

      if (type === DATA) {
        const s = streams.get(id);
        if (!s) return;
        const payload = msg.subarray(5);
        if (s.type === TCP) onTcpData(id, s, payload);
        else if (s.ready) s.sock.send(payload);
        else s.queue.push(payload);
        return;
      }

      if (type === CONNECT) {
        const payload = msg.subarray(5);
        if (id === 0 || payload.length < 3) return sendClose(id, R.INVALID);
        if (streams.has(id)) closeStream(id, R.VOLUNTARY, false);
        const stype = payload[0];
        const port = payload.readUInt16LE(1);
        let host = payload.toString('utf8', 3).trim();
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

      if (type === CLOSE) closeStream(id, msg.length > 5 ? msg[5] : R.VOLUNTARY, false);
    };

    // initial CONTINUE on stream 0 tells the client the per-stream buffer size
    sendContinue(0);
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

  // pooled keep-alive connections to upstream sites, with cached dns
  const agentOpts = { keepAlive: true, maxSockets: 256, maxFreeSockets: 64, scheduling: 'lifo', lookup, noDelay: true };
  const httpAgent = new http.Agent(agentOpts);
  const httpsAgent = new https.Agent(agentOpts);

  // CORS proxy target: /https://example.com/x, /?url=https://example.com/x,
  // or an absolute-form request from a client using this as a plain http proxy.
  function proxyTarget(req) {
    const raw = req.url || '/';
    const m = raw.match(/^\/?(https?):\/+(.+)$/i);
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
    for (const k in req.headers) if (!HOP.has(k)) headers[k] = req.headers[k];
    headers.host = url.host;

    const secure = url.protocol === 'https:';
    const lib = secure ? https : http;
    const up = lib.request(url, { method: req.method, headers, agent: secure ? httpsAgent : httpAgent }, (ures) => {
      const out = {};
      for (const k in ures.headers) {
        if (HOP.has(k) || k.startsWith('access-control-')) continue;
        out[k] = ures.headers[k];
      }
      if (ures.headers.location) {
        try { out.location = '/' + new URL(ures.headers.location, url).href; } catch {}
      }
      res.writeHead(ures.statusCode, ures.statusMessage, Object.assign(out, CORS));
      ures.pipe(res);
    });
    up.setTimeout(30000, () => up.destroy(new Error('upstream timed out')));
    up.on('error', (err) => {
      if (res.headersSent) return res.destroy();
      res.writeHead(502, { ...CORS, 'content-type': 'text/plain' });
      res.end('proxy error: ' + err.message);
    });
    res.on('close', () => { if (!res.writableFinished) up.destroy(); });
    req.pipe(up);
  }

  // HTTPS forward proxy: CONNECT host:port tunnels (browser / curl -x proxy setting).
  function onConnect(req, sock, head) {
    const m = String(req.url).match(/^\[?([^\]]+?)\]?:(\d+)$/);
    if (!m) return sock.end('HTTP/1.1 400 Bad Request\r\n\r\n');
    sock.setNoDelay(true);
    const up = net.connect({ host: m[1], port: +m[2], lookup, noDelay: true }, () => {
      up.setTimeout(0);
      sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length) up.write(head);
      up.pipe(sock);
      sock.pipe(up);
    });
    up.setTimeout(CONNECT_TIMEOUT, () => up.destroy());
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

  function banner(extra) {
    const wss = tls ? 'wss' : 'ws';
    const addrs = new Set(['localhost', '127.0.0.1']);
    if (HOST !== '0.0.0.0' && HOST !== '::') { addrs.clear(); addrs.add(HOST); }
    else {
      for (const list of Object.values(os.networkInterfaces())) {
        for (const a of list || []) if (a.family === 'IPv4' || a.family === 4) addrs.add(a.address);
      }
    }
    console.log(`quick-wisp listening on ${HOST}:${PORT}${extra || ''}`);
    for (const a of addrs) console.log(`  ${wss}://${a}:${PORT}/`);
    console.log(`cors proxy: ${tls ? 'https' : 'http'}://localhost:${PORT}/https://example.com`);
  }

  function fatal(msg) {
    if (cluster.isWorker) process.send({ fatal: msg }, () => process.exit(3));
    else { console.error(msg); process.exit(1); }
  }

  function serve() {
    const serverOpts = { noDelay: true, keepAliveTimeout: 30000 };
    const server = tls
      ? https.createServer({ ...serverOpts, cert: fs.readFileSync(TLS_CERT), key: fs.readFileSync(TLS_KEY) }, onRequest)
      : http.createServer(serverOpts, onRequest);

    server.on('upgrade', onUpgrade);
    server.on('connect', onConnect);
    server.on('error', (err) => {
      if (err.code === 'EADDRINUSE') fatal(`[quick-wisp] port ${PORT} is already in use, try --port <other>`);
      else fatal('[quick-wisp] ' + err.message);
    });
    server.on('clientError', (err, sock) => { try { sock.destroy(); } catch {} });
    process.on('uncaughtException', (err) => console.error('[quick-wisp]', err && err.message));
    server.listen(PORT, HOST, () => { if (!cluster.isWorker) banner(); });
  }

  // multi-core: the primary process forks one worker per core and hands each new
  // connection to the next worker; each connection then lives entirely in one worker.
  function primary() {
    // workers re-run this program from a file. Piped in (curl | node) there is no file,
    // so write this function's own source to a temp file for them.
    let exec = path.isAbsolute(__filename) && fs.existsSync(__filename) ? __filename : null;
    let tmpDir = null;
    if (!exec) {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'quick-wisp-'));
      exec = path.join(tmpDir, 'wisp.js');
      fs.writeFileSync(exec, `'use strict';\n(${main.toString()})();\n`);
    }
    process.on('exit', () => { if (tmpDir) try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {} });

    cluster.setupPrimary({ exec, args: process.argv.slice(2) });
    let stopping = false, shown = false;
    const deaths = [];
    const stop = (code) => {
      stopping = true;
      for (const w of Object.values(cluster.workers)) try { w.process.kill(); } catch {}
      process.exit(code);
    };
    process.on('SIGINT', () => stop(0));
    process.on('SIGTERM', () => stop(0));
    process.on('SIGHUP', () => stop(0));

    cluster.on('message', (w, m) => { if (m && m.fatal && !stopping) { console.error(m.fatal); stop(1); } });
    cluster.on('listening', () => { if (!shown) { shown = true; banner(` (${WORKERS} workers)`); } });
    cluster.on('exit', (w, code) => {
      if (stopping) return;
      if (code === 3) return stop(1);
      const now = Date.now();
      deaths.push(now);
      while (deaths[0] < now - 10000) deaths.shift();
      if (deaths.length > 10) { console.error('[quick-wisp] workers keep crashing, giving up'); return stop(1); }
      cluster.fork();
    });
    for (let i = 0; i < WORKERS; i++) cluster.fork();
  }

  if (cluster.isPrimary && WORKERS > 1) primary();
  else serve();
}

main();
