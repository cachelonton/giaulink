// Dich vu giau link tai file: nguoi tai chi thay dia chi Railway,
// may chu tu lay file tu GitHub va gui ve, khong lo link GitHub.
'use strict';
const http = require('http');
const https = require('https');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const REPO = process.env.GITHUB_REPO || 'cachelonton/web-buimanhtien';
const BRANCH = process.env.GITHUB_BRANCH || 'main';
const TOKEN = process.env.GITHUB_TOKEN || '';

let paidCache = { at: 0, cfg: null };
const attempts = new Map(); // ip -> {count, resetAt} chong do ma

function ghHeaders(raw) {
  const h = { 'User-Agent': 'railway-file-proxy', 'Accept': raw ? 'application/vnd.github.raw+json' : 'application/vnd.github+json' };
  if (TOKEN) h['Authorization'] = 'Bearer ' + TOKEN;
  return h;
}

// GET theo redirect phia may chu, khong bao gio tra link GitHub ve trinh duyet.
// Bo header Authorization khi chuyen sang ten mien khac.
function fetchFollow(url, headers, redirects, cb) {
  let u;
  try { u = new URL(url); } catch (e) { return cb(new Error('bad url')); }
  const req = https.get(u, { headers }, (res) => {
    if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
      res.resume();
      if (redirects <= 0) return cb(new Error('too many redirects'));
      const next = new URL(res.headers.location, u);
      const h2 = Object.assign({}, headers);
      if (next.hostname !== u.hostname) delete h2['Authorization'];
      return fetchFollow(next.toString(), h2, redirects - 1, cb);
    }
    cb(null, res);
  });
  req.on('error', cb);
  req.setTimeout(30000, () => req.destroy(new Error('timeout')));
}

function fileUrl(pathInRepo) {
  const enc = pathInRepo.split('/').map(encodeURIComponent).join('/');
  if (TOKEN) return 'https://api.github.com/repos/' + REPO + '/contents/' + enc + '?ref=' + encodeURIComponent(BRANCH);
  return 'https://raw.githubusercontent.com/' + REPO + '/' + BRANCH + '/' + enc;
}

function normalizeCfg(data) {
  const out = {};
  if (!data) return out;
  const src = data.files || data;
  if (Array.isArray(src)) {
    src.forEach((it) => { if (it && it.name) out[it.name] = { price: it.price, hash: it.hash || it.codeHash }; });
  } else if (typeof src === 'object') {
    Object.keys(src).forEach((k) => { const v = src[k] || {}; out[k] = { price: v.price, hash: v.hash || v.codeHash }; });
  }
  return out;
}

function loadPaidCfg(cb) {
  if (paidCache.cfg && Date.now() - paidCache.at < 60000) return cb(null, paidCache.cfg);
  fetchFollow(fileUrl('paid-files.json'), ghHeaders(true), 5, (err, res) => {
    if (err) return cb(err);
    if (res.statusCode === 404) { res.resume(); paidCache = { at: Date.now(), cfg: {} }; return cb(null, {}); }
    if (res.statusCode !== 200) { res.resume(); return cb(new Error('paid cfg ' + res.statusCode)); }
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (c) => { body += c; if (body.length > 5 * 1024 * 1024) res.destroy(); });
    res.on('end', () => {
      let cfg = {};
      try { cfg = normalizeCfg(JSON.parse(body)); } catch (e) { /* giu rong */ }
      paidCache = { at: Date.now(), cfg };
      cb(null, cfg);
    });
    res.on('error', cb);
  });
}

function sendText(res, code, msg) {
  res.writeHead(code, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(msg);
}

function validName(name) {
  return typeof name === 'string' && name.length > 0 && name.length <= 255 &&
    !name.includes('/') && !name.includes('\\') && !name.includes('..') &&
    !name.includes('\0') && name !== 'paid-files.json';
}

function rateLimited(ip) {
  const now = Date.now();
  const a = attempts.get(ip);
  if (!a || now > a.resetAt) { attempts.set(ip, { count: 1, resetAt: now + 10 * 60 * 1000 }); return false; }
  a.count++;
  return a.count > 30;
}

function streamFile(res, name) {
  fetchFollow(fileUrl('files/' + name), ghHeaders(true), 5, (err, up) => {
    if (err) return sendText(res, 502, 'Khong lay duoc file, thu lai sau nha.');
    if (up.statusCode === 404) { up.resume(); return sendText(res, 404, 'Khong tim thay file.'); }
    if (up.statusCode !== 200) { up.resume(); return sendText(res, 502, 'Khong lay duoc file (ma ' + up.statusCode + '), thu lai sau nha.'); }
    const headers = {
      'Content-Type': up.headers['content-type'] || 'application/octet-stream',
      'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(name),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    };
    if (up.headers['content-length']) headers['Content-Length'] = up.headers['content-length'];
    res.writeHead(200, headers);
    up.pipe(res);
    up.on('error', () => res.destroy());
  });
}

function handleDownload(req, res, name, code) {
  if (!validName(name)) return sendText(res, 400, 'Ten file khong hop le.');
  loadPaidCfg((err, cfg) => {
    if (err) return sendText(res, 502, 'Dich vu dang loi, thu lai sau nha.');
    const paid = cfg[name];
    if (paid && paid.hash) {
      const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '?';
      if (rateLimited(String(ip).split(',')[0].trim())) return sendText(res, 429, 'Thu ma qua nhieu lan, doi mot luc roi thu lai nha.');
      if (!code) return sendText(res, 403, 'File tra phi, can ma mo khoa.');
      const hash = crypto.createHash('sha256').update(String(code).trim(), 'utf8').digest('hex');
      const a = Buffer.from(hash), b = Buffer.from(String(paid.hash).toLowerCase());
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return sendText(res, 403, 'Ma mo khoa chua dung.');
      }
    }
    streamFile(res, name);
  });
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/health')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end('<!doctype html><html lang="vi"><meta charset="utf-8"><title>Giau link tai file</title>' +
      '<body style="font-family:sans-serif;text-align:center;padding:40px"><h2>✅ Dich vu giau link dang chay</h2>' +
      '<p>Day la may chu trung gian tai file cho web cua Tien.</p></body></html>');
  }
  if (u.pathname === '/download' && req.method === 'GET') {
    return handleDownload(req, res, u.searchParams.get('name') || '', '');
  }
  if (u.pathname === '/download' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 64 * 1024) req.destroy(); });
    req.on('end', () => {
      let name = '', code = '';
      const ct = req.headers['content-type'] || '';
      try {
        if (ct.includes('application/json')) { const j = JSON.parse(body || '{}'); name = j.name || ''; code = j.code || ''; }
        else { const p = new URLSearchParams(body); name = p.get('name') || ''; code = p.get('code') || ''; }
      } catch (e) { /* de rong, se bao loi ten file */ }
      handleDownload(req, res, name, code);
    });
    return;
  }
  sendText(res, 404, 'Khong tim thay trang.');
});

server.listen(PORT, () => console.log('railway-file-proxy nghe cong ' + PORT + ', kho ' + REPO));
