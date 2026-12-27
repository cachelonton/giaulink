// Dich vu giau link tai file + nhan file tai len cho web Bui Manh Tien.
// - Nguoi tai chi thay dia chi Railway, may chu tu lay file tu GitHub gui ve.
// - Admin tai file len (toi da 1 GB) qua /upload: may chu xac thuc admin bang
//   Supabase access token, roi stream thang len GitHub Releases (tag "files").
//   File khong nap het vao RAM o ca hai chieu.
'use strict';
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const zlib = require('zlib');

const PORT = process.env.PORT || 8080;
const REPO = process.env.GITHUB_REPO || 'cachelonton/web-buimanhtien';
const BRANCH = process.env.GITHUB_BRANCH || 'main';
const TOKEN = process.env.GITHUB_TOKEN || '';
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || '';
// Nap tien SePay: khoa bi mat chi dat tren Railway, khong ghi cung trong code.
// SUPABASE_SERVICE_ROLE_KEY nhan ca khoa secret moi (sb_secret_...) lan
// khoa service_role cu dang JWT. SEPAY_WEBHOOK_API_KEY la khoa tu dat khi
// tao webhook tren SePay (SePay gui kem header Authorization: Apikey <khoa>).
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SECRET_KEY || '';
const SEPAY_WEBHOOK_API_KEY = process.env.SEPAY_WEBHOOK_API_KEY || '';
const SEPAY_BANK_ACCOUNT = String(process.env.SEPAY_BANK_ACCOUNT || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
// Tai khoan ao VA chinh thuc cua SePay (nhan tien nap tren web). De trong
// bien SEPAY_VA_ACCOUNT thi dung so VA hien tai; doi VA thi dat bien moi.
const SEPAY_VA_ACCOUNT = String(process.env.SEPAY_VA_ACCOUNT || 'VQRQAOSDG1411').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
// Email OWNER/Chu web co dinh. Admin duoc cap nam trong bang admin_users
// phia Supabase va duoc kiem tra tung lan bang khoa bi mat phia may chu.
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'buimanhtien201209@gmail.com').trim().toLowerCase();
const API_BASE = (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
const RAW_BASE = (process.env.GITHUB_RAW_URL || 'https://raw.githubusercontent.com').replace(/\/+$/, '');
const RELEASE_TAG = 'files';
const ATTACHMENT_RELEASE_TAG = 'forum-attachments';
const MAX_UPLOAD = 1024 * 1024 * 1024; // 1 GB moi phan / file don
const MAX_ATTACHMENT = 100 * 1024 * 1024; // dinh kem dien dan: 100 MB/tệp
const MAX_ATTACHMENT_IMAGE = 10 * 1024 * 1024; // anh dinh kem: 10 MB
const MAX_AVATAR = 5 * 1024 * 1024; // avatar: 5 MB
const MAX_TOTAL = 10 * 1024 * 1024 * 1024; // 10 GB tong file tach phan
const MAX_PARTS = 20;

let paidCache = { at: 0, cfg: null };
let releaseCache = { at: 0, release: null };
let attachmentReleaseCache = { at: 0, release: null };
let splitCache = { at: 0, cfg: null };
let countsCache = { at: 0, cfg: null };
let countsQueue = Promise.resolve(); // xep hang ghi luot tai, tranh ghi de nhau

// ===== Chong spam/DDoS tang ung dung =====
// Gioi han theo dia chi mang cho tung nhom duong. Dia chi goc khong luu:
// chi giu ma bam HMAC voi muoi ngau nhien trong bo nho, bucket tu het han.
// Webhook SePay duoc mien hoan toan khoi gioi han nay (van kiem khoa bi mat).
const RATE_SALT = crypto.randomBytes(32);
const rateBuckets = new Map();       // "nhom:hash" -> {start, count}
const concurrentByIp = new Map();    // "nhom:hash" -> so ket noi dang chay
let concurrentDownloads = 0;
let concurrentUploads = 0;
const RATE_RULES = {
  global:   { limit: 600, windowMs: 60 * 1000 },
  health:   { limit: 180, windowMs: 60 * 1000 },
  list:     { limit: 90,  windowMs: 60 * 1000 },
  download: { limit: 60,  windowMs: 10 * 60 * 1000 }, // dem luc BAT DAU tai
  purchase: { limit: 30,  windowMs: 10 * 60 * 1000 },
  authread: { limit: 90,  windowMs: 60 * 1000 },      // my-purchases/kiem quyen
  admin:    { limit: 90,  windowMs: 10 * 60 * 1000 },
  upload:   { limit: 60,  windowMs: 10 * 60 * 1000 }, // dem luc bat dau, ke ca tung phan
  forumUpload: { limit: 20, windowMs: 10 * 60 * 1000 },
  avatarUpload: { limit: 20, windowMs: 10 * 60 * 1000 },
  forumDownload: { limit: 120, windowMs: 10 * 60 * 1000 },
  options:  { limit: 300, windowMs: 60 * 1000 },
  unknown:  { limit: 60,  windowMs: 60 * 1000 }       // quet duong la/sai phuong thuc
};
const MAX_CONCURRENT_DOWNLOAD_PER_IP = 4;
const MAX_CONCURRENT_DOWNLOAD_TOTAL = 60;
const MAX_CONCURRENT_UPLOAD_PER_IP = 2;
const MAX_CONCURRENT_UPLOAD_TOTAL = 10;

function clientIpHash(req) {
  const h = req.headers || {};
  let ip = '';
  if (h['cf-connecting-ip']) ip = String(h['cf-connecting-ip']);
  else if (h['x-real-ip']) ip = String(h['x-real-ip']);
  else if (h['x-forwarded-for']) ip = String(h['x-forwarded-for']).split(',')[0];
  else ip = (req.socket && req.socket.remoteAddress) || '';
  ip = ip.trim().toLowerCase().replace(/^::ffff:/, '').slice(0, 64) || 'unknown';
  return crypto.createHmac('sha256', RATE_SALT).update(ip).digest('hex').slice(0, 24);
}

// Tra ve 0 neu duoc qua, hoac so giay phai cho neu vuot gioi han.
function rateCheck(group, ipHash) {
  const rule = RATE_RULES[group];
  if (!rule) return 0;
  const now = Date.now();
  const key = group + ':' + ipHash;
  let b = rateBuckets.get(key);
  if (!b || now - b.start >= rule.windowMs) {
    if (!b && rateBuckets.size >= 100000) {
      // Tran bo nho: don bucket het han; van day thi cho qua dia chi moi
      // thay vi chan nham nguoi dung that (bucket cu van bi gioi han).
      for (const [k, v] of rateBuckets) {
        const r = RATE_RULES[k.split(':')[0]];
        if (!r || now - v.start >= r.windowMs) rateBuckets.delete(k);
      }
      if (rateBuckets.size >= 100000) return 0;
    }
    b = { start: now, count: 0 };
    rateBuckets.set(key, b);
  }
  b.count++;
  if (b.count > rule.limit) {
    return Math.max(1, Math.ceil((b.start + rule.windowMs - now) / 1000));
  }
  return 0;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateBuckets) {
    const r = RATE_RULES[k.split(':')[0]];
    if (!r || now - v.start >= r.windowMs) rateBuckets.delete(k);
  }
}, 60 * 1000).unref();

function acquireConcurrent(group, ipHash, perIpMax, totalNow, totalMax) {
  if (totalNow >= totalMax) return false;
  const key = group + ':' + ipHash;
  const cur = concurrentByIp.get(key) || 0;
  if (cur >= perIpMax) return false;
  concurrentByIp.set(key, cur + 1);
  return true;
}
function releaseConcurrent(group, ipHash) {
  const key = group + ':' + ipHash;
  const cur = (concurrentByIp.get(key) || 0) - 1;
  if (cur <= 0) concurrentByIp.delete(key); else concurrentByIp.set(key, cur);
}

function send429(req, res, retrySec, pathname) {
  const msg = 'Bạn thao tác quá nhanh, chờ khoảng ' + retrySec + ' giây rồi thử lại nha.';
  req.resume();
  if (pathname === '/download' || pathname === '/' || pathname === '/health') {
    res.writeHead(429, {
      'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store',
      'Retry-After': String(retrySec)
    });
    return res.end(msg);
  }
  const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Retry-After': String(retrySec) };
  Object.assign(h, corsHeaders());
  res.writeHead(429, h);
  res.end(JSON.stringify({ error: msg }));
}

// Phan loai duong de ap gioi han. null = mien gioi han (webhook SePay).
function rateGroupFor(method, pathname) {
  if (pathname === '/sepay-webhook') return null;
  if (method === 'OPTIONS') return 'options';
  if (method === 'GET' && (pathname === '/' || pathname === '/health')) return 'health';
  if (method === 'GET' && pathname === '/list') return 'list';
  if ((method === 'GET' || method === 'POST') && pathname === '/download') return 'download';
  if (method === 'POST' && pathname === '/purchase') return 'purchase';
  if (method === 'GET' && pathname === '/my-purchases') return 'authread';
  if (method === 'POST' && pathname === '/upload') return 'upload';
  if (method === 'POST' && pathname === '/forum-attachment') return 'forumUpload';
  if (method === 'POST' && pathname === '/avatar') return 'avatarUpload';
  if (method === 'GET' && pathname === '/forum-attachment') return 'forumDownload';
  if (method === 'POST' && pathname.indexOf('/admin/') === 0) return 'admin';
  return 'unknown';
}

function transport(u) { return u.protocol === 'http:' ? http : https; }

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
  const req = transport(u).get(u, { headers }, (res) => {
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
  req.setTimeout(60000, () => req.destroy(new Error('timeout')));
}

// Goi API JSON nho (khong dung cho file lon).
function apiJson(method, url, headers, bodyObj, cb) {
  let u;
  try { u = new URL(url); } catch (e) { return cb(new Error('bad url')); }
  const body = bodyObj ? Buffer.from(JSON.stringify(bodyObj), 'utf8') : null;
  const h = Object.assign({}, headers);
  if (body) { h['Content-Type'] = 'application/json'; h['Content-Length'] = body.length; }
  const req = transport(u).request(u, { method, headers: h }, (res) => {
    let text = '';
    res.setEncoding('utf8');
    res.on('data', (c) => { text += c; if (text.length > 10 * 1024 * 1024) req.destroy(new Error('too big')); });
    res.on('end', () => {
      let json = null;
      try { json = text ? JSON.parse(text) : null; } catch (e) { /* de null */ }
      cb(null, res.statusCode, json, text);
    });
    res.on('error', cb);
  });
  req.on('error', cb);
  req.setTimeout(60000, () => req.destroy(new Error('timeout')));
  if (body) req.write(body);
  req.end();
}

function ghApi(method, path, bodyObj, cb) {
  apiJson(method, API_BASE + path, ghHeaders(false), bodyObj, cb);
}

function fileUrl(pathInRepo) {
  const enc = pathInRepo.split('/').map(encodeURIComponent).join('/');
  if (TOKEN) return API_BASE + '/repos/' + REPO + '/contents/' + enc + '?ref=' + encodeURIComponent(BRANCH);
  return RAW_BASE + '/' + REPO + '/' + BRANCH + '/' + enc;
}

// Cau hinh file tra phi chi con GIA. Ma mo khoa cu (hash/codeEnc trong
// du lieu cu) khong doc, khong hien, khong dung nua: nguoi mua dung so du
// tren web, mua mot lan la so huu vinh vien theo tai khoan.
function normalizeCfg(data) {
  const out = {};
  if (!data) return out;
  const src = data.files || data;
  const put = (name, v) => {
    const price = parseInt(v && v.price, 10) || 0;
    if (name && price > 0) out[name] = { price };
  };
  if (Array.isArray(src)) src.forEach((it) => { if (it && it.name) put(it.name, it); });
  else if (typeof src === 'object') Object.keys(src).forEach((k) => put(k, src[k] || {}));
  return out;
}

function loadPaidCfg(cb, force) {
  if (!force && paidCache.cfg && Date.now() - paidCache.at < 60000) return cb(null, paidCache.cfg);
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

// Cap nhat paid-files.json phia may chu bang GITHUB_TOKEN.
// paid = {price} de dat tra phi, null de chuyen thanh mien phi.
function updatePaidCfgMutator(mutator, cb) {
  ghApi('GET', '/repos/' + REPO + '/contents/paid-files.json?ref=' + encodeURIComponent(BRANCH), null, (err, status, json) => {
    if (err) return cb(err);
    let cfg = {}, sha = null;
    if (status === 200 && json && json.content) {
      sha = json.sha;
      try { cfg = normalizeCfg(JSON.parse(Buffer.from(String(json.content).replace(/\n/g, ''), 'base64').toString('utf8'))); } catch (e) { cfg = {}; }
    } else if (status !== 404) {
      return cb(new Error('doc paid-files.json loi ' + status));
    }
    if (mutator(cfg) === false) { paidCache = { at: Date.now(), cfg }; return cb(null); }
    const body = {
      message: 'Cap nhat gia file tra phi',
      content: Buffer.from(JSON.stringify({ files: cfg }, null, 2), 'utf8').toString('base64'),
      branch: BRANCH
    };
    if (sha) body.sha = sha;
    ghApi('PUT', '/repos/' + REPO + '/contents/paid-files.json', body, (err2, status2) => {
      if (err2) return cb(err2);
      if (status2 < 200 || status2 >= 300) return cb(new Error('luu paid-files.json loi ' + status2));
      paidCache = { at: Date.now(), cfg };
      cb(null);
    });
  });
}
function updatePaidCfg(name, paid, cb) {
  updatePaidCfgMutator((cfg) => {
    if (paid) cfg[name] = { price: paid.price }; else delete cfg[name];
  }, cb);
}

// Manifest file tach phan: split-files.json {files:{tenGoc:{size,parts:[...]}}}
function normalizeSplit(data) {
  const out = {};
  const src = (data && data.files) || {};
  Object.keys(src).forEach((k) => {
    const v = src[k] || {};
    if (Array.isArray(v.parts) && v.parts.length) out[k] = { size: Number(v.size) || 0, parts: v.parts.slice() };
  });
  return out;
}

function loadSplitCfg(cb, force) {
  if (!force && splitCache.cfg && Date.now() - splitCache.at < 60000) return cb(null, splitCache.cfg);
  fetchFollow(fileUrl('split-files.json'), ghHeaders(true), 5, (err, res) => {
    if (err) return cb(err);
    if (res.statusCode === 404) { res.resume(); splitCache = { at: Date.now(), cfg: {} }; return cb(null, {}); }
    if (res.statusCode !== 200) { res.resume(); return cb(new Error('split cfg ' + res.statusCode)); }
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (c) => { body += c; if (body.length > 5 * 1024 * 1024) res.destroy(); });
    res.on('end', () => {
      let cfg = {};
      try { cfg = normalizeSplit(JSON.parse(body)); } catch (e) { /* giu rong */ }
      splitCache = { at: Date.now(), cfg };
      cb(null, cfg);
    });
    res.on('error', cb);
  });
}

function updateSplitCfg(mutator, cb) {
  ghApi('GET', '/repos/' + REPO + '/contents/split-files.json?ref=' + encodeURIComponent(BRANCH), null, (err, status, json) => {
    if (err) return cb(err);
    let cfg = {}, sha = null;
    if (status === 200 && json && json.content) {
      sha = json.sha;
      try { cfg = normalizeSplit(JSON.parse(Buffer.from(String(json.content).replace(/\n/g, ''), 'base64').toString('utf8'))); } catch (e) { cfg = {}; }
    } else if (status !== 404) {
      return cb(new Error('doc split-files.json loi ' + status));
    }
    const old = JSON.parse(JSON.stringify(cfg));
    mutator(cfg);
    const body = {
      message: 'Cap nhat danh sach file tach phan',
      content: Buffer.from(JSON.stringify({ files: cfg }, null, 2), 'utf8').toString('base64'),
      branch: BRANCH
    };
    if (sha) body.sha = sha;
    ghApi('PUT', '/repos/' + REPO + '/contents/split-files.json', body, (err2, status2) => {
      if (err2) return cb(err2);
      if (status2 < 200 || status2 >= 300) return cb(new Error('luu split-files.json loi ' + status2));
      splitCache = { at: Date.now(), cfg };
      cb(null, old);
    });
  });
}


// Luot tai xuong tung file: download-counts.json {files:{tenFile:soLuot}}
// trong kho, ghi bang GITHUB_TOKEN phia may chu. Chi tinh khi tai xong
// tron ven file goc; ma sai / tai tung phan truc tiep khong tinh.
function normalizeCounts(data) {
  const out = {};
  if (!data) return out;
  const src = data.files || data;
  if (typeof src !== 'object' || Array.isArray(src)) return out;
  Object.keys(src).forEach((k) => {
    const n = Math.floor(Number(src[k]));
    if (k && Number.isFinite(n) && n > 0) out[k] = n;
  });
  return out;
}

function loadCounts(cb, force) {
  if (!force && countsCache.cfg && Date.now() - countsCache.at < 60000) return cb(null, countsCache.cfg);
  fetchFollow(fileUrl('download-counts.json'), ghHeaders(true), 5, (err, res) => {
    if (err) return cb(err);
    if (res.statusCode === 404) { res.resume(); countsCache = { at: Date.now(), cfg: {} }; return cb(null, {}); }
    if (res.statusCode !== 200) { res.resume(); return cb(new Error('counts ' + res.statusCode)); }
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (c) => { body += c; if (body.length > 5 * 1024 * 1024) res.destroy(); });
    res.on('end', () => {
      let cfg = {};
      try { cfg = normalizeCounts(JSON.parse(body)); } catch (e) { /* giu rong */ }
      countsCache = { at: Date.now(), cfg };
      cb(null, cfg);
    });
    res.on('error', cb);
  });
}

// Doc-sua-ghi download-counts.json. Xung dot sha (409/422, co luot ghi
// khac chen vao) thi doc lai ban moi nhat roi ap dung lai, toi da 5 lan,
// de nhieu luot tai cung luc khong ghi de mat so cua nhau.
function updateCounts(mutator, cb, attempt) {
  attempt = attempt || 0;
  ghApi('GET', '/repos/' + REPO + '/contents/download-counts.json?ref=' + encodeURIComponent(BRANCH), null, (err, status, json) => {
    if (err) return cb(err);
    let cfg = {}, sha = null;
    if (status === 200 && json && json.content) {
      sha = json.sha;
      try { cfg = normalizeCounts(JSON.parse(Buffer.from(String(json.content).replace(/\n/g, ''), 'base64').toString('utf8'))); } catch (e) { cfg = {}; }
    } else if (status !== 404) {
      return cb(new Error('doc download-counts.json loi ' + status));
    }
    if (mutator(cfg) === false) { // khong co gi thay doi, khoi ghi
      countsCache = { at: Date.now(), cfg };
      return cb(null);
    }
    const body = {
      message: 'Cap nhat luot tai xuong',
      content: Buffer.from(JSON.stringify({ files: cfg }, null, 2), 'utf8').toString('base64'),
      branch: BRANCH
    };
    if (sha) body.sha = sha;
    ghApi('PUT', '/repos/' + REPO + '/contents/download-counts.json', body, (err2, status2) => {
      if (!err2 && (status2 === 409 || status2 === 422) && attempt < 5) {
        return setTimeout(() => updateCounts(mutator, cb, attempt + 1), 200 * (attempt + 1));
      }
      if (err2) return cb(err2);
      if (status2 < 200 || status2 >= 300) return cb(new Error('luu download-counts.json loi ' + status2));
      countsCache = { at: Date.now(), cfg };
      cb(null);
    });
  });
}

// Cong mot luot tai: xep hang tuan tu trong tien trinh nay, loi ghi chi
// ghi log chu khong bao gio lam hong luot tai da xong.
function countDownload(name) {
  if (!TOKEN || !name) return;
  countsQueue = countsQueue.then(() => new Promise((resolve) => {
    updateCounts((cfg) => { cfg[name] = (cfg[name] || 0) + 1; }, (err) => {
      if (err) console.error('Khong ghi duoc luot tai cua ' + name + ': ' + err.message);
      resolve();
    });
  })).catch(() => {});
}

// Go so dem khi xoa file (best effort, loi thi chi ghi log).
function removeDownloadCount(name, cb) {
  if (!TOKEN) return cb();
  countsQueue = countsQueue.then(() => new Promise((resolve) => {
    updateCounts((cfg) => {
      if (!Object.prototype.hasOwnProperty.call(cfg, name)) return false;
      delete cfg[name];
    }, (err) => {
      if (err) console.error('Khong go duoc luot tai cua ' + name + ': ' + err.message);
      resolve();
    });
  })).catch(() => {}).then(() => cb());
}

// Doi ten khoa luot tai khi admin doi ten file: giu nguyen so luot.
function renameDownloadCount(oldName, newName, cb) {
  if (!TOKEN || oldName === newName) return cb();
  countsQueue = countsQueue.then(() => new Promise((resolve) => {
    updateCounts((cfg) => {
      if (!Object.prototype.hasOwnProperty.call(cfg, oldName)) return false;
      cfg[newName] = (cfg[newName] || 0) + cfg[oldName];
      delete cfg[oldName];
    }, (err) => resolve(err || null));
  })).catch((e) => e).then((err) => cb(err || null));
}

function partName(original, index) {
  return original + '.part' + String(index).padStart(3, '0');
}

function sendText(res, code, msg) {
  res.writeHead(code, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(msg);
}

function sendJson(res, code, obj, cors) {
  const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
  if (cors) Object.assign(h, corsHeaders());
  res.writeHead(code, h);
  res.end(JSON.stringify(obj));
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-File-Price, X-Update-File, X-Part-Index, X-Part-Total, X-Original-Name, X-Original-Size',
    'Access-Control-Max-Age': '86400'
  };
}

function validName(name) {
  return typeof name === 'string' && name.length > 0 && name.length <= 255 &&
    !name.includes('/') && !name.includes('\\') && !name.includes('..') &&
    !name.includes('\0') && !/[\u0000-\u001f\u007f]/.test(name) &&
    name !== 'paid-files.json' && name !== 'download-counts.json' && name !== 'split-files.json';
}

// Lay release theo tag (cache 60 giay), tao moi neu chua co va co token.
// File ban o tag "files", dinh kem dien dan o tag rieng de khong lan nhau.
function getReleaseByTag(tag, releaseName, cache, setCache, create, cb) {
  if (cache.release && Date.now() - cache.at < 60000) return cb(null, cache.release);
  ghApi('GET', '/repos/' + REPO + '/releases/tags/' + encodeURIComponent(tag), null, (err, status, json) => {
    if (err) return cb(err);
    if (status === 200 && json) { setCache({ at: Date.now(), release: json }); return cb(null, json); }
    if (status === 404 && create) {
      return ghApi('POST', '/repos/' + REPO + '/releases',
        { tag_name: tag, name: releaseName, draft: false, prerelease: false },
        (err2, status2, json2) => {
          if (err2) return cb(err2);
          if ((status2 === 200 || status2 === 201) && json2) {
            setCache({ at: Date.now(), release: json2 });
            return cb(null, json2);
          }
          cb(new Error('tao release loi ' + status2));
        });
    }
    if (status === 404) return cb(null, null);
    cb(new Error('doc release loi ' + status));
  });
}
function getRelease(create, cb) {
  getReleaseByTag(RELEASE_TAG, 'File chia se', releaseCache,
    (v) => { releaseCache = v; }, create, cb);
}
function getAttachmentRelease(create, cb) {
  getReleaseByTag(ATTACHMENT_RELEASE_TAG, 'Dinh kem dien dan', attachmentReleaseCache,
    (v) => { attachmentReleaseCache = v; }, create, cb);
}

function listAssets(release, cb) {
  const all = [];
  let page = 1;
  (function next() {
    apiJson('GET', release.assets_url + '?per_page=100&page=' + page, ghHeaders(false), null, (err, status, json) => {
      if (err) return cb(err);
      if (status !== 200 || !Array.isArray(json)) return cb(new Error('liet ke asset loi ' + status));
      json.forEach((a) => all.push(a));
      if (json.length === 100) { page++; return next(); }
      cb(null, all);
    });
  })();
}

function pipeToClient(res, name, up, countName) {
  const headers = {
    'Content-Type': up.headers['content-type'] || 'application/octet-stream',
    'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(name),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  };
  if (up.headers['content-length']) headers['Content-Length'] = up.headers['content-length'];
  res.writeHead(200, headers);
  if (countName) res.once('finish', () => countDownload(countName));
  up.pipe(res);
  up.on('error', () => res.destroy());
}

// Tai file: uu tien ban trong thu muc files/ cua kho, khong co thi lay
// asset cua release "files" (file lon tai len qua /upload nam o day).
function streamFile(res, name, countName) {
  fetchFollow(fileUrl('files/' + name), ghHeaders(true), 5, (err, up) => {
    if (!err && up.statusCode === 200) return pipeToClient(res, name, up, countName);
    if (up) up.resume();
    if (err || up.statusCode !== 404) {
      if (!err) return sendText(res, 502, 'Khong lay duoc file (ma ' + up.statusCode + '), thu lai sau nha.');
      // loi mang khi doc kho: van thu tiep duong release
    }
    getRelease(false, (err2, release) => {
      if (err2 || !release) return sendText(res, 404, 'Khong tim thay file.');
      listAssets(release, (err3, assets) => {
        if (err3) return sendText(res, 502, 'Khong lay duoc file, thu lai sau nha.');
        const asset = assets.find((a) => a.name === name);
        if (!asset) return sendText(res, 404, 'Khong tim thay file.');
        const h = ghHeaders(false);
        h['Accept'] = 'application/octet-stream';
        fetchFollow(asset.url, h, 5, (err4, up2) => {
          if (err4) return sendText(res, 502, 'Khong lay duoc file, thu lai sau nha.');
          if (up2.statusCode !== 200) { up2.resume(); return sendText(res, 502, 'Khong lay duoc file (ma ' + up2.statusCode + '), thu lai sau nha.'); }
          pipeToClient(res, name, up2, countName);
        });
      });
    });
  });
}

function streamParts(res, name, entry, countName) {
  const headers = {
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(name),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  };
  if (entry.size) headers['Content-Length'] = entry.size;
  let i = 0, started = false;
  if (countName) res.once('finish', () => countDownload(countName));
  (function next() {
    if (i >= entry.parts.length) return res.end();
    const part = entry.parts[i++];
    fetchPart(part, (err, up) => {
      if (err || !up) {
        if (!started) return sendText(res, 502, 'Khong lay duoc file (thieu mot phan), thu lai sau nha.');
        return res.destroy();
      }
      if (!started) { started = true; res.writeHead(200, headers); }
      up.pipe(res, { end: false });
      up.on('end', next);
      up.on('error', () => res.destroy());
    });
  })();
}

// Lay stream mot file don: thu muc files/ truoc, khong co thi asset release.
function fetchPart(name, cb) {
  fetchFollow(fileUrl('files/' + name), ghHeaders(true), 5, (err, up) => {
    if (!err && up.statusCode === 200) return cb(null, up);
    if (up) up.resume();
    getRelease(false, (err2, release) => {
      if (err2 || !release) return cb(new Error('no release'));
      listAssets(release, (err3, assets) => {
        if (err3) return cb(err3);
        const asset = assets.find((a) => a.name === name);
        if (!asset) return cb(new Error('not found'));
        const h = ghHeaders(false);
        h['Accept'] = 'application/octet-stream';
        fetchFollow(asset.url, h, 5, (err4, up2) => {
          if (err4) return cb(err4);
          if (up2.statusCode !== 200) { up2.resume(); return cb(new Error('asset ' + up2.statusCode)); }
          cb(null, up2);
        });
      });
    });
  });
}


// Liet ke file phia may chu bang GITHUB_TOKEN (trinh duyet khong phai goi
// GitHub khong khoa, tranh gioi han 60 luot/gio theo IP lam mat danh sach).
// Loi tung nguon chi thanh canh bao, cac nguon con lai van hien binh thuong.
// Dem danh sach 5 giay + gop cac yeu cau cung luc thanh mot lan goi GitHub,
// tranh spam /list khuech dai thanh nhieu lan goi API phia sau.
let listCache = { at: 0, code: 0, obj: null };
let listWaiters = null;
function invalidateListCache() { listCache = { at: 0, code: 0, obj: null }; }
function handleList(req, res) {
  if (listCache.obj && Date.now() - listCache.at < 5000) {
    return sendJson(res, listCache.code, listCache.obj, true);
  }
  if (listWaiters) { listWaiters.push(res); return; }
  listWaiters = [res];
  buildList((code, obj) => {
    const waiters = listWaiters || [];
    listWaiters = null;
    if (code === 200) listCache = { at: Date.now(), code, obj };
    waiters.forEach((r) => { if (!r.writableEnded) sendJson(r, code, obj, true); });
  });
}
function buildList(cb) {
  const warnings = [];
  let repoFiles = [], releaseFiles = [], paidCfg = {}, splitCfg = {}, countsCfg = {};
  let repoOk = false, releaseOk = false, pending = 5;
  const done = () => {
    if (--pending > 0) return;
    const seen = {}, merged = [];
    repoFiles.concat(releaseFiles).forEach((a) => {
      if (seen[a.name]) return;
      seen[a.name] = 1;
      merged.push(a);
    });
    const partNames = {}, splitEntries = [];
    Object.keys(splitCfg).forEach((orig) => {
      const e = splitCfg[orig] || {};
      if (!Array.isArray(e.parts) || !e.parts.length) return;
      e.parts.forEach((pn) => { partNames[pn] = 1; });
      if (!e.parts.some((pn) => merged.some((a) => a.name === pn))) return;
      splitEntries.push({ name: orig, size: e.size || 0, source: 'split', parts: e.parts.slice(), created_at: 0 });
    });
    const files = merged.filter((a) => !partNames[a.name] && !splitCfg[a.name])
      .concat(splitEntries)
      .sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0))
      .map((a) => {
        const paid = paidCfg[a.name];
        return Object.assign({}, a, {
          downloads: countsCfg[a.name] || 0,
          paid: paid && paid.price > 0 ? { price: paid.price } : null
        });
      });
    if (!repoOk && !releaseOk && !files.length) {
      return cb(502, {
        error: 'Chưa tải được danh sách file từ GitHub. ' + (warnings[0] || 'Thử lại sau nha.'),
        warnings
      });
    }
    cb(200, { files, allAssets: merged, warnings });
  };
  ghApi('GET', '/repos/' + REPO + '/contents/files?ref=' + encodeURIComponent(BRANCH), null, (err, status, json) => {
    if (!err && status === 404) { repoOk = true; }
    else if (!err && status === 200 && Array.isArray(json)) {
      repoOk = true;
      repoFiles = json.filter((it) => it.type === 'file').map((it) => ({
        name: it.name, size: it.size || 0, id: it.sha, sha: it.sha, source: 'repo', created_at: 0
      }));
    } else {
      warnings.push('Không đọc được thư mục files/ trên GitHub' +
        (err ? ' (lỗi mạng phía máy chủ)' : ' (lỗi ' + status + ')') + ', danh sách có thể thiếu file cũ.');
    }
    done();
  });
  getRelease(false, (err, release) => {
    if (err) {
      warnings.push('Không đọc được kho file lớn trên GitHub, danh sách có thể thiếu file tải lên qua Giaulink.');
      return done();
    }
    if (!release) { releaseOk = true; return done(); }
    listAssets(release, (err2, assets) => {
      if (err2) {
        warnings.push('Không đọc được danh sách file lớn trên GitHub, danh sách có thể thiếu file tải lên qua Giaulink.');
      } else {
        releaseOk = true;
        releaseFiles = assets.map((a) => ({
          name: a.name, size: a.size || 0, id: a.id, source: 'release', created_at: a.created_at || 0
        }));
      }
      done();
    });
  });
  loadPaidCfg((err, cfg) => {
    if (err) warnings.push('Không đọc được giá/mã file trả phí, file trả phí có thể hiện chưa đúng.');
    else paidCfg = cfg || {};
    done();
  }, true);
  loadSplitCfg((err, cfg) => {
    if (err) warnings.push('Không đọc được danh sách file tách phần, file lớn có thể hiện từng phần riêng.');
    else splitCfg = cfg || {};
    done();
  }, true);
  loadCounts((err, cfg) => {
    if (err) warnings.push('Không đọc được lượt tải xuống, số lượt tải có thể hiện chưa đúng.');
    else countsCfg = cfg || {};
    done();
  }, true);
}

// Tai file tra phi: phai dang nhap va DA MUA file bang so du (quyen so
// huu vinh vien theo tai khoan, kiem tra phia Supabase bang khoa may chu),
// hoac la admin. Khong con ma mo khoa. Token gui trong body POST (khong
// nam tren URL). File mien phi tai thang nhu cu.
function handleDownload(req, res, name, accessToken) {
  if (!validName(name)) return sendText(res, 400, 'Ten file khong hop le.');
  loadSplitCfg((splitErr, splitCfg) => {
    const entry = splitErr ? null : splitCfg[name];
    const isPart = !splitErr && Object.keys(splitCfg).some((k) => splitCfg[k].parts.includes(name));
    if (isPart) return sendText(res, 403, 'Day la mot phan cua file lon, hay tai file goc tren web nha.');
    loadPaidCfg((err, cfg) => {
      if (err) return sendText(res, 502, 'Dich vu dang loi, thu lai sau nha.');
      const paid = cfg[name];
      const serve = () => {
        if (entry) return streamParts(res, name, entry, name);
        streamFile(res, name, name);
      };
      if (!paid || !(paid.price > 0)) return serve();
      verifyUserToken(accessToken, (authErr, user) => {
        if (authErr) return sendText(res, authErr.code, authErr.msg);
        checkAdminUser(user, (adminErr, isAdmin) => {
          if (!adminErr && isAdmin) return serve();
          // Khong xac minh duoc admin thi khong cap quyen admin; nguoi da
          // mua that van tai duoc theo quyen so huu cua chinh minh.
          checkFilePurchase(user.id, name, (chkErr, owned) => {
            if (chkErr) return sendText(res, 502, 'Chua kiem tra duoc quyen tai file, thu lai sau nha.');
            if (!owned) return sendText(res, 403, 'Ban chua mua file nay. Vao web bam Mua bang so du, mua mot lan la tai lai vinh vien nha.');
            serve();
          });
        });
      });
    }, true);
  });
}

// Xac thuc dang nhap: hoi Supabase Auth xem access token la cua ai.
// Tra ve user {id, email}; khong tin bat ky thong tin nao trinh duyet khai.
function verifyUserToken(token, cb) {
  if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
    return cb({ code: 500, msg: 'Máy chủ chưa cấu hình SUPABASE_URL/SUPABASE_ANON_KEY trên Railway. Chủ web thêm 2 biến này vào dịch vụ Giaulink rồi thử lại nha.' });
  }
  const t = String(token || '').trim();
  if (!t) return cb({ code: 401, msg: 'Bạn cần đăng nhập Tài khoản Acloud trước nha.' });
  apiJson('GET', SUPABASE_URL + '/auth/v1/user',
    { 'apikey': SUPABASE_ANON_KEY, 'Authorization': 'Bearer ' + t }, null,
    (err, status, json) => {
      if (err) return cb({ code: 502, msg: 'Không kiểm tra được đăng nhập với Supabase, thử lại sau nha.' });
      if (status !== 200 || !json || !json.id) {
        return cb({ code: 401, msg: 'Phiên đăng nhập hết hạn hoặc không hợp lệ, đăng nhập lại trên web rồi thử lại nha.' });
      }
      cb(null, json);
    });
}
function verifyUser(req, cb) {
  const auth = req.headers['authorization'] || '';
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  verifyUserToken(m ? m[1] : '', cb);
}
function isOwnerUser(user) {
  return !!(user && user.email && String(user.email).trim().toLowerCase() === ADMIN_EMAIL);
}
// Kiem tra admin that phia may chu: OWNER theo email da xac thuc, hoac
// admin duoc cap trong admin_users. Owner van qua khi SQL quan ly admin
// chua chay. Loi mang/SQL chua co/khong co khoa may chu thi bao loi va
// KHONG cap quyen cho tai khoan khac.
function checkAdminUser(user, cb) {
  if (isOwnerUser(user)) return cb(null, true);
  if (!user || !user.id) return cb(null, false);
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    return cb(new Error('may chu chua cau hinh khoa bi mat Supabase'));
  }
  apiJson('POST', SUPABASE_URL + '/rest/v1/rpc/is_admin_user_id',
    supabaseServiceHeaders(), { p_user_id: user.id }, (err, status, json) => {
      if (err) return cb(err);
      if (status < 200 || status >= 300 || typeof json !== 'boolean') {
        return cb(new Error('Supabase tu choi kiem tra admin (loi ' + status + ')'));
      }
      cb(null, json);
    });
}
// Xac thuc admin: dang nhap + owner/admin duoc cap.
function verifyAdmin(req, cb) {
  verifyUser(req, (err, user) => {
    if (err) return cb(err);
    checkAdminUser(user, (adminErr, isAdmin) => {
      if (adminErr) {
        return cb({ code: 502, msg: 'Chưa kiểm tra được quyền admin, thử lại sau nha.' });
      }
      if (!isAdmin) return cb({ code: 403, msg: 'Chỉ tài khoản admin mới làm được việc này nha.' });
      cb(null);
    });
  });
}

// ===== Dinh kem dien dan qua Giaulink (toi da 100 MB/tệp) =====
// Luu o release rieng "forum-attachments", tach khoi file ban tag "files".
// Dang nhap moi tai len; tai khoan moi duoi 1 gio va tai khoan dang bi cam
// chat bi chan (OWNER/admin duoc mien). Chi nhan loai tep an toan.
const ATTACHMENT_TYPES = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
  webp: 'image/webp', avif: 'image/avif',
  pdf: 'application/pdf', txt: 'text/plain', md: 'text/markdown', csv: 'text/csv',
  zip: 'application/zip', rar: 'application/vnd.rar', '7z': 'application/x-7z-compressed',
  doc: 'application/msword',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  ppt: 'application/vnd.ms-powerpoint',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  mp3: 'audio/mpeg', ogg: 'audio/ogg', wav: 'audio/wav',
  mp4: 'video/mp4', webm: 'video/webm', json: 'application/json'
};
const ATTACHMENT_IMAGE_EXTS = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'avif'];
let attachmentAssetCache = { at: 0, map: null };

function attachmentExt(name) {
  const m = /\.([A-Za-z0-9]{1,10})$/.exec(String(name || ''));
  return m ? m[1].toLowerCase() : '';
}
function checkForumMute(userId, cb) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) return cb(null, false);
  apiJson('GET',
    SUPABASE_URL + '/rest/v1/forum_mutes?select=muted_until&user_id=eq.' +
      encodeURIComponent(userId),
    supabaseServiceHeaders(), null, (err, status, json) => {
      // Bang cam chat chua co (SQL chan spam chua chay) thi bo qua buoc nay.
      if (err || status === 404 || status === 400) return cb(null, false);
      if (status < 200 || status >= 300 || !Array.isArray(json)) return cb(null, false);
      if (!json.length) return cb(null, false);
      const until = json[0].muted_until;
      cb(null, !until || new Date(until).getTime() > Date.now());
    });
}
function handleForumAttachmentUpload(req, res, originalName) {
  const fail = (code, msg) => {
    /* Xa het du lieu dang gui roi moi tra loi, tranh dut ket noi giua
       chung lam trinh duyet khong doc duoc thong bao loi. */
    let responded = false;
    const respond = () => {
      if (responded || res.writableEnded) return;
      responded = true;
      sendJson(res, code, { error: msg }, true);
    };
    req.on('data', () => {});
    req.once('end', respond);
    req.once('error', respond);
    setTimeout(respond, 2000).unref();
    req.resume();
  };
  if (!validName(originalName)) return fail(400, 'Tên tệp không hợp lệ.');
  const ext = attachmentExt(originalName);
  const mime = ATTACHMENT_TYPES[ext];
  if (!mime) {
    return fail(415, 'Loại tệp này không được đính kèm. Chỉ nhận ảnh, PDF, văn bản, nén zip/rar/7z, Office, nhạc/video phổ biến; chặn file thực thi và script.');
  }
  const len = Number(req.headers['content-length'] || 0);
  if (!len) return fail(400, 'Thiếu dung lượng tệp, chọn lại tệp rồi thử nha.');
  const isImage = ATTACHMENT_IMAGE_EXTS.includes(ext);
  if (isImage && len > MAX_ATTACHMENT_IMAGE) {
    return fail(413, 'Ảnh nặng quá, tối đa 10 MB một ảnh thôi nha.');
  }
  if (len > MAX_ATTACHMENT) {
    return fail(413, 'Tệp nặng quá, tối đa 100 MB một tệp thôi nha.');
  }
  const sentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (sentType && sentType !== 'application/octet-stream' &&
      sentType !== mime && !(ext === 'jpg' && sentType === 'image/jpg') &&
      !(ext === 'zip' && sentType === 'application/x-zip-compressed') &&
      !(ext === 'rar' && sentType === 'application/x-rar-compressed')) {
    return fail(415, 'Loại tệp không khớp phần mở rộng, chọn lại tệp gốc nha.');
  }

  verifyUser(req, (authErr, user) => {
    if (authErr) return fail(authErr.code, authErr.msg);
    checkAdminUser(user, (adminErr, isAdmin) => {
      const proceed = () => {
        if (!TOKEN) {
          return fail(500, 'Máy chủ chưa cấu hình GITHUB_TOKEN trên Railway nên chưa tải đính kèm lên được.');
        }
        getAttachmentRelease(true, (err, release) => {
          if (err || !release || !release.upload_url) {
            return fail(502, 'Không chuẩn bị được chỗ chứa đính kèm, thử lại sau nha.');
          }
          const stored = 'forum-' + String(user.id).slice(0, 8) + '-' +
            Date.now().toString(36) + '-' + crypto.randomBytes(8).toString('hex') +
            '.' + ext;
          streamAttachmentToGitHub(req, res, stored, originalName, len, mime, release);
        });
      };
      if (!adminErr && isAdmin) return proceed();
      const created = user.created_at ? new Date(user.created_at).getTime() : 0;
      if (!created || Date.now() - created < 60 * 60 * 1000) {
        return fail(403, 'Tài khoản mới dưới 1 giờ chưa được đính kèm tệp. Chờ đủ 1 giờ rồi thử lại nha.');
      }
      checkForumMute(user.id, (muteErr, muted) => {
        if (muted) return fail(403, 'Bạn đang bị cấm chat/đăng bài nên chưa đính kèm tệp được.');
        proceed();
      });
    });
  });
}
function streamAttachmentToGitHub(req, res, stored, originalName, len, mime, release) {
  const uploadBase = String(release.upload_url).replace(/\{\?name,label\}$/, '');
  let u;
  try { u = new URL(uploadBase + '?name=' + encodeURIComponent(stored)); }
  catch (e) { req.resume(); return sendJson(res, 502, { error: 'Địa chỉ tải đính kèm không hợp lệ, thử lại sau nha.' }, true); }
  const headers = ghHeaders(false);
  headers['Content-Type'] = mime;
  headers['Content-Length'] = len;
  const up = transport(u).request(u, { method: 'POST', headers }, (upRes) => {
    let text = '';
    upRes.setEncoding('utf8');
    upRes.on('data', (c) => { text += c; if (text.length > 1024 * 1024) upRes.destroy(); });
    upRes.on('end', () => {
      if (upRes.statusCode !== 201) {
        let detail = '';
        try { const j = JSON.parse(text); if (j && j.message) detail = ' GitHub báo: ' + j.message; } catch (e) { /* bo qua */ }
        return sendJson(res, 502, { error: 'Không tải được đính kèm lên (lỗi ' + upRes.statusCode + ').' + detail }, true);
      }
      attachmentReleaseCache = { at: 0, release: null };
      attachmentAssetCache = { at: 0, map: null };
      sendJson(res, 200, {
        ok: true,
        name: originalName,
        stored_name: stored,
        size: len,
        mime,
        is_image: ATTACHMENT_IMAGE_EXTS.includes(attachmentExt(stored)),
        url: '/forum-attachment?name=' + encodeURIComponent(stored) +
          '&download=' + encodeURIComponent(originalName)
      }, true);
    });
  });
  let sent = 0, aborted = false;
  req.on('data', (chunk) => {
    sent += chunk.length;
    if (sent > MAX_ATTACHMENT && !aborted) {
      aborted = true;
      up.destroy(new Error('qua 100 MB'));
      req.destroy();
      sendJson(res, 413, { error: 'Tệp nặng quá, tối đa 100 MB một tệp thôi nha.' }, true);
    }
  });
  req.on('error', () => { if (!aborted) up.destroy(new Error('trinh duyet ngat')); });
  up.on('error', () => {
    if (aborted || res.headersSent) return;
    sendJson(res, 502, { error: 'Mất kết nối khi đang tải đính kèm lên, thử lại nha.' }, true);
  });
  req.pipe(up);
}

// ===== Avatar tai khoan (toi da 5 MB, chi anh that) =====
// Doc vao bo nho toi da 5 MB de kiem chu ky anh truoc khi luu, tranh
// doi ten file khac thanh .png. Luu cung release forum-attachments,
// ten rieng avatar-... va doc qua /forum-attachment?inline=1.
function sniffAvatarImage(buf) {
  if (!buf || buf.length < 12) return null;
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
      buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a) {
    return { ext: 'png', mime: 'image/png' };
  }
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { ext: 'jpg', mime: 'image/jpeg' };
  }
  const head = buf.slice(0, 12).toString('ascii');
  if (head.indexOf('GIF87a') === 0 || head.indexOf('GIF89a') === 0) {
    return { ext: 'gif', mime: 'image/gif' };
  }
  if (head.slice(0, 4) === 'RIFF' && head.slice(8, 12) === 'WEBP') {
    return { ext: 'webp', mime: 'image/webp' };
  }
  const brand = buf.slice(4, 12).toString('ascii');
  if (brand.indexOf('ftyp') === 0 &&
      (brand.indexOf('avif') > -1 || brand.indexOf('avis') > -1)) {
    return { ext: 'avif', mime: 'image/avif' };
  }
  return null;
}
function handleAvatarUpload(req, res, originalName) {
  const fail = (code, msg) => {
    let responded = false;
    const respond = () => {
      if (responded || res.writableEnded) return;
      responded = true;
      sendJson(res, code, { error: msg }, true);
    };
    req.on('data', () => {});
    req.once('end', respond);
    req.once('error', respond);
    setTimeout(respond, 2000).unref();
    req.resume();
  };
  if (!validName(originalName)) return fail(400, 'Tên ảnh không hợp lệ.');
  const declaredExt = attachmentExt(originalName);
  if (!ATTACHMENT_IMAGE_EXTS.includes(declaredExt)) {
    return fail(415, 'Avatar chỉ nhận ảnh PNG, JPG, GIF, WebP hoặc AVIF nha.');
  }
  const len = Number(req.headers['content-length'] || 0);
  if (!len) return fail(400, 'Thiếu dung lượng ảnh, chọn lại ảnh rồi thử nha.');
  if (len > MAX_AVATAR) return fail(413, 'Ảnh avatar nặng quá, tối đa 5 MB thôi nha.');
  const sentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (sentType && sentType !== 'application/octet-stream' &&
      !Object.values(ATTACHMENT_TYPES).includes(sentType)) {
    return fail(415, 'Loại ảnh chưa hợp lệ, chọn lại ảnh gốc nha.');
  }

  verifyUser(req, (authErr, user) => {
    if (authErr) return fail(authErr.code, authErr.msg);
    if (!TOKEN) {
      return fail(500, 'Máy chủ chưa cấu hình khóa lưu trữ nên chưa tải avatar lên được.');
    }
    const chunks = [];
    let total = 0;
    let tooBig = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_AVATAR) {
        tooBig = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('error', () => sendJson(res, 502, { error: 'Mất kết nối khi đang tải avatar, thử lại nha.' }, true));
    req.on('end', () => {
      if (tooBig) {
        return sendJson(res, 413, { error: 'Ảnh avatar nặng quá, tối đa 5 MB thôi nha.' }, true);
      }
      const buf = Buffer.concat(chunks);
      const sniffed = sniffAvatarImage(buf);
      if (!sniffed) {
        return sendJson(res, 415, { error: 'Tệp này không phải ảnh thật. Chọn ảnh PNG, JPG, GIF, WebP hoặc AVIF nha.' }, true);
      }
      getAttachmentRelease(true, (err, release) => {
        if (err || !release || !release.upload_url) {
          return sendJson(res, 502, { error: 'Không chuẩn bị được chỗ chứa avatar, thử lại sau nha.' }, true);
        }
        const stored = 'avatar-' + String(user.id).slice(0, 8) + '-' +
          Date.now().toString(36) + '-' + crypto.randomBytes(8).toString('hex') +
          '.' + sniffed.ext;
        const uploadBase = String(release.upload_url).replace(/\{\?name,label\}$/, '');
        let u;
        try { u = new URL(uploadBase + '?name=' + encodeURIComponent(stored)); }
        catch (e) {
          return sendJson(res, 502, { error: 'Địa chỉ tải avatar không hợp lệ, thử lại sau nha.' }, true);
        }
        const headers = ghHeaders(false);
        headers['Content-Type'] = sniffed.mime;
        headers['Content-Length'] = buf.length;
        const up = transport(u).request(u, { method: 'POST', headers }, (upRes) => {
          let text = '';
          upRes.setEncoding('utf8');
          upRes.on('data', (c) => { text += c; if (text.length > 1024 * 1024) upRes.destroy(); });
          upRes.on('end', () => {
            if (upRes.statusCode !== 201) {
              return sendJson(res, 502, { error: 'Không tải được avatar lên (lỗi ' + upRes.statusCode + ').' }, true);
            }
            attachmentReleaseCache = { at: 0, release: null };
            attachmentAssetCache = { at: 0, map: null };
            sendJson(res, 200, {
              ok: true,
              name: originalName,
              stored_name: stored,
              size: buf.length,
              mime: sniffed.mime,
              is_image: true,
              url: '/forum-attachment?name=' + encodeURIComponent(stored) +
                '&download=' + encodeURIComponent(originalName) + '&inline=1'
            }, true);
          });
        });
        up.on('error', () => {
          if (!res.headersSent) {
            sendJson(res, 502, { error: 'Mất kết nối khi đang tải avatar lên, thử lại nha.' }, true);
          }
        });
        up.end(buf);
      });
    });
  });
}

function loadAttachmentAssets(cb) {
  if (attachmentAssetCache.map && Date.now() - attachmentAssetCache.at < 60000) {
    return cb(null, attachmentAssetCache.map);
  }
  getAttachmentRelease(false, (err, release) => {
    if (err) return cb(err);
    if (!release) return cb(null, {});
    listAssets(release, (err2, assets) => {
      if (err2) return cb(err2);
      const map = {};
      assets.forEach((a) => { map[a.name] = a; });
      attachmentAssetCache = { at: Date.now(), map };
      cb(null, map);
    });
  });
}
function handleForumAttachmentDownload(req, res, stored, downloadName, inline) {
  if (!/^(forum|avatar)-[A-Za-z0-9-]+\.[A-Za-z0-9]{1,10}$/.test(String(stored || ''))) {
    return sendText(res, 400, 'Tên đính kèm không hợp lệ.');
  }
  const ext = attachmentExt(stored);
  const mime = ATTACHMENT_TYPES[ext];
  if (!mime) return sendText(res, 415, 'Loại đính kèm không được hỗ trợ.');
  const safeName = validName(downloadName) ? downloadName : stored;
  loadAttachmentAssets((err, map) => {
    if (err) return sendText(res, 502, 'Không lấy được đính kèm, thử lại sau nha.');
    const asset = map[stored];
    if (!asset) return sendText(res, 404, 'Không tìm thấy đính kèm.');
    const h = ghHeaders(false);
    h['Accept'] = 'application/octet-stream';
    fetchFollow(asset.url, h, 5, (err2, up) => {
      if (err2) return sendText(res, 502, 'Không lấy được đính kèm, thử lại sau nha.');
      if (up.statusCode !== 200) {
        up.resume();
        return sendText(res, 502, 'Không lấy được đính kèm (mã ' + up.statusCode + '), thử lại sau nha.');
      }
      const canInline = inline && (
        ATTACHMENT_IMAGE_EXTS.includes(ext) ||
        ['pdf', 'txt', 'md', 'mp3', 'ogg', 'wav', 'mp4', 'webm'].includes(ext)
      );
      const headers = {
        'Content-Type': mime,
        'Content-Disposition': (canInline ? 'inline' : 'attachment') +
          "; filename*=UTF-8''" + encodeURIComponent(safeName),
        'Cache-Control': 'public, max-age=604800, immutable',
        'X-Content-Type-Options': 'nosniff',
        'Access-Control-Allow-Origin': '*'
      };
      if (up.headers['content-length']) headers['Content-Length'] = up.headers['content-length'];
      else if (asset.size) headers['Content-Length'] = asset.size;
      res.writeHead(200, headers);
      up.pipe(res);
      up.on('error', () => res.destroy());
    });
  });
}

// Tai file len moi, hoac CAP NHAT file da co (header X-Update-File = ten
// file goc can thay). Cap nhat giu nguyen gia/trang thai tra phi, luot tai
// va quyen so huu cua nguoi da mua (quyen gan theo ten file + tai khoan).
// File lon tach phan cap nhat duoc ca hai chieu don <-> tach phan, phan cu
// thua bi xoa sach o finishUpload.
function handleUpload(req, res, name) {
  const fail = (code, msg) => { req.resume(); sendJson(res, code, { error: msg }, true); };
  if (!validName(name)) return fail(400, 'Tên file không hợp lệ.');
  const len = Number(req.headers['content-length'] || 0);
  if (!len) return fail(400, 'Thiếu dung lượng file, chọn lại file rồi thử nha.');
  if (len > MAX_UPLOAD) return fail(413, 'File nặng quá, tối đa 1 GB một file thôi nha.');
  let updateTarget = '';
  try { updateTarget = decodeURIComponent(req.headers['x-update-file'] || '').trim(); } catch (e) { updateTarget = ''; }
  const isUpdate = !!updateTarget;
  if (isUpdate && !validName(updateTarget)) return fail(400, 'Tên file cần cập nhật không hợp lệ.');
  const price = parseInt(req.headers['x-file-price'] || '0', 10) || 0;
  if (!isUpdate && price > 0 && price < 1000) return fail(400, 'Giá file trả phí tối thiểu 1.000đ nha.');
  // Cap nhat: bo qua gia trinh duyet gui, giu nguyen cau hinh tra phi cu.
  const paid = !isUpdate && price >= 1000 ? { price } : null;
  // Thong tin tach phan (file tren 1 GB): web cat thanh cac phan 512 MB,
  // gui lan luot kem phan may/tong may phan + ten/dung luong goc.
  const partIndex = parseInt(req.headers['x-part-index'] || '0', 10) || 0;
  const partTotal = parseInt(req.headers['x-part-total'] || '0', 10) || 0;
  let originalName = '';
  try { originalName = decodeURIComponent(req.headers['x-original-name'] || ''); } catch (e) { originalName = ''; }
  const originalSize = Number(req.headers['x-original-size'] || 0);
  let part = null;
  if (partTotal > 0) {
    if (!validName(originalName) || partIndex < 1 || partIndex > partTotal || partTotal > MAX_PARTS ||
        !originalSize || originalSize > MAX_TOTAL || name !== partName(originalName, partIndex)) {
      return fail(400, 'Thông tin tách phần không hợp lệ, tải lại trang rồi thử lại nha.');
    }
    part = { index: partIndex, total: partTotal, originalName, originalSize };
  }
  if (isUpdate) {
    const targetOk = part ? originalName === updateTarget : name === updateTarget;
    if (!targetOk) return fail(400, 'File cập nhật phải giữ nguyên tên file cũ nha.');
  }

  // Chua doc body o day: trinh duyet gui file, may chu tam dung stream
  // trong luc xac thuc + chuan bi release, xong moi pipe thang len GitHub.
  verifyAdmin(req, (authErr) => {
    if (authErr) return fail(authErr.code, authErr.msg);
    if (!TOKEN) {
      return fail(500, 'Máy chủ chưa cấu hình GITHUB_TOKEN trên Railway nên chưa tải file lên được. Chủ web thêm biến GITHUB_TOKEN (khóa GitHub chỉ kho web-buimanhtien, quyền Contents: Read and write) vào dịch vụ Giaulink rồi thử lại nha.');
    }
    getRelease(true, (err, release) => {
      if (err || !release || !release.upload_url) {
        return fail(502, 'Không chuẩn bị được chỗ chứa file trên GitHub, thử lại sau nha.');
      }
      listAssets(release, (err2, assets) => {
        if (err2) return fail(502, 'Không đọc được danh sách file cũ trên GitHub, thử lại sau nha.');
        const dup = assets.find((a) => a.name === name);
        const startUpload = () => streamToGitHub(req, res, name, len, paid, release, part, isUpdate);
        if (isUpdate) {
          // Chi cap nhat file dang co that (ban don, ban tach phan,
          // hoac ban cu trong thu muc files/).
          return loadSplitCfg((splitErr, splitCfg) => {
            const exists = (!splitErr && !!splitCfg[updateTarget]) ||
              assets.some((a) => a.name === updateTarget || a.name.indexOf(updateTarget + '.part') === 0);
            if (exists) {
              if (!dup) return startUpload();
              return ghApi('DELETE', '/repos/' + REPO + '/releases/assets/' + dup.id, null, (err3, status3) => {
                if (err3 || (status3 !== 204 && status3 !== 404)) {
                  return fail(502, 'Không xóa được bản cũ trên GitHub, thử lại sau nha.');
                }
                startUpload();
              });
            }
            ghApi('GET', '/repos/' + REPO + '/contents/files/' + encodeURIComponent(updateTarget) +
              '?ref=' + encodeURIComponent(BRANCH), null, (err4, status4) => {
              if (err4 || status4 !== 200) {
                return fail(404, 'Không tìm thấy file cũ để cập nhật, tải lại danh sách rồi thử lại nha.');
              }
              startUpload();
            });
          }, true);
        }
        if (!dup) return startUpload();
        // Trung ten: xoa asset cu truoc roi moi tai ban moi len (ghi de).
        ghApi('DELETE', '/repos/' + REPO + '/releases/assets/' + dup.id, null, (err3, status3) => {
          if (err3 || (status3 !== 204 && status3 !== 404)) {
            return fail(502, 'Không xóa được file cũ trùng tên trên GitHub, thử lại sau nha.');
          }
          startUpload();
        });
      });
    });
  });
}

function streamToGitHub(req, res, name, len, paid, release, part, isUpdate) {
  const uploadBase = String(release.upload_url).replace(/\{\?name,label\}$/, '');
  const url = uploadBase + '?name=' + encodeURIComponent(name);
  let u;
  try { u = new URL(url); } catch (e) { req.resume(); return sendJson(res, 502, { error: 'Địa chỉ tải lên GitHub không hợp lệ, thử lại sau nha.' }, true); }
  const headers = ghHeaders(false);
  headers['Content-Type'] = req.headers['content-type'] || 'application/octet-stream';
  headers['Content-Length'] = len;
  const up = transport(u).request(u, { method: 'POST', headers }, (upRes) => {
    let text = '';
    upRes.setEncoding('utf8');
    upRes.on('data', (c) => { text += c; if (text.length > 1024 * 1024) upRes.destroy(); });
    upRes.on('end', () => {
      if (upRes.statusCode !== 201) {
        let detail = '';
        try { const j = JSON.parse(text); if (j && j.message) detail = ' GitHub báo: ' + j.message; } catch (e) { /* bo qua */ }
        return sendJson(res, 502, { error: 'GitHub từ chối file (lỗi ' + upRes.statusCode + ').' + detail }, true);
      }
      releaseCache = { at: 0, release: null };
      // Xoa ban cu trong thu muc files/ (neu co) de danh sach/tai xuong
      // chi con ban moi nhat o release. Loi o buoc nay khong chan ket qua.
      deleteRepoCopy(name, () => {
        finishUpload(res, name, paid, part, isUpdate);
      });
    });
  });
  let sent = 0, aborted = false;
  req.on('data', (chunk) => {
    sent += chunk.length;
    if (sent > MAX_UPLOAD && !aborted) {
      aborted = true;
      up.destroy(new Error('qua 1 GB'));
      req.destroy();
      sendJson(res, 413, { error: 'File nặng quá, tối đa 1 GB một file thôi nha.' }, true);
    }
  });
  req.on('error', () => { if (!aborted) up.destroy(new Error('trinh duyet ngat')); });
  up.on('error', () => {
    if (aborted || res.headersSent) return;
    sendJson(res, 502, { error: 'Mất kết nối tới GitHub khi đang tải lên, thử lại nha.' }, true);
  });
  req.pipe(up);
}


// Sau khi mot phan/file don len xong: phan chua phai phan cuoi thi chi bao
// ok; phan cuoi thi ghi manifest + gia cho ten goc; file don thi go
// manifest cu (neu truoc do la file tach phan) + xoa cac phan cu.
// Cap nhat (isUpdate) thi KHONG dong vao cau hinh gia: gia/trang thai tra
// phi, luot tai va quyen mua cua nguoi da mua giu nguyen.
function finishUpload(res, name, paid, part, isUpdate) {
  const warnPaid = () => sendJson(res, 200, {
    ok: true, name,
    warning: 'File đã tải lên nhưng chưa lưu được giá trả phí, vào phần sửa giá trên web lưu lại nha.'
  }, true);
  const applyPaid = (target, done) => {
    if (isUpdate) return done();
    updatePaidCfg(target, paid, (cfgErr) => { if (cfgErr) return warnPaid(); done(); });
  };
  if (part && part.index < part.total) {
    return sendJson(res, 200, { ok: true, name, part: part.index, total: part.total }, true);
  }
  if (part) {
    const parts = [];
    for (let i = 1; i <= part.total; i++) parts.push(partName(part.originalName, i));
    return updateSplitCfg((cfg) => {
      cfg[part.originalName] = { size: part.originalSize, parts };
    }, (splitErr, old) => {
      if (splitErr) {
        return sendJson(res, 200, {
          ok: true, name,
          warning: 'Các phần đã tải lên nhưng chưa ghi được danh sách gộp file, tải lên lại file này nha.'
        }, true);
      }
      const oldParts = old && old[part.originalName] ? old[part.originalName].parts.filter((x) => !parts.includes(x)) : [];
      // Xoa phan cu thua + ban don cu cung ten goc (cap nhat don -> tach phan).
      deleteAssetsByName(oldParts.concat([part.originalName]), () => {
        deleteRepoCopy(part.originalName, () => {
          applyPaid(part.originalName, () => {
            sendJson(res, 200, { ok: true, name: part.originalName, updated: !!isUpdate }, true);
          });
        });
      });
    });
  }
  updateSplitCfg((cfg) => { delete cfg[name]; }, (splitErr, old) => {
    const oldParts = !splitErr && old && old[name] ? old[name].parts : [];
    deleteAssetsByName(oldParts, () => {
      applyPaid(name, () => {
        sendJson(res, 200, { ok: true, name, updated: !!isUpdate }, true);
      });
    });
  });
}

function deleteAssetsByName(names, cb) {
  if (!names || !names.length) return cb();
  // Xoa ca ban cu trong thu muc files/ cua cac phan thua.
  let repoPending = names.length;
  names.forEach((n) => deleteRepoCopy(n, () => { if (--repoPending === 0) deleteReleaseAssetsByName(names, cb); }));
}
function deleteReleaseAssetsByName(names, cb) {
  getRelease(false, (err, release) => {
    if (err || !release) return cb();
    listAssets(release, (err2, assets) => {
      if (err2) return cb();
      let pending = 0;
      names.forEach((n) => {
        const a = assets.find((x) => x.name === n);
        if (!a) return;
        pending++;
        ghApi('DELETE', '/repos/' + REPO + '/releases/assets/' + a.id, null, () => {
          if (--pending === 0) cb();
        });
      });
      if (pending === 0) cb();
    });
  });
}

function deleteRepoCopy(name, cb) {
  const path = '/repos/' + REPO + '/contents/files/' + encodeURIComponent(name);
  ghApi('GET', path + '?ref=' + encodeURIComponent(BRANCH), null, (err, status, json) => {
    if (err || status !== 200 || !json || !json.sha) return cb();
    ghApi('DELETE', path, { message: 'Xoa ban cu trong files/ cua ' + name, sha: json.sha, branch: BRANCH }, () => cb());
  });
}

// Chi admin: sua gia hoac chuyen mien phi phia may chu
// (web khong ghi thang paid-files.json).
function handleAdminPaidConfig(req, res) {
  let body = '';
  req.on('data', (c) => { body += c; if (body.length > 64 * 1024) req.destroy(); });
  req.on('end', () => {
    let j = {};
    try { j = JSON.parse(body || '{}'); } catch (e) { /* bao loi duoi */ }
    const name = String(j.name || '');
    if (!validName(name)) return sendJson(res, 400, { error: 'Tên file không hợp lệ.' }, true);
    verifyAdmin(req, (authErr) => {
      if (authErr) return sendJson(res, authErr.code, { error: authErr.msg }, true);
      if (!TOKEN) return sendJson(res, 500, { error: 'Máy chủ chưa cấu hình GITHUB_TOKEN trên Railway nên chưa lưu được giá.' }, true);
      if (j.free) {
        return updatePaidCfg(name, null, (err) => {
          if (err) return sendJson(res, 502, { error: 'Chưa chuyển được thành miễn phí, thử lại sau nha.' }, true);
          sendJson(res, 200, { ok: true, name }, true);
        });
      }
      const price = parseInt(j.price, 10) || 0;
      if (price < 1000) return sendJson(res, 400, { error: 'Giá tối thiểu 1.000đ nha.' }, true);
      updatePaidCfg(name, { price }, (err) => {
        if (err) return sendJson(res, 502, { error: 'Chưa lưu được giá, thử lại sau nha.' }, true);
        sendJson(res, 200, { ok: true, name }, true);
      });
    });
  });
}

// Xoa mot file trong thu muc files/ cua kho. Khong co (404) coi nhu da xoa.
// cb(err, daXoaThat)
function deleteRepoFileStrict(name, cb) {
  const path = '/repos/' + REPO + '/contents/files/' + encodeURIComponent(name);
  ghApi('GET', path + '?ref=' + encodeURIComponent(BRANCH), null, (err, status, json) => {
    if (err) return cb(new Error('Không gọi được GitHub để xóa file, thử lại sau nha.'));
    if (status === 404) return cb(null, false);
    if (status === 401 || status === 403) {
      return cb(new Error('Khóa GitHub phía máy chủ Giaulink sai, hết hạn hoặc chưa đủ quyền (lỗi ' + status + '), chủ web kiểm tra biến GITHUB_TOKEN trên Railway nha.'));
    }
    if (status !== 200 || !json || !json.sha) {
      return cb(new Error('GitHub không cho tìm file để xóa (lỗi ' + status + '), thử lại sau nha.'));
    }
    ghApi('DELETE', path, { message: 'Xoa file ' + name, sha: json.sha, branch: BRANCH }, (err2, status2) => {
      if (err2) return cb(new Error('Không gọi được GitHub để xóa file, thử lại sau nha.'));
      if (status2 === 404) return cb(null, false);
      if (status2 === 401 || status2 === 403) {
        return cb(new Error('Khóa GitHub phía máy chủ Giaulink sai, hết hạn hoặc chưa đủ quyền (lỗi ' + status2 + '), chủ web kiểm tra biến GITHUB_TOKEN trên Railway nha.'));
      }
      if (status2 < 200 || status2 >= 300) {
        return cb(new Error('GitHub từ chối xóa file (lỗi ' + status2 + '), thử lại sau nha.'));
      }
      cb(null, true);
    });
  });
}

// Xoa asset release theo ten. Khong co release/asset coi nhu da xoa.
function deleteReleaseAssetStrict(name, cb) {
  getRelease(false, (err, release) => {
    if (err) return cb(new Error('Không đọc được kho file lớn trên GitHub để xóa, thử lại sau nha.'));
    if (!release) return cb(null, false);
    listAssets(release, (err2, assets) => {
      if (err2) return cb(new Error('Không đọc được danh sách file lớn trên GitHub để xóa, thử lại sau nha.'));
      const asset = assets.find((a) => a.name === name);
      if (!asset) return cb(null, false);
      ghApi('DELETE', '/repos/' + REPO + '/releases/assets/' + asset.id, null, (err3, status3) => {
        if (err3) return cb(new Error('Không gọi được GitHub để xóa file, thử lại sau nha.'));
        if (status3 === 404) return cb(null, false);
        if (status3 === 401 || status3 === 403) {
          return cb(new Error('Khóa GitHub phía máy chủ Giaulink sai, hết hạn hoặc chưa đủ quyền (lỗi ' + status3 + '), chủ web kiểm tra biến GITHUB_TOKEN trên Railway nha.'));
        }
        if (status3 < 200 || status3 >= 300) {
          return cb(new Error('GitHub từ chối xóa file (lỗi ' + status3 + '), thử lại sau nha.'));
        }
        releaseCache = { at: 0, release: null };
        cb(null, true);
      });
    });
  });
}

// Chi admin: xoa file phia may chu bang GITHUB_TOKEN, web khong can khoa
// GitHub trong trinh duyet nua. Xoa ca ban trong files/ lan asset release;
// file tach phan xoa het cac phan + manifest; file tra phi go gia.
// File khong ton tai coi nhu da xoa (bam xoa hai lan khong bao loi).
function handleAdminDelete(req, res) {
  let body = '';
  req.on('data', (c) => { body += c; if (body.length > 64 * 1024) req.destroy(); });
  req.on('end', () => {
    let j = {};
    try { j = JSON.parse(body || '{}'); } catch (e) { /* bao loi duoi */ }
    const name = String(j.name || '');
    if (!validName(name)) return sendJson(res, 400, { error: 'Tên file không hợp lệ.' }, true);
    verifyAdmin(req, (authErr) => {
      if (authErr) return sendJson(res, authErr.code, { error: authErr.msg }, true);
      if (!TOKEN) return sendJson(res, 500, { error: 'Máy chủ chưa cấu hình GITHUB_TOKEN trên Railway nên chưa xóa file được. Chủ web thêm biến GITHUB_TOKEN vào dịch vụ Giaulink rồi thử lại nha.' }, true);
      loadSplitCfg((splitErr, splitCfg) => {
        if (splitErr) return sendJson(res, 502, { error: 'Không đọc được danh sách file tách phần để xóa, thử lại sau nha.' }, true);
        const entry = splitCfg[name] || null;
        const targets = [name].concat(entry ? entry.parts : []);
        let existed = false, i = 0;
        (function next() {
          if (i >= targets.length) return finish();
          const target = targets[i++];
          deleteRepoFileStrict(target, (err, deletedRepo) => {
            if (err) return sendJson(res, 502, { error: err.message }, true);
            if (deletedRepo) existed = true;
            deleteReleaseAssetStrict(target, (err2, deletedAsset) => {
              if (err2) return sendJson(res, 502, { error: err2.message }, true);
              if (deletedAsset) existed = true;
              next();
            });
          });
        })();
        function finish() {
          const afterSplit = () => {
            loadPaidCfg((paidErr, paidCfg) => {
              if (paidErr) return sendJson(res, 502, { error: 'Đã xóa file nhưng chưa đọc được giá để gỡ, thử lại sau nha.' }, true);
              if (!paidCfg[name]) {
                return removeDownloadCount(name, () => sendJson(res, 200, { ok: true, name, existed }, true));
              }
              updatePaidCfg(name, null, (err) => {
                if (err) return sendJson(res, 502, { error: 'Đã xóa file nhưng chưa gỡ được giá trả phí, thử lại sau nha.' }, true);
                removeDownloadCount(name, () => sendJson(res, 200, { ok: true, name, existed: true }, true));
              });
            }, true);
          };
          if (!entry) return afterSplit();
          updateSplitCfg((cfg) => { delete cfg[name]; }, (err) => {
            if (err) return sendJson(res, 502, { error: 'Đã xóa các phần nhưng chưa gỡ được danh sách gộp file, thử lại sau nha.' }, true);
            afterSplit();
          });
        }
      }, true);
    });
  });
}



// ===== Chinh sua tep / giai nen zip / sao luu (chi admin) =====
const UNZIP_MAX_ZIP = 100 * 1024 * 1024;      // file zip toi da 100 MB
const UNZIP_MAX_ENTRIES = 100;                // toi da 100 file ben trong
const UNZIP_MAX_EACH = 100 * 1024 * 1024;     // moi file giai nen toi da 100 MB
const UNZIP_MAX_TOTAL = 200 * 1024 * 1024;    // tong giai nen toi da 200 MB
const BACKUP_MAX_TOTAL = 200 * 1024 * 1024;   // sao luu toan bo toi da 200 MB
const PART_SUFFIX_RE = /\.part\d{3}$/i;

function collectStream(up, limit, cb) {
  const chunks = [];
  let total = 0, done = false;
  const finish = (err, buf) => { if (!done) { done = true; cb(err, buf); } };
  up.on('data', (c) => {
    total += c.length;
    if (total > limit) { up.destroy(); return finish(new Error('too_big')); }
    chunks.push(c);
  });
  up.on('end', () => finish(null, Buffer.concat(chunks)));
  up.on('error', (e) => finish(e));
}
function fetchBytes(name, limit, cb) {
  fetchPart(name, (err, up) => {
    if (err) return cb(err);
    collectStream(up, limit, cb);
  });
}
// Lay noi dung file logic (don hoac tach phan gop lai) vao bo nho, co gioi han.
function fetchLogicalBytes(name, splitCfg, limit, cb) {
  const entry = splitCfg[name];
  if (!entry) return fetchBytes(name, limit, cb);
  if (entry.size && entry.size > limit) return cb(new Error('too_big'));
  const bufs = [];
  let total = 0, i = 0;
  (function next() {
    if (i >= entry.parts.length) return cb(null, Buffer.concat(bufs));
    fetchBytes(entry.parts[i++], limit - total, (err, buf) => {
      if (err) return cb(err);
      total += buf.length;
      if (total > limit) return cb(new Error('too_big'));
      bufs.push(buf);
      next();
    });
  })();
}
function listRepoFiles(cb) {
  ghApi('GET', '/repos/' + REPO + '/contents/files?ref=' + encodeURIComponent(BRANCH), null, (err, status, json) => {
    if (err) return cb(err);
    if (status === 404) return cb(null, []);
    if (status !== 200 || !Array.isArray(json)) return cb(new Error('doc thu muc files loi ' + status));
    cb(null, json.filter((it) => it.type === 'file').map((it) => ({ name: it.name, size: it.size || 0 })));
  });
}
// Trang thai file hien tai: manifest tach phan, gia, asset release, file repo.
function getAllFileState(cb) {
  loadSplitCfg((splitErr, splitCfg) => {
    if (splitErr) return cb(new Error('Không đọc được danh sách file tách phần, thử lại sau nha.'));
    loadPaidCfg((paidErr, paidCfg) => {
      if (paidErr) return cb(new Error('Không đọc được cấu hình giá file, thử lại sau nha.'));
      listRepoFiles((repoErr, repoFiles) => {
        if (repoErr) return cb(new Error('Không đọc được danh sách file, thử lại sau nha.'));
        getRelease(false, (relErr, release) => {
          if (relErr) return cb(new Error('Không đọc được kho file lớn, thử lại sau nha.'));
          if (!release) return cb(null, { splitCfg, paidCfg, repoFiles, assets: [] });
          listAssets(release, (err2, assets) => {
            if (err2) return cb(new Error('Không đọc được danh sách file lớn, thử lại sau nha.'));
            cb(null, { splitCfg, paidCfg, repoFiles, assets });
          });
        });
      });
    }, true);
  }, true);
}
function logicalFileNames(state) {
  const partNames = {};
  Object.keys(state.splitCfg).forEach((k) => state.splitCfg[k].parts.forEach((pn) => { partNames[pn] = 1; }));
  const names = {};
  state.repoFiles.concat(state.assets).forEach((a) => {
    if (!partNames[a.name] && !state.splitCfg[a.name]) names[a.name] = 1;
  });
  Object.keys(state.splitCfg).forEach((k) => { names[k] = 1; });
  return names;
}
function isPartName(state, name) {
  return Object.keys(state.splitCfg).some((k) => state.splitCfg[k].parts.includes(name));
}
function renameReleaseAsset(id, newName, cb) {
  ghApi('PATCH', '/repos/' + REPO + '/releases/assets/' + id, { name: newName }, (err, status) => {
    if (err || status < 200 || status >= 300) return cb(new Error('doi ten asset loi ' + status));
    releaseCache = { at: 0, release: null };
    cb(null);
  });
}
// Doi ten file trong thu muc files/ cua kho bang Git tree (giu nguyen blob).
function renameRepoFile(oldName, newName, cb) {
  const refPath = '/repos/' + REPO + '/git/ref/heads/' + encodeURIComponent(BRANCH);
  ghApi('GET', refPath, null, (err, status, json) => {
    if (err || status !== 200 || !json || !json.object) return cb(new Error('doc nhanh loi ' + status));
    const commitSha = json.object.sha;
    ghApi('GET', '/repos/' + REPO + '/git/commits/' + commitSha, null, (err2, status2, commit) => {
      if (err2 || status2 !== 200 || !commit || !commit.tree) return cb(new Error('doc commit loi ' + status2));
      const treeSha = commit.tree.sha;
      ghApi('GET', '/repos/' + REPO + '/git/trees/' + treeSha + '?recursive=1', null, (err3, status3, tree) => {
        if (err3 || status3 !== 200 || !tree || !Array.isArray(tree.tree)) return cb(new Error('doc tree loi ' + status3));
        const item = tree.tree.find((t) => t.path === 'files/' + oldName && t.type === 'blob');
        if (!item) return cb(null, false);
        ghApi('POST', '/repos/' + REPO + '/git/trees', {
          base_tree: treeSha,
          tree: [
            { path: 'files/' + newName, mode: item.mode || '100644', type: 'blob', sha: item.sha },
            { path: 'files/' + oldName, mode: item.mode || '100644', type: 'blob', sha: null }
          ]
        }, (err4, status4, newTree) => {
          if (err4 || (status4 !== 200 && status4 !== 201) || !newTree) return cb(new Error('tao tree loi ' + status4));
          ghApi('POST', '/repos/' + REPO + '/git/commits', {
            message: 'Doi ten file ' + oldName + ' thanh ' + newName,
            tree: newTree.sha, parents: [commitSha]
          }, (err5, status5, newCommit) => {
            if (err5 || (status5 !== 200 && status5 !== 201) || !newCommit) return cb(new Error('tao commit loi ' + status5));
            ghApi('PATCH', '/repos/' + REPO + '/git/refs/heads/' + encodeURIComponent(BRANCH),
              { sha: newCommit.sha }, (err6, status6) => {
                if (err6 || status6 < 200 || status6 >= 300) return cb(new Error('cap nhat nhanh loi ' + status6));
                cb(null, true);
              });
          });
        });
      });
    });
  });
}
// Chuyen quyen so huu file da mua sang ten moi (bang khoa may chu).
// Nguoi da mua ca ten moi tu truoc (file cu trung ten da xoa) thi giu
// mot quyen, khong trung khoa chinh.
function renamePurchases(oldName, newName, cb) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    return cb(new Error('Máy chủ chưa cấu hình khóa bí mật Supabase trên Railway nên chưa đổi tên được (cần giữ quyền người đã mua).'));
  }
  const base = SUPABASE_URL + '/rest/v1/file_purchases';
  const getRows = (name, done) => apiJson('GET',
    base + '?file_name=eq.' + encodeURIComponent(name) + '&select=user_id',
    supabaseServiceHeaders(), null, (err, status, json) => {
      if (err || status < 200 || status >= 300 || !Array.isArray(json)) {
        return done(new Error('Không đọc được quyền mua file để chuyển tên, thử lại sau nha.'));
      }
      done(null, json.map((r) => r.user_id));
    });
  getRows(oldName, (err, oldUsers) => {
    if (err) return cb(err);
    if (!oldUsers.length) return cb(null, 0);
    getRows(newName, (err2, newUsers) => {
      if (err2) return cb(err2);
      const conflict = oldUsers.filter((u) => newUsers.includes(u));
      const doPatch = () => {
        const h = supabaseServiceHeaders();
        h['Prefer'] = 'return=representation';
        apiJson('PATCH', base + '?file_name=eq.' + encodeURIComponent(oldName), h,
          { file_name: newName }, (err3, status3, json3) => {
            if (err3 || status3 < 200 || status3 >= 300) {
              return cb(new Error('Chưa chuyển được quyền người đã mua sang tên mới, thử lại sau nha.'));
            }
            cb(null, oldUsers.length);
          });
      };
      if (!conflict.length) return doPatch();
      apiJson('DELETE', base + '?file_name=eq.' + encodeURIComponent(oldName) +
        '&user_id=in.(' + conflict.join(',') + ')',
        supabaseServiceHeaders(), null, (err4, status4) => {
          if (err4 || status4 < 200 || status4 >= 300) {
            return cb(new Error('Chưa chuyển được quyền người đã mua sang tên mới, thử lại sau nha.'));
          }
          doPatch();
        });
    });
  });
}

// Chi admin: chinh sua tep - doi ten, chuyen Mien phi/Tra phi, sua gia.
// Giu luot tai va quyen nguoi da mua; loi giua chung thi co gang hoan tac.
function handleAdminEdit(req, res) {
  readJsonBody(req, (j) => {
    const name = String(j.name || '').trim();
    const newName = String(j.newName || '').trim();
    const paid = !!j.paid;
    const price = parseInt(j.price, 10) || 0;
    if (!validName(name) || !validName(newName)) {
      return sendJson(res, 400, { error: 'Tên file không hợp lệ (không chứa / \\ .. và tối đa 255 ký tự).' }, true);
    }
    if (PART_SUFFIX_RE.test(newName)) {
      return sendJson(res, 400, { error: 'Tên mới không được kết thúc bằng .part001 kiểu phần của file lớn nha.' }, true);
    }
    if (paid && (price < 1000 || price > 500000000)) {
      return sendJson(res, 400, { error: 'Giá file trả phí từ 1.000đ đến 500.000.000đ nha.' }, true);
    }
    verifyAdmin(req, (authErr) => {
      if (authErr) return sendJson(res, authErr.code, { error: authErr.msg }, true);
      if (!TOKEN) return sendJson(res, 500, { error: 'Máy chủ chưa cấu hình GITHUB_TOKEN trên Railway nên chưa chỉnh sửa file được.' }, true);
      const renaming = newName !== name;
      if (renaming && (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY)) {
        return sendJson(res, 500, { error: 'Máy chủ chưa cấu hình khóa bí mật Supabase trên Railway nên chưa đổi tên được (cần giữ quyền người đã mua).' }, true);
      }
      getAllFileState((stateErr, state) => {
        if (stateErr) return sendJson(res, 502, { error: stateErr.message }, true);
        if (isPartName(state, name)) {
          return sendJson(res, 400, { error: 'Đây là một phần của file lớn, hãy chỉnh sửa file gốc nha.' }, true);
        }
        const logical = logicalFileNames(state);
        if (!logical[name]) return sendJson(res, 404, { error: 'Không tìm thấy file này, tải lại danh sách rồi thử lại nha.' }, true);
        if (renaming) {
          const clash = logical[newName] || state.paidCfg[newName] ||
            state.assets.some((a) => a.name === newName || a.name.indexOf(newName + '.part') === 0) ||
            state.repoFiles.some((a) => a.name === newName);
          if (clash) return sendJson(res, 409, { error: 'Đã có file trùng tên "' + newName + '", chọn tên khác nha.' }, true);
        }
        const entry = state.splitCfg[name] || null;
        const oldPaid = state.paidCfg[name] || null;
        const renamedAssets = []; // {id, from, to}
        let repoRenamed = false, splitMoved = false, paidMoved = false, countsMoved = false;
        const rollback = (done) => {
          const steps = [];
          if (countsMoved) steps.push((n) => renameDownloadCount(newName, name, () => n()));
          if (paidMoved) steps.push((n) => updatePaidCfgMutator((cfg) => {
            delete cfg[newName];
            if (oldPaid) cfg[name] = { price: oldPaid.price };
          }, () => n()));
          if (splitMoved && entry) steps.push((n) => updateSplitCfg((cfg) => {
            delete cfg[newName];
            cfg[name] = { size: entry.size, parts: entry.parts.slice() };
          }, () => n()));
          if (repoRenamed) steps.push((n) => renameRepoFile(newName, name, () => n()));
          renamedAssets.slice().reverse().forEach((r) => {
            steps.push((n) => renameReleaseAsset(r.id, r.from, () => n()));
          });
          (function run(i) { if (i >= steps.length) return done(); steps[i](() => run(i + 1)); })(0);
        };
        const failWithRollback = (code, msg) => rollback(() =>
          sendJson(res, code, { error: msg + ' Đã hoàn tác các bước trước, file giữ nguyên như cũ.' }, true));
        // 1) Doi ten asset (file don hoac tung phan cua file tach phan)
        const assetTargets = [];
        if (renaming) {
          if (entry) {
            entry.parts.forEach((pn, idx) => {
              const asset = state.assets.find((a) => a.name === pn);
              if (asset) assetTargets.push({ id: asset.id, from: pn, to: partName(newName, idx + 1) });
            });
            if (assetTargets.length !== entry.parts.length) {
              return sendJson(res, 502, { error: 'File tách phần đang thiếu phần trên máy chủ, chưa đổi tên được.' }, true);
            }
          } else {
            const asset = state.assets.find((a) => a.name === name);
            if (asset) assetTargets.push({ id: asset.id, from: name, to: newName });
          }
        }
        let ai = 0;
        (function renameNext() {
          if (ai >= assetTargets.length) return renameRepo();
          const t = assetTargets[ai++];
          renameReleaseAsset(t.id, t.to, (err) => {
            if (err) return failWithRollback(502, 'Chưa đổi tên được file trên máy chủ.');
            renamedAssets.push(t);
            renameNext();
          });
        })();
        function renameRepo() {
          if (!renaming || !state.repoFiles.some((a) => a.name === name)) return moveSplit();
          renameRepoFile(name, newName, (err, did) => {
            if (err) return failWithRollback(502, 'Chưa đổi tên được bản file trong kho.');
            repoRenamed = !!did;
            moveSplit();
          });
        }
        function moveSplit() {
          if (!renaming || !entry) return movePaid();
          updateSplitCfg((cfg) => {
            delete cfg[name];
            cfg[newName] = {
              size: entry.size,
              parts: entry.parts.map((pn, idx) => partName(newName, idx + 1))
            };
          }, (err) => {
            if (err) return failWithRollback(502, 'Chưa ghi được danh sách gộp file theo tên mới.');
            splitMoved = true;
            movePaid();
          });
        }
        function movePaid() {
          updatePaidCfgMutator((cfg) => {
            if (renaming) delete cfg[name];
            if (paid) cfg[newName] = { price }; else delete cfg[newName];
          }, (err) => {
            if (err) return failWithRollback(502, 'Chưa lưu được mục/giá mới của file.');
            paidMoved = true;
            moveCounts();
          });
        }
        function moveCounts() {
          if (!renaming) return movePurchases();
          renameDownloadCount(name, newName, (err) => {
            if (err) return failWithRollback(502, 'Chưa chuyển được lượt tải sang tên mới.');
            countsMoved = true;
            movePurchases();
          });
        }
        function movePurchases() {
          if (!renaming) {
            return sendJson(res, 200, { ok: true, name, newName, paid, price: paid ? price : 0 }, true);
          }
          renamePurchases(name, newName, (err, moved) => {
            if (err) return failWithRollback(502, err.message);
            sendJson(res, 200, {
              ok: true, name, newName, paid, price: paid ? price : 0, buyersMoved: moved || 0
            }, true);
          });
        }
      });
    });
  });
}

// ===== Zip: doc (giai nen) va ghi (sao luu), khong thu vien ngoai =====
const CRC_TABLE = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
function parseZip(buf) {
  // Tim End Of Central Directory o cuoi file.
  let eocd = -1;
  const minPos = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50 &&
        i + 22 + buf.readUInt16LE(i + 20) === buf.length) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('File này không phải zip hợp lệ.');
  let total = buf.readUInt16LE(eocd + 10);
  let cdSize = buf.readUInt32LE(eocd + 12);
  let cdOffset = buf.readUInt32LE(eocd + 16);
  if (total === 0xFFFF || cdSize === 0xFFFFFFFF || cdOffset === 0xFFFFFFFF) {
    // Zip64: locator ngay truoc EOCD, record chua so lieu that.
    const loc = eocd - 20;
    if (loc < 0 || buf.readUInt32LE(loc) !== 0x07064b50) throw new Error('File zip64 này chưa đọc được.');
    const rec = Number(buf.readBigUInt64LE(loc + 8));
    if (rec + 56 > buf.length || buf.readUInt32LE(rec) !== 0x06064b50) throw new Error('File zip64 này chưa đọc được.');
    total = Number(buf.readBigUInt64LE(rec + 32));
    cdSize = Number(buf.readBigUInt64LE(rec + 40));
    cdOffset = Number(buf.readBigUInt64LE(rec + 48));
  }
  if (total > 10000 || cdOffset + cdSize > buf.length) throw new Error('File zip này không hợp lệ.');
  const entries = [];
  let p = cdOffset;
  for (let i = 0; i < total; i++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new Error('File zip này bị hỏng ở mục lục.');
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    let compSize = buf.readUInt32LE(p + 20);
    let size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    let localOffset = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
    // Zip64 extra field: gia tri that theo thu tu size, compSize, offset.
    let ep = p + 46 + nameLen;
    const extraEnd = ep + extraLen;
    while (ep + 4 <= extraEnd) {
      const tag = buf.readUInt16LE(ep), len = buf.readUInt16LE(ep + 2);
      if (tag === 0x0001) {
        let q = ep + 4;
        if (size === 0xFFFFFFFF) { size = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (compSize === 0xFFFFFFFF) { compSize = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (localOffset === 0xFFFFFFFF) { localOffset = Number(buf.readBigUInt64LE(q)); q += 8; }
      }
      ep += 4 + len;
    }
    entries.push({ name, flags, method, crc, compSize, size, localOffset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}
function extractZipEntry(buf, e) {
  if (e.flags & 1) throw new Error('có mật khẩu');
  const p = e.localOffset;
  if (p + 30 > buf.length || buf.readUInt32LE(p) !== 0x04034b50) throw new Error('bị hỏng');
  const nameLen = buf.readUInt16LE(p + 26);
  const extraLen = buf.readUInt16LE(p + 28);
  const start = p + 30 + nameLen + extraLen;
  const comp = buf.slice(start, start + e.compSize);
  if (comp.length !== e.compSize) throw new Error('bị thiếu dữ liệu');
  let out;
  if (e.method === 0) out = Buffer.from(comp);
  else if (e.method === 8) out = zlib.inflateRawSync(comp, { maxOutputLength: UNZIP_MAX_EACH + 1 });
  else throw new Error('kiểu nén chưa hỗ trợ');
  if (out.length !== e.size) throw new Error('dung lượng không khớp');
  if (crc32(out) !== e.crc) throw new Error('kiểm tra CRC không khớp');
  return out;
}
function makeZip(entries) {
  const now = new Date();
  const dosTime = ((now.getHours() & 31) << 11) | ((now.getMinutes() & 63) << 5) | ((now.getSeconds() >> 1) & 31);
  const dosDate = (((Math.max(1980, now.getFullYear()) - 1980) & 127) << 9) |
    (((now.getMonth() + 1) & 15) << 5) | (now.getDate() & 31);
  const locals = [], centrals = [];
  let offset = 0;
  entries.forEach((e) => {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const crc = crc32(e.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6); // ten file UTF-8
    local.writeUInt16LE(0, 8);     // store, khong nen (file da nen san)
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(e.data.length, 18);
    local.writeUInt32LE(e.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, e.data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(e.data.length, 20);
    central.writeUInt32LE(e.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + e.data.length;
  });
  const cdSize = centrals.reduce((n, b) => n + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat(locals.concat(centrals, [eocd]));
}
function uploadAssetBuffer(name, data, cb) {
  getRelease(true, (err, release) => {
    if (err || !release || !release.upload_url) return cb(new Error('Không chuẩn bị được chỗ chứa file.'));
    const uploadBase = String(release.upload_url).replace(/\{\?name,label\}$/, '');
    let u;
    try { u = new URL(uploadBase + '?name=' + encodeURIComponent(name)); } catch (e) { return cb(new Error('Địa chỉ tải lên không hợp lệ.')); }
    const headers = ghHeaders(false);
    headers['Content-Type'] = 'application/octet-stream';
    headers['Content-Length'] = data.length;
    const up = transport(u).request(u, { method: 'POST', headers }, (upRes) => {
      upRes.resume();
      upRes.on('end', () => {
        if (upRes.statusCode !== 201) return cb(new Error('Máy chủ chứa file từ chối "' + name + '" (lỗi ' + upRes.statusCode + ').'));
        releaseCache = { at: 0, release: null };
        cb(null);
      });
    });
    up.on('error', () => cb(new Error('Mất kết nối khi đăng file "' + name + '".')));
    up.end(data);
  });
}

// Chi admin: giai nen file .zip, dang tung file ben trong thanh file rieng
// cung muc (mien phi/tra phi cung gia) voi file zip goc. Chi lay ten file
// cuoi (bo thu muc) chong zip slip; trung ten thi bo qua, khong ghi de.
function handleAdminUnzip(req, res) {
  readJsonBody(req, (j) => {
    const name = String(j.name || '').trim();
    if (!validName(name) || !/\.zip$/i.test(name)) {
      return sendJson(res, 400, { error: 'Chỉ giải nén được file .zip nha.' }, true);
    }
    verifyAdmin(req, (authErr) => {
      if (authErr) return sendJson(res, authErr.code, { error: authErr.msg }, true);
      if (!TOKEN) return sendJson(res, 500, { error: 'Máy chủ chưa cấu hình GITHUB_TOKEN trên Railway nên chưa giải nén được.' }, true);
      getAllFileState((stateErr, state) => {
        if (stateErr) return sendJson(res, 502, { error: stateErr.message }, true);
        if (isPartName(state, name)) return sendJson(res, 400, { error: 'Đây là một phần của file lớn, hãy giải nén file gốc nha.' }, true);
        const logical = logicalFileNames(state);
        if (!logical[name]) return sendJson(res, 404, { error: 'Không tìm thấy file zip này, tải lại danh sách rồi thử lại nha.' }, true);
        const entry = state.splitCfg[name];
        const asset = state.assets.find((a) => a.name === name);
        const repoFile = state.repoFiles.find((a) => a.name === name);
        const zipSize = entry ? entry.size : (asset ? asset.size : (repoFile ? repoFile.size : 0));
        if (zipSize > UNZIP_MAX_ZIP) {
          return sendJson(res, 413, { error: 'File zip nặng quá để giải nén trên máy chủ (tối đa 100 MB). Tải về máy giải nén rồi tải từng file lên nha.' }, true);
        }
        fetchLogicalBytes(name, state.splitCfg, UNZIP_MAX_ZIP, (fetchErr, buf) => {
          if (fetchErr) {
            return sendJson(res, fetchErr.message === 'too_big' ? 413 : 502, {
              error: fetchErr.message === 'too_big'
                ? 'File zip nặng quá để giải nén trên máy chủ (tối đa 100 MB).'
                : 'Không lấy được file zip từ máy chủ chứa, thử lại sau nha.'
            }, true);
          }
          let entries;
          try { entries = parseZip(buf); } catch (e) {
            return sendJson(res, 400, { error: e.message }, true);
          }
          const files = entries.filter((e) => !e.name.endsWith('/') && !e.name.endsWith('\\'));
          if (!files.length) return sendJson(res, 400, { error: 'File zip này không có file nào bên trong.' }, true);
          if (files.length > UNZIP_MAX_ENTRIES) {
            return sendJson(res, 413, { error: 'File zip có ' + files.length + ' file, tối đa giải nén 100 file một lần nha.' }, true);
          }
          const totalSize = files.reduce((n, e) => n + (e.size || 0), 0);
          if (totalSize > UNZIP_MAX_TOTAL) {
            return sendJson(res, 413, { error: 'Giải nén ra nặng quá (tối đa tổng 200 MB). Tải về máy giải nén rồi tải từng file lên nha.' }, true);
          }
          const sourcePaid = state.paidCfg[name] || null;
          const taken = {};
          Object.keys(logical).forEach((k) => { taken[k] = 1; });
          state.assets.forEach((a) => { taken[a.name] = 1; });
          state.repoFiles.forEach((a) => { taken[a.name] = 1; });
          Object.keys(state.paidCfg).forEach((k) => { taken[k] = 1; });
          const extracted = [], skipped = [];
          let i = 0;
          (function next() {
            if (i >= files.length) return finish();
            const e = files[i++];
            // Chong zip slip: chi lay ten cuoi, bo moi thu muc ../ tuyet doi.
            const base = e.name.replace(/\\/g, '/').split('/').filter(Boolean).pop() || '';
            const skip = (reason) => { skipped.push({ name: base || e.name, reason }); next(); };
            if (e.name.indexOf('__MACOSX/') === 0 || base === '.DS_Store') return skip('file rác của hệ thống');
            if (!validName(base) || PART_SUFFIX_RE.test(base)) return skip('tên file không hợp lệ');
            if (taken[base]) return skip('đã có file trùng tên trên web');
            if (e.size > UNZIP_MAX_EACH) return skip('nặng quá 100 MB');
            let data;
            try { data = extractZipEntry(buf, e); } catch (ex) { return skip('không giải nén được: ' + ex.message); }
            taken[base] = 1;
            uploadAssetBuffer(base, data, (upErr) => {
              if (upErr) { skipped.push({ name: base, reason: upErr.message }); return next(); }
              extracted.push(base);
              next();
            });
          })();
          function finish() {
            const respond = (warning) => sendJson(res, 200, {
              ok: true, name, extracted, skipped,
              paid: !!sourcePaid, price: sourcePaid ? sourcePaid.price : 0,
              warning: warning || undefined
            }, true);
            if (!sourcePaid || !extracted.length) return respond();
            updatePaidCfgMutator((cfg) => {
              extracted.forEach((n) => { cfg[n] = { price: sourcePaid.price }; });
            }, (err) => respond(err
              ? 'Đã giải nén nhưng chưa lưu được giá cho các file mới, vào Chỉnh sửa từng file đặt lại giá nha.'
              : ''));
          }
        });
      });
    });
  });
}

// Chi admin: sao luu. mode=config: zip nhe gom danh sach + cau hinh gia/
// tach phan/luot tai. mode=full: kem ca noi dung file (toi da tong 200 MB,
// ton bang thong theo dung luong). Tra thang file zip ve trinh duyet.
function handleAdminBackup(req, res) {
  readJsonBody(req, (j) => {
    const mode = j.mode === 'full' ? 'full' : 'config';
    verifyAdmin(req, (authErr) => {
      if (authErr) return sendJson(res, authErr.code, { error: authErr.msg }, true);
      if (!TOKEN) return sendJson(res, 500, { error: 'Máy chủ chưa cấu hình GITHUB_TOKEN trên Railway nên chưa sao lưu được.' }, true);
      getAllFileState((stateErr, state) => {
        if (stateErr) return sendJson(res, 502, { error: stateErr.message }, true);
        loadCounts((countErr, countsCfg) => {
          if (countErr) return sendJson(res, 502, { error: 'Không đọc được lượt tải để sao lưu, thử lại sau nha.' }, true);
          const logical = logicalFileNames(state);
          const fileInfos = Object.keys(logical).sort().map((n) => {
            const entry = state.splitCfg[n];
            const asset = state.assets.find((a) => a.name === n);
            const repoFile = state.repoFiles.find((a) => a.name === n);
            return {
              name: n,
              size: entry ? entry.size : (asset ? asset.size : (repoFile ? repoFile.size : 0)),
              source: entry ? 'split' : (asset ? 'release' : 'repo'),
              parts: entry ? entry.parts.slice() : undefined,
              paid: state.paidCfg[n] ? { price: state.paidCfg[n].price } : null,
              downloads: countsCfg[n] || 0
            };
          });
          const totalSize = fileInfos.reduce((n, f) => n + (f.size || 0), 0);
          if (mode === 'full' && totalSize > BACKUP_MAX_TOTAL) {
            return sendJson(res, 413, {
              error: 'Tổng file nặng ' + Math.round(totalSize / 1048576) + ' MB, sao lưu toàn bộ tối đa 200 MB thôi nha. Dùng Sao lưu cấu hình, hoặc tải từng file lớn về riêng.'
            }, true);
          }
          const manifest = {
            generated_at: new Date().toISOString(),
            mode,
            note: mode === 'full'
              ? 'Ban sao luu toan bo: file nam trong thu muc files/, cau hinh o cac file json. Quyen nguoi da mua nam phia Supabase, khong nam trong ban sao luu nay.'
              : 'Ban sao luu cau hinh + danh sach file (khong kem noi dung file). Quyen nguoi da mua nam phia Supabase.',
            total_files: fileInfos.length,
            total_size: totalSize,
            files: fileInfos
          };
          const entries = [
            { name: 'manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8') },
            { name: 'paid-files.json', data: Buffer.from(JSON.stringify({ files: state.paidCfg }, null, 2), 'utf8') },
            { name: 'split-files.json', data: Buffer.from(JSON.stringify({ files: state.splitCfg }, null, 2), 'utf8') },
            { name: 'download-counts.json', data: Buffer.from(JSON.stringify({ files: countsCfg }, null, 2), 'utf8') }
          ];
          const sendZip = () => {
            const zip = makeZip(entries);
            const d = new Date();
            const stamp = d.getFullYear() + String(d.getMonth() + 1).padStart(2, '0') +
              String(d.getDate()).padStart(2, '0') + '-' + String(d.getHours()).padStart(2, '0') +
              String(d.getMinutes()).padStart(2, '0');
            const filename = (mode === 'full' ? 'sao-luu-toan-bo-' : 'sao-luu-cau-hinh-') + stamp + '.zip';
            res.writeHead(200, Object.assign(corsHeaders(), {
              'Content-Type': 'application/zip',
              'Content-Length': zip.length,
              'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(filename),
              'Cache-Control': 'no-store'
            }));
            res.end(zip);
          };
          if (mode !== 'full') return sendZip();
          let i = 0, fetched = 0;
          (function next() {
            if (i >= fileInfos.length) return sendZip();
            const info = fileInfos[i++];
            fetchLogicalBytes(info.name, state.splitCfg, BACKUP_MAX_TOTAL - fetched, (err, buf) => {
              if (err) {
                return sendJson(res, 502, { error: 'Không lấy được file "' + info.name + '" để sao lưu, thử lại sau nha.' }, true);
              }
              fetched += buf.length;
              entries.push({ name: 'files/' + info.name, data: buf });
              next();
            });
          })();
        }, true);
      });
    });
  });
}

// ===== Mua file tra phi bang so du: mua mot lan, so huu vinh vien =====
// Gia doc tu cau hinh phia may chu (paid-files.json), trinh duyet chi gui
// ten file + phien dang nhap. Tru tien + ghi quyen so huu nam trong ham
// purchase_paid_file phia Supabase (khoa dong vi, chong tru trung khi bam
// nhieu lan/mang loi). Admin tai mien phi, khong can mua.
function supabaseRpc(fn, args, cb) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    return cb(new Error('may chu chua cau hinh khoa bi mat Supabase'));
  }
  apiJson('POST', SUPABASE_URL + '/rest/v1/rpc/' + fn,
    supabaseServiceHeaders(), args, (err, status, json) => {
      if (err) return cb(err);
      if (status < 200 || status >= 300) {
        return cb(new Error('Supabase tu choi ' + fn + ' (loi ' + status + ')'));
      }
      const row = Array.isArray(json) ? json[0] : json;
      cb(null, row);
    });
}
function checkFilePurchase(userId, name, cb) {
  supabaseRpc('check_file_purchase', { p_user_id: userId, p_file_name: name }, (err, row) => {
    if (err) return cb(err);
    cb(null, !!(row && row.owned));
  });
}
function readJsonBody(req, cb) {
  let body = '';
  req.on('data', (c) => { body += c; if (body.length > 64 * 1024) req.destroy(); });
  req.on('end', () => {
    let j = {};
    try { j = JSON.parse(body || '{}'); } catch (e) { /* bao loi o handler */ }
    cb(j);
  });
}
function handlePurchase(req, res) {
  readJsonBody(req, (j) => {
    const name = String(j.name || '');
    if (!validName(name)) return sendJson(res, 400, { error: 'Tên file không hợp lệ.' }, true);
    verifyUser(req, (authErr, user) => {
      if (authErr) return sendJson(res, authErr.code, { error: authErr.msg }, true);
      loadPaidCfg((err, cfg) => {
        if (err) return sendJson(res, 502, { error: 'Chưa đọc được giá file, thử lại sau nha.' }, true);
        const paid = cfg[name];
        if (!paid || !(paid.price > 0)) {
          return sendJson(res, 400, { error: 'File này không phải file trả phí, cứ tải xuống miễn phí nha.' }, true);
        }
        checkAdminUser(user, (adminErr, isAdmin) => {
          if (adminErr) {
            return sendJson(res, 502, { error: 'Chưa kiểm tra được quyền admin nên chưa mua file, thử lại sau nha.' }, true);
          }
          if (isAdmin) {
            return sendJson(res, 200, { ok: true, status: 'admin', name, price: paid.price }, true);
          }
          supabaseRpc('purchase_paid_file',
            { p_user_id: user.id, p_file_name: name, p_price: paid.price }, (rpcErr, row) => {
              if (rpcErr || !row || !row.status) {
                console.error('Mua file chua duoc ' + name + ': ' + (rpcErr && rpcErr.message));
                return sendJson(res, 502, { error: 'Chưa mua được file, thử lại sau nha. Nếu số dư đã bị trừ thì bấm mua lại sẽ không trừ thêm.' }, true);
              }
              if (row.status === 'insufficient_balance') {
                return sendJson(res, 402, {
                  error: 'Số dư không đủ để mua file này. Nạp thêm tiền rồi mua lại nha.',
                  status: row.status, balance: Number(row.balance) || 0, price: paid.price
                }, true);
              }
              sendJson(res, 200, {
                ok: true, status: row.status, name,
                price: Number(row.price_paid) || paid.price,
                balance: Number(row.balance) || 0
              }, true);
            });
        });
      }, true);
    });
  });
}
// Danh sach file tai khoan da mua (de web hien Da mua / nut Tai xuong
// tren moi may dang nhap). Admin tra admin:true, tai moi file mien phi.
function handleMyPurchases(req, res) {
  verifyUser(req, (authErr, user) => {
    if (authErr) return sendJson(res, authErr.code, { error: authErr.msg }, true);
    checkAdminUser(user, (adminErr, isAdmin) => {
      if (adminErr) {
        return sendJson(res, 502, { error: 'Chưa kiểm tra được quyền admin, thử lại sau nha.' }, true);
      }
      if (isAdmin) return sendJson(res, 200, { admin: true, purchases: [] }, true);
      if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
        return sendJson(res, 500, { error: 'Máy chủ chưa cấu hình khóa bí mật Supabase trên Railway.' }, true);
      }
      apiJson('GET', SUPABASE_URL + '/rest/v1/file_purchases?user_id=eq.' +
        encodeURIComponent(user.id) + '&select=file_name,price_paid,purchased_at',
        supabaseServiceHeaders(), null, (err, status, json) => {
          if (err || status < 200 || status >= 300 || !Array.isArray(json)) {
            return sendJson(res, 502, { error: 'Chưa tải được danh sách file đã mua, thử lại sau nha.' }, true);
          }
          sendJson(res, 200, {
            admin: false,
            purchases: json.map((r) => ({ name: r.file_name, price: Number(r.price_paid) || 0 }))
          }, true);
        });
    });
  });
}

// ===== Nap tien chuyen khoan tu dong cong so du qua SePay =====
// SePay bao tien vao bang POST /sepay-webhook kem header
// Authorization: Apikey <SEPAY_WEBHOOK_API_KEY>. May chu chi cong tien khi:
// dung khoa bi mat, transferType='in', dung so tai khoan nhan da cau hinh,
// noi dung chuyen khoan chua ma nap rieng cua mot tai khoan (NAP + 16 hex).
// Viec cong tien + ghi lich su + chong cong trung theo ma giao dich SePay
// nam trong ham credit_wallet_topup phia Supabase, chi goi duoc bang khoa
// bi mat phia may chu (service_role), trinh duyet khong goi duoc.
function timingSafeEqualText(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function sepayAuthOk(req) {
  if (!SEPAY_WEBHOOK_API_KEY) return false;
  const auth = String(req.headers['authorization'] || '').trim();
  const m = /^Apikey\s+(.+)$/i.exec(auth);
  return !!m && timingSafeEqualText(m[1].trim(), SEPAY_WEBHOOK_API_KEY);
}

// Ma nap nam trong noi dung chuyen khoan; ngan hang co the chen dau cach,
// xuong dong, chu thuong hoac them chu phia truoc/sau. Bo het ky tu khong
// phai chu/so roi tim dung dang NAP + 16 ky tu hex.
function extractTopupCode(payload) {
  const raw = [payload && payload.code, payload && payload.content,
    payload && payload.description].filter(Boolean).join(' ');
  const compact = raw.toUpperCase().replace(/[^A-Z0-9]/g, '');
  const m = /NAP[0-9A-F]{16}/.exec(compact);
  return m ? m[0] : '';
}

function supabaseServiceHeaders() {
  const h = { 'apikey': SUPABASE_SERVICE_ROLE_KEY };
  // Khoa secret moi (sb_secret_...) chi gui o header apikey, gui dang
  // Bearer se bi Supabase tu choi vi khong phai JWT. Khoa service_role cu
  // dang JWT thi gui ca hai header nhu truoc.
  if (!SUPABASE_SERVICE_ROLE_KEY.startsWith('sb_secret_')) {
    h['Authorization'] = 'Bearer ' + SUPABASE_SERVICE_ROLE_KEY;
  }
  return h;
}

function creditTopup(payload, code, amount, cb) {
  apiJson('POST', SUPABASE_URL + '/rest/v1/rpc/credit_wallet_topup',
    supabaseServiceHeaders(), {
      p_sepay_transaction_id: String(payload.id),
      p_topup_code: code,
      p_amount: amount,
      p_reference_code: payload.referenceCode ? String(payload.referenceCode) : null,
      p_transfer_content: String(payload.content || payload.description || '').slice(0, 500),
      p_bank_account: String(payload.accountNumber || '')
    }, (err, status, json) => {
      if (err) return cb(err);
      if (status < 200 || status >= 300) {
        return cb(new Error('Supabase tu choi cong tien (loi ' + status + ')'));
      }
      const row = Array.isArray(json) ? json[0] : json;
      if (!row || !row.status) return cb(new Error('Supabase tra ket qua cong tien khong ro'));
      cb(null, row);
    });
}

function handleSepayWebhook(req, res) {
  let body = '';
  req.on('data', (c) => {
    body += c;
    if (body.length > 256 * 1024) req.destroy();
  });
  req.on('end', () => {
    if (!SEPAY_WEBHOOK_API_KEY || !SEPAY_BANK_ACCOUNT || !SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
      console.error('SePay webhook: may chu chua du bien SEPAY_WEBHOOK_API_KEY/SEPAY_BANK_ACCOUNT/SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY');
      return sendJson(res, 500, { success: false, error: 'server_not_configured' });
    }
    if (!sepayAuthOk(req)) {
      console.error('SePay webhook bi tu choi 401: khoa API Key SePay gui khong khop SEPAY_WEBHOOK_API_KEY tren Railway');
      return sendJson(res, 401, { success: false, error: 'unauthorized' });
    }
    let payload = null;
    try { payload = JSON.parse(body || '{}'); } catch (e) { /* bao loi duoi */ }
    if (!payload || typeof payload !== 'object') {
      return sendJson(res, 400, { success: false, error: 'invalid_json' });
    }
    // Cac truong hop bo qua tra 200 success:true de SePay khong gui lai:
    // gui lai cung khong doi ket qua (tien ra, sai tai khoan, khong co ma nap).
    const ignore = (reason) => {
      console.log('SePay webhook bo qua giao dich ' + (payload.id || '?') + ': ' + reason);
      sendJson(res, 200, { success: true, ignored: reason });
    };
    if (String(payload.transferType || '').toLowerCase() !== 'in') return ignore('not_money_in');
    // Giao dich VA: accountNumber thuong la so chinh, subAccount la so VA;
    // mot so truong hop accountNumber lai la chinh so VA. Chap nhan khi mot
    // trong hai khop so chinh da cau hinh hoac so VA.
    const normAcct = (v) => String(v || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    const account = normAcct(payload.accountNumber);
    const subAccount = normAcct(payload.subAccount);
    const accepted = [SEPAY_BANK_ACCOUNT, SEPAY_VA_ACCOUNT].filter(Boolean);
    if (!accepted.includes(account) && !accepted.includes(subAccount)) return ignore('wrong_account');
    const amount = Number(payload.transferAmount);
    if (!Number.isInteger(amount) || amount <= 0 || amount > 500000000) return ignore('invalid_amount');
    if (payload.id === undefined || payload.id === null || String(payload.id).trim() === '') {
      return ignore('missing_transaction_id');
    }
    const code = extractTopupCode(payload);
    if (!code) return ignore('no_topup_code');
    creditTopup(payload, code, amount, (err, row) => {
      if (err) {
        // Loi tam thoi phia Supabase/mang: tra 500 de SePay tu gui lai,
        // ham cong tien chong trung nen gui lai khong cong hai lan.
        console.error('SePay webhook chua cong duoc giao dich ' + payload.id + ': ' + err.message);
        return sendJson(res, 500, { success: false, error: 'credit_failed' });
      }
      if (row.status === 'code_not_found') return ignore('code_not_found');
      console.log('SePay webhook giao dich ' + payload.id + ': ' + row.status +
        ' +' + amount + 'd, so du moi ' + row.balance + 'd');
      sendJson(res, 200, { success: true, status: row.status });
    });
  });
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost');
  // Chong spam/DDoS tang ung dung truoc moi xu ly (webhook SePay mien).
  const rateGroup = rateGroupFor(req.method, u.pathname);
  if (rateGroup) {
    const ipHash = clientIpHash(req);
    let retry = rateCheck('global', ipHash);
    if (!retry) retry = rateCheck(rateGroup, ipHash);
    if (retry) return send429(req, res, retry, u.pathname);
    if (rateGroup === 'download' || rateGroup === 'forumDownload') {
      if (!acquireConcurrent('download', ipHash, MAX_CONCURRENT_DOWNLOAD_PER_IP,
          concurrentDownloads, MAX_CONCURRENT_DOWNLOAD_TOTAL)) {
        return send429(req, res, 10, u.pathname);
      }
      concurrentDownloads++;
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        concurrentDownloads = Math.max(0, concurrentDownloads - 1);
        releaseConcurrent('download', ipHash);
      };
      res.once('finish', release);
      res.once('close', release);
    }
    if (rateGroup === 'upload' || rateGroup === 'forumUpload') {
      if (!acquireConcurrent('upload', ipHash, MAX_CONCURRENT_UPLOAD_PER_IP,
          concurrentUploads, MAX_CONCURRENT_UPLOAD_TOTAL)) {
        return send429(req, res, 10, u.pathname);
      }
      concurrentUploads++;
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        concurrentUploads = Math.max(0, concurrentUploads - 1);
        releaseConcurrent('upload', ipHash);
      };
      res.once('finish', release);
      res.once('close', release);
    }
    if (rateGroup === 'admin' || rateGroup === 'upload') {
      // File/gia vua thay doi thi danh sach dem 5 giay phai bo ngay.
      res.once('finish', invalidateListCache);
    }
  }
  if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/health')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end('<!doctype html><html lang="vi"><meta charset="utf-8"><title>Giau link tai file</title>' +
      '<body style="font-family:sans-serif;text-align:center;padding:40px"><h2>✅ Dich vu giau link dang chay</h2>' +
      '<p>Day la may chu trung gian tai file cho web cua Tien.</p></body></html>');
  }
  if (u.pathname === '/sepay-webhook' && req.method === 'POST') {
    return handleSepayWebhook(req, res);
  }
  if (u.pathname === '/list' && req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders());
    return res.end();
  }
  if (u.pathname === '/list' && req.method === 'GET') {
    return handleList(req, res);
  }
  if ((u.pathname === '/purchase' || u.pathname === '/my-purchases' ||
       u.pathname === '/admin/paid-config' || u.pathname === '/admin/delete-file' ||
       u.pathname === '/admin/edit-file' || u.pathname === '/admin/unzip' ||
       u.pathname === '/admin/backup') && req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders());
    return res.end();
  }
  if (u.pathname === '/purchase' && req.method === 'POST') {
    return handlePurchase(req, res);
  }
  if (u.pathname === '/my-purchases' && req.method === 'GET') {
    return handleMyPurchases(req, res);
  }
  if (u.pathname === '/admin/paid-config' && req.method === 'POST') {
    return handleAdminPaidConfig(req, res);
  }
  if (u.pathname === '/admin/delete-file' && req.method === 'POST') {
    return handleAdminDelete(req, res);
  }
  if (u.pathname === '/admin/edit-file' && req.method === 'POST') {
    return handleAdminEdit(req, res);
  }
  if (u.pathname === '/admin/unzip' && req.method === 'POST') {
    return handleAdminUnzip(req, res);
  }
  if (u.pathname === '/admin/backup' && req.method === 'POST') {
    return handleAdminBackup(req, res);
  }
  if ((u.pathname === '/upload' || u.pathname === '/forum-attachment' || u.pathname === '/avatar') && req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders());
    return res.end();
  }
  if (u.pathname === '/upload' && req.method === 'POST') {
    return handleUpload(req, res, u.searchParams.get('name') || '');
  }
  if (u.pathname === '/forum-attachment' && req.method === 'POST') {
    return handleForumAttachmentUpload(req, res, u.searchParams.get('name') || '');
  }
  if (u.pathname === '/avatar' && req.method === 'POST') {
    return handleAvatarUpload(req, res, u.searchParams.get('name') || '');
  }
  if (u.pathname === '/forum-attachment' && req.method === 'GET') {
    return handleForumAttachmentDownload(req, res,
      u.searchParams.get('name') || '',
      u.searchParams.get('download') || '',
      u.searchParams.get('inline') === '1');
  }
  if (u.pathname === '/download' && req.method === 'GET') {
    return handleDownload(req, res, u.searchParams.get('name') || '', '');
  }
  if (u.pathname === '/download' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => { body += c; if (body.length > 64 * 1024) req.destroy(); });
    req.on('end', () => {
      let name = '', token = '';
      const ct = req.headers['content-type'] || '';
      try {
        if (ct.includes('application/json')) { const j = JSON.parse(body || '{}'); name = j.name || ''; token = j.access_token || ''; }
        else { const p = new URLSearchParams(body); name = p.get('name') || ''; token = p.get('access_token') || ''; }
      } catch (e) { /* de rong, se bao loi ten file */ }
      const auth = /^Bearer\s+(.+)$/i.exec(req.headers['authorization'] || '');
      handleDownload(req, res, name, token || (auth ? auth[1] : ''));
    });
    return;
  }
  sendText(res, 404, 'Khong tim thay trang.');
});

// File 1 GB tai len/tai xuong cham thi van phai cho, khong ngat giua chung.
server.requestTimeout = 0;
server.headersTimeout = 30000;
server.keepAliveTimeout = 5000;
server.maxConnections = 1000;

server.listen(PORT, () => console.log('railway-file-proxy nghe cong ' + PORT + ', kho ' + REPO));
