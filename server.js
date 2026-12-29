'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'nexora-data.json');
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000;
const MAX_BODY = 1024 * 1024;

fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ users: [], sessions: [], workspaces: [], products: [], orders: [], customers: [], tickets: [], messages: [] }, null, 2));

function readDB() {
  try { return JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); }
  catch { throw new Error('Data store could not be read. Back up data/nexora-data.json before repairing it.'); }
}
function writeDB(db) {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE);
}
function id(prefix='id') { return prefix + '_' + crypto.randomBytes(9).toString('hex'); }
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, record) {
  const test = crypto.scryptSync(password, record.salt, 64);
  const actual = Buffer.from(record.hash, 'hex');
  return actual.length === test.length && crypto.timingSafeEqual(actual, test);
}
function safeUser(user) { return { id: user.id, name: user.name, email: user.email, workspaceId: user.workspaceId, role: user.role }; }
function parseCookies(header='') {
  return Object.fromEntries(header.split(';').map(v => v.trim()).filter(Boolean).map(v => {
    const i = v.indexOf('=');
    return i < 0 ? [v, ''] : [v.slice(0, i), decodeURIComponent(v.slice(i + 1))];
  }));
}
function send(res, status, payload, headers={}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers });
  res.end(JSON.stringify(payload));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > MAX_BODY) { reject(Object.assign(new Error('Request body too large'), { status: 413 })); req.destroy(); }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(Object.assign(new Error('Invalid JSON body'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}
function clean(value, max=160) { return String(value ?? '').trim().replace(/[<>]/g, '').slice(0, max); }
function emailValid(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
function cookieHeader(token, maxAge=SESSION_TTL) {
  return `nexora_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(maxAge/1000)}` + (process.env.NODE_ENV === 'production' ? '; Secure' : '');
}
function currentUser(req, db) {
  const token = parseCookies(req.headers.cookie).nexora_session;
  if (!token) return null;
  const digest = crypto.createHash('sha256').update(token).digest('hex');
  const session = db.sessions.find(s => s.tokenHash === digest && s.expiresAt > Date.now());
  if (!session) return null;
  return db.users.find(u => u.id === session.userId) || null;
}
function requireUser(user) { if (!user) throw Object.assign(new Error('Please sign in to continue.'), { status: 401 }); }
function scoped(list, user) { return list.filter(x => x.workspaceId === user.workspaceId); }
function total(list, key) { return list.reduce((n, x) => n + Number(x[key] || 0), 0); }

async function route(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  const method = req.method || 'GET';

  if (pathname.startsWith('/api/')) {
    if (['POST','PUT','PATCH','DELETE'].includes(method)) {
      const origin = req.headers.origin;
      if (origin) {
        const expected = `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host}`;
        if (new URL(origin).host !== new URL(expected).host) return send(res, 403, { error: 'Cross-origin request blocked.' });
      }
    }
    const db = readDB();
    const user = currentUser(req, db);
    try {
      if (pathname === '/api/health' && method === 'GET') return send(res, 200, { ok: true, app: 'NEXORA', mode: 'local-mvp' });

      if (pathname === '/api/auth/signup' && method === 'POST') {
        const body = await readBody(req);
        const name = clean(body.name, 80);
        const email = clean(body.email, 180).toLowerCase();
        const password = String(body.password || '');
        const workspaceName = clean(body.workspaceName || `${name}'s workspace`, 80);
        if (name.length < 2 || !emailValid(email) || password.length < 10) return send(res, 400, { error: 'Enter a name, valid email, and password with at least 10 characters.' });
        if (db.users.some(u => u.email === email)) return send(res, 409, { error: 'An account with this email already exists.' });
        const workspace = { id: id('ws'), name: workspaceName, createdAt: new Date().toISOString() };
        const userId = id('usr');
        const pass = hashPassword(password);
        db.workspaces.push(workspace);
        db.users.push({ id: userId, name, email, workspaceId: workspace.id, role: 'owner', passwordSalt: pass.salt, passwordHash: pass.hash, createdAt: new Date().toISOString() });
        const token = crypto.randomBytes(32).toString('base64url');
        db.sessions.push({ tokenHash: crypto.createHash('sha256').update(token).digest('hex'), userId, expiresAt: Date.now() + SESSION_TTL });
        writeDB(db);
        return send(res, 201, { user: safeUser(db.users.at(-1)), workspace }, { 'Set-Cookie': cookieHeader(token) });
      }

      if (pathname === '/api/auth/login' && method === 'POST') {
        const body = await readBody(req);
        const email = clean(body.email, 180).toLowerCase();
        const password = String(body.password || '');
        const found = db.users.find(u => u.email === email);
        if (!found || !verifyPassword(password, { salt: found.passwordSalt, hash: found.passwordHash })) return send(res, 401, { error: 'Email or password is incorrect.' });
        const token = crypto.randomBytes(32).toString('base64url');
        db.sessions = db.sessions.filter(s => s.expiresAt > Date.now());
        db.sessions.push({ tokenHash: crypto.createHash('sha256').update(token).digest('hex'), userId: found.id, expiresAt: Date.now() + SESSION_TTL });
        writeDB(db);
        const workspace = db.workspaces.find(w => w.id === found.workspaceId);
        return send(res, 200, { user: safeUser(found), workspace }, { 'Set-Cookie': cookieHeader(token) });
      }

      if (pathname === '/api/auth/logout' && method === 'POST') {
        const token = parseCookies(req.headers.cookie).nexora_session;
        if (token) {
          const digest = crypto.createHash('sha256').update(token).digest('hex');
          db.sessions = db.sessions.filter(s => s.tokenHash !== digest);
          writeDB(db);
        }
        return send(res, 200, { ok: true }, { 'Set-Cookie': cookieHeader('', 0) });
      }

      if (pathname === '/api/auth/me' && method === 'GET') {
        if (!user) return send(res, 200, { user: null });
        const workspace = db.workspaces.find(w => w.id === user.workspaceId);
        return send(res, 200, { user: safeUser(user), workspace });
      }

      requireUser(user);

      if (pathname === '/api/dashboard' && method === 'GET') {
        const orders = scoped(db.orders, user);
        const customers = scoped(db.customers, user);
        const products = scoped(db.products, user);
        const revenue = total(orders.filter(o => o.status !== 'refunded'), 'amount');
        return send(res, 200, {
          metrics: { revenue, orders: orders.length, customers: customers.length, products: products.length, lowStock: products.filter(p => p.stock <= p.reorderAt).length },
          recentOrders: orders.slice(-5).reverse(),
          lowStockProducts: products.filter(p => p.stock <= p.reorderAt).slice(0, 5)
        });
      }

      const collections = { products: 'products', orders: 'orders', customers: 'customers', tickets: 'tickets' };
      const match = pathname.match(/^\/api\/(products|orders|customers|tickets)(?:\/([^/]+))?$/);
      if (match) {
        const [, type, itemId] = match;
        const collection = collections[type];
        if (method === 'GET' && !itemId) return send(res, 200, { items: scoped(db[collection], user) });
        if (method === 'POST' && !itemId) {
          const body = await readBody(req);
          let item;
          if (type === 'products') {
            const name = clean(body.name, 100), sku = clean(body.sku, 40);
            const price = Number(body.price), stock = Number(body.stock);
            if (!name || !Number.isFinite(price) || price < 0 || !Number.isInteger(stock) || stock < 0) return send(res, 400, { error: 'Provide a product name, valid price, and whole-number stock.' });
            item = { id: id('prd'), workspaceId: user.workspaceId, name, sku, price, stock, reorderAt: Math.max(0, Number(body.reorderAt || 5)), createdAt: new Date().toISOString() };
          } else if (type === 'customers') {
            const name = clean(body.name, 100), email = clean(body.email, 180).toLowerCase();
            if (!name || (email && !emailValid(email))) return send(res, 400, { error: 'Provide a customer name and a valid email if supplied.' });
            item = { id: id('cus'), workspaceId: user.workspaceId, name, email, phone: clean(body.phone, 40), createdAt: new Date().toISOString() };
          } else if (type === 'orders') {
            const customer = clean(body.customer, 100), amount = Number(body.amount);
            if (!customer || !Number.isFinite(amount) || amount < 0) return send(res, 400, { error: 'Provide a customer and valid order amount.' });
            item = { id: id('ord'), workspaceId: user.workspaceId, customer, amount, status: 'processing', createdAt: new Date().toISOString() };
          } else {
            const subject = clean(body.subject, 120), message = clean(body.message, 2000);
            if (!subject || message.length < 3) return send(res, 400, { error: 'Add a subject and a support message.' });
            item = { id: id('tkt'), workspaceId: user.workspaceId, createdBy: user.id, subject, message, status: 'open', priority: 'normal', createdAt: new Date().toISOString(), replies: [] };
          }
          db[collection].push(item); writeDB(db);
          return send(res, 201, { item });
        }
        if (itemId && method === 'PATCH') {
          const item = db[collection].find(x => x.id === itemId && x.workspaceId === user.workspaceId);
          if (!item) return send(res, 404, { error: 'Record not found.' });
          const body = await readBody(req);
          if (type === 'tickets' && ['open','in_progress','resolved'].includes(body.status)) item.status = body.status;
          if (type === 'orders' && ['processing','completed','refunded'].includes(body.status)) item.status = body.status;
          if (type === 'products' && Number.isInteger(Number(body.stock)) && Number(body.stock) >= 0) item.stock = Number(body.stock);
          writeDB(db); return send(res, 200, { item });
        }
        return send(res, 405, { error: 'Method not allowed.' });
      }

      if (pathname.match(/^\/api\/tickets\/[^/]+\/reply$/) && method === 'POST') {
        const ticketId = pathname.split('/')[3];
        const ticket = db.tickets.find(t => t.id === ticketId && t.workspaceId === user.workspaceId);
        if (!ticket) return send(res, 404, { error: 'Ticket not found.' });
        const body = await readBody(req), message = clean(body.message, 2000);
        if (message.length < 2) return send(res, 400, { error: 'Reply is too short.' });
        ticket.replies.push({ id: id('rep'), author: user.name, message, createdAt: new Date().toISOString() });
        writeDB(db); return send(res, 201, { item: ticket });
      }

      if (pathname === '/api/assistant' && method === 'POST') {
        const body = await readBody(req), question = clean(body.question, 500).toLowerCase();
        const products = scoped(db.products, user), orders = scoped(db.orders, user), customers = scoped(db.customers, user);
        let answer = 'I can help with your workspace overview, sales, inventory, customers, orders, and support tickets. Ask a more specific question to explore your business data.';
        if (question.includes('revenue') || question.includes('sales')) answer = `Your workspace currently has ${orders.length} orders with recorded revenue of ${total(orders.filter(o=>o.status!=='refunded'),'amount').toFixed(2)}. This is calculated from records stored in this local workspace.`;
        else if (question.includes('stock') || question.includes('inventory')) {
          const low = products.filter(p => p.stock <= p.reorderAt);
          answer = low.length ? `${low.length} products are at or below their reorder threshold: ${low.map(p=>`${p.name} (${p.stock} left)`).join(', ')}. Review these items before reordering.` : `No products are currently below their reorder threshold. There are ${products.length} products in this workspace.`;
        } else if (question.includes('customer')) answer = `There are ${customers.length} customer records in this workspace. For privacy, this answer uses only records belonging to your signed-in workspace.`;
        else if (question.includes('order')) answer = `There are ${orders.length} orders in this workspace: ${orders.filter(o=>o.status==='processing').length} processing and ${orders.filter(o=>o.status==='completed').length} completed.`;
        return send(res, 200, { answer, mode: 'workspace-data-demo', notice: 'Rule-based local assistant preview; no external AI model is connected.' });
      }

      return send(res, 404, { error: 'API route not found.' });
    } catch (error) {
      return send(res, error.status || 500, { error: error.message || 'Server error.' });
    }
  }

  let requested = pathname === '/' ? '/index.html' : decodeURIComponent(pathname);
  const filePath = path.normalize(path.join(PUBLIC, requested));
  if (!filePath.startsWith(PUBLIC + path.sep) && filePath !== path.join(PUBLIC, 'index.html')) return send(res, 403, { error: 'Forbidden' });
  fs.readFile(filePath, (err, content) => {
    if (err) return send(res, 404, { error: 'File not found.' });
    const ext = path.extname(filePath);
    const types = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.svg':'image/svg+xml', '.webmanifest':'application/manifest+json' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'strict-origin-when-cross-origin', 'X-Frame-Options':'DENY', 'Cache-Control':'no-cache' });
    res.end(content);
  });
}

const server = http.createServer((req,res) => route(req,res).catch(err => send(res, 500, { error: 'Unexpected server error.' })));
server.listen(PORT, HOST, () => console.log(`NEXORA running at http://${HOST}:${PORT}`));
