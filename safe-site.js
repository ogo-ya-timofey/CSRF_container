const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const { Pool } = require('pg');
const client = require('prom-client');

const app = express();
const PORT = Number(process.env.PORT || 5001);
const COOKIE_NAME = 'safe_bank_session';
const ENABLE_DATABASE = process.env.ENABLE_DATABASE === 'true';

const USERS = ['user1', 'user2', 'user3'];
const sessions = new Map();
const accounts = new Map([
  ['user1', 1000],
  ['user2', 1000],
  ['user3', 1000],
  ['attacker', 0],
]);
const events = [];

const dbPool = ENABLE_DATABASE
  ? new Pool({
      host: process.env.DB_HOST || 'localhost',
      port: Number(process.env.DB_PORT || 5432),
      database: process.env.DB_NAME || 'markindb',
      user: process.env.DB_USER || 'markinuser',
      password: process.env.DB_PASSWORD || 'markinpassword',
    })
  : null;

const registry = new client.Registry();
client.collectDefaultMetrics({ register: registry, prefix: 'safe_' });
const requestsTotal = new client.Counter({
  name: 'safe_http_requests_total',
  help: 'HTTP requests on safe site',
  labelNames: ['method', 'route', 'status'],
});
const transferTotal = new client.Counter({
  name: 'safe_transfers_total',
  help: 'Transfers on safe site',
  labelNames: ['result', 'source'],
});
const csrfBlockedTotal = new client.Counter({
  name: 'safe_csrf_blocked_total',
  help: 'Blocked CSRF attacks on safe site',
});
registry.registerMetric(requestsTotal);
registry.registerMetric(transferTotal);
registry.registerMetric(csrfBlockedTotal);

app.use(express.urlencoded({ extended: false }));
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.on('finish', () => {
    requestsTotal.inc({ method: req.method, route: req.route?.path || req.path, status: String(res.statusCode) });
  });
  next();
});

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function shell(title, body) {
  return `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Arial, sans-serif; background: #f0fdf4; color: #064e3b; }
    header { background: #047857; color: #fff; padding: 22px 24px; }
    header h1 { margin: 0 0 14px; font-size: 28px; }
    nav { display: flex; flex-wrap: wrap; gap: 10px; }
    nav a, .button { border: 0; border-radius: 10px; padding: 11px 15px; background: #064e3b; color: #fff; text-decoration: none; cursor: pointer; font-size: 15px; }
    nav a { background: #fff; color: #047857; }
    main { max-width: 980px; margin: 28px auto; padding: 0 18px 36px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(285px, 1fr)); gap: 18px; }
    .card { background: #fff; border: 1px solid #bbf7d0; border-radius: 18px; padding: 22px; box-shadow: 0 10px 24px rgba(6,78,59,.08); }
    label { display: block; margin: 14px 0 7px; font-weight: 700; }
    input, select { width: 100%; padding: 12px; border-radius: 10px; border: 1px solid #a7f3d0; font-size: 15px; }
    .button.primary { background: #059669; width: 100%; margin-top: 16px; }
    .amount { font-size: 36px; font-weight: 800; margin: 6px 0 12px; }
    .status { border-left: 5px solid #059669; }
    .blocked { border-left: 5px solid #ea580c; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 10px; border-bottom: 1px solid #d1fae5; text-align: left; }
    th { background: #ecfdf5; }
  </style>
</head>
<body>
<header>
  <h1>${escapeHtml(title)}</h1>
  <nav>
    <a href="/">Главная</a>
    <a href="/events">Журнал</a>
    <a href="/logout">Выход</a>
  </nav>
</header>
<main>${body}</main>
</body>
</html>`;
}

function currentSession(req) {
  const id = req.cookies[COOKIE_NAME];
  if (!id || !sessions.has(id)) return null;
  return { id, ...sessions.get(id) };
}

async function initDb() {
  if (!dbPool) return;
  for (let i = 1; i <= 20; i += 1) {
    try {
      await dbPool.query(`CREATE TABLE IF NOT EXISTS safe_events (
        id SERIAL PRIMARY KEY,
        type VARCHAR(50) NOT NULL,
        username VARCHAR(100),
        target_user VARCHAR(100),
        amount INTEGER,
        source VARCHAR(100),
        result VARCHAR(100),
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`);
      console.log('Safe site: database ready');
      return;
    } catch (error) {
      console.log(`Safe site: waiting for database ${i}/20`);
      await new Promise((resolve) => setTimeout(resolve, 1200));
    }
  }
}

async function logEvent(event) {
  const item = { ...event, at: new Date().toISOString() };
  events.unshift(item);
  if (events.length > 50) events.pop();

  if (dbPool) {
    try {
      await dbPool.query(
        'INSERT INTO safe_events(type, username, target_user, amount, source, result) VALUES($1,$2,$3,$4,$5,$6)',
        [item.type, item.username || null, item.to || null, Number.isInteger(item.amount) ? item.amount : null, item.source || null, item.result || null]
      );
    } catch (error) {
      console.error('Safe site: database write failed:', error.message);
    }
  }
}

function loginForm() {
  return shell('Защищенный сайт', `
    <section class="card">
      <h2>Вход</h2>
      <form method="post" action="/login">
        <label>Пользователь</label>
        <select name="username" required>
          <option value="" selected disabled>Выберите пользователя</option>
          ${USERS.map((user) => `<option value="${escapeHtml(user)}">${escapeHtml(user)}</option>`).join('')}
        </select>
        <button class="button primary" type="submit">Войти</button>
      </form>
    </section>`);
}

app.get('/', (req, res) => {
  const session = currentSession(req);
  if (!session) return res.send(loginForm());

  const balance = accounts.get(session.username) || 0;
  const attackerBalance = accounts.get('attacker') || 0;
  res.send(shell('Защищенный сайт', `
    <div class="grid">
      <section class="card">
        <h2>${escapeHtml(session.username)}</h2>
        <div class="amount">${balance} ₽</div>
        <p>attacker: ${attackerBalance} ₽</p>
      </section>
      <section class="card">
        <h2>Перевод</h2>
        <form method="post" action="/transfer">
          <input type="hidden" name="csrfToken" value="${escapeHtml(session.csrfToken)}">
          <label>Получатель</label>
          <input name="to" placeholder="Получатель">
          <label>Сумма</label>
          <input name="amount" type="number" value="100" min="1">
          <button class="button primary" type="submit">Оплатить</button>
        </form>
      </section>
    </div>`));
});

app.post('/login', async (req, res) => {
  const username = String(req.body.username || '').trim();
  if (!USERS.includes(username)) {
    return res.status(400).send(shell('Защищенный сайт', '<section class="card blocked"><h2>Пользователь не выбран</h2><a class="button" href="/">Назад</a></section>'));
  }
  const sessionId = crypto.randomBytes(24).toString('hex');
  const csrfToken = crypto.randomBytes(32).toString('hex');
  sessions.set(sessionId, { username, csrfToken, createdAt: Date.now() });
  res.cookie(COOKIE_NAME, sessionId, { httpOnly: true, sameSite: 'lax' });
  await logEvent({ type: 'login', username, source: 'safe-site', result: 'success' });
  res.redirect('/');
});

app.get('/logout', (req, res) => {
  const id = req.cookies[COOKIE_NAME];
  if (id) sessions.delete(id);
  res.clearCookie(COOKIE_NAME);
  res.redirect('/');
});

app.post('/transfer', async (req, res) => {
  const session = currentSession(req);
  const source = String(req.body.source || 'form');
  if (!session) {
    transferTotal.inc({ result: 'blocked', source: 'no-session' });
    await logEvent({ type: 'transfer', source: 'no-session', result: 'blocked' });
    return res.status(401).send(shell('Защищенный сайт', '<section class="card blocked"><h2>Вход не выполнен</h2></section>'));
  }

  const submittedToken = String(req.body.csrfToken || '');
  if (!submittedToken || submittedToken !== session.csrfToken) {
    csrfBlockedTotal.inc();
    transferTotal.inc({ result: 'blocked', source });
    await logEvent({ type: 'csrf_attack', username: session.username, source, result: 'blocked-invalid-token' });
    return res.status(403).send(shell('Защищенный сайт', `
      <section class="card blocked">
        <h2>Операция отклонена</h2>
        <a class="button" href="/">Назад</a>
      </section>`));
  }

  const to = String(req.body.to || '').trim();
  if (!to) {
    transferTotal.inc({ result: 'blocked', source });
    await logEvent({ type: 'transfer', username: session.username, source, result: 'blocked-empty-recipient' });
    return res.status(400).send(shell('Защищенный сайт', '<section class="card blocked"><h2>Получатель не указан</h2><a class="button" href="/">Назад</a></section>'));
  }

  const amount = Math.max(1, Number.parseInt(req.body.amount || '0', 10));
  const current = accounts.get(session.username) || 0;
  if (current < amount) {
    transferTotal.inc({ result: 'blocked', source });
    await logEvent({ type: 'transfer', username: session.username, to, amount, source, result: 'blocked-no-money' });
    return res.status(400).send(shell('Защищенный сайт', '<section class="card blocked"><h2>Недостаточно средств</h2></section>'));
  }

  accounts.set(session.username, current - amount);
  accounts.set(to, (accounts.get(to) || 0) + amount);
  transferTotal.inc({ result: 'success', source });
  await logEvent({ type: 'transfer', username: session.username, to, amount, source, result: 'success' });
  res.send(shell('Защищенный сайт', `
    <section class="card status">
      <h2>Перевод выполнен</h2>
      <p>${escapeHtml(session.username)} → ${escapeHtml(to)}</p>
      <div class="amount">${amount} ₽</div>
      <a class="button" href="/">Назад</a>
    </section>`));
});

app.get('/events', (req, res) => {
  const rows = events.map((event) => `
    <tr>
      <td>${escapeHtml(event.type)}</td>
      <td>${escapeHtml(event.username || '')}</td>
      <td>${escapeHtml(event.to || '')}</td>
      <td>${escapeHtml(event.amount || '')}</td>
      <td>${escapeHtml(event.source || '')}</td>
      <td>${escapeHtml(event.result || '')}</td>
    </tr>`).join('');
  res.send(shell('Защищенный сайт', `
    <section class="card">
      <h2>Журнал</h2>
      <table>
        <thead><tr><th>Событие</th><th>Пользователь</th><th>Получатель</th><th>Сумма</th><th>Источник</th><th>Результат</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="6">Нет событий</td></tr>'}</tbody>
      </table>
    </section>`));
});

app.get('/health', (req, res) => res.json({ status: 'ok', site: 'safe' }));
app.get('/metrics', async (req, res) => {
  res.set('Content-Type', registry.contentType);
  res.end(await registry.metrics());
});

initDb().then(() => {
  app.listen(PORT, () => console.log(`Safe site started on port ${PORT}`));
});
