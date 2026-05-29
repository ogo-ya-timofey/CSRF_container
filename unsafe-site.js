const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const { Pool } = require('pg');
const client = require('prom-client');

const app = express();
const PORT = Number(process.env.PORT || 5000);
const COOKIE_NAME = 'unsafe_bank_session';
const ENABLE_DATABASE = process.env.ENABLE_DATABASE === 'true';

const DEFAULT_BALANCE = 1000;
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
client.collectDefaultMetrics({ register: registry, prefix: 'unsafe_' });
const requestsTotal = new client.Counter({
  name: 'unsafe_http_requests_total',
  help: 'HTTP requests on unsafe site',
  labelNames: ['method', 'route', 'status'],
});
const transferTotal = new client.Counter({
  name: 'unsafe_transfers_total',
  help: 'Transfers on unsafe site',
  labelNames: ['result', 'source'],
});
const csrfSuccessTotal = new client.Counter({
  name: 'unsafe_csrf_success_total',
  help: 'Successful CSRF attacks on unsafe site',
});
registry.registerMetric(requestsTotal);
registry.registerMetric(transferTotal);
registry.registerMetric(csrfSuccessTotal);

app.use(express.urlencoded({ extended: false }));
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());
app.use((req, res, next) => {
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

function shell(title, body, showNav = true) {
  return `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, "Segoe UI", Arial, sans-serif;
      background: #f6f2ec;
      color: #2d2520;
    }
    header {
      background: #342821;
      color: #fffaf2;
      padding: 22px 24px;
      border-bottom: 4px solid #d84a2b;
    }
    header h1 { margin: 0 0 12px; font-size: 24px; font-weight: 750; }
    nav { display: flex; flex-wrap: wrap; gap: 8px; }
    nav a, .button {
      border: 0;
      border-radius: 7px;
      padding: 10px 14px;
      background: #2d2520;
      color: #fff;
      text-decoration: none;
      cursor: pointer;
      font-size: 15px;
      font-weight: 650;
    }
    nav a { background: rgba(255,255,255,.12); color: #fffaf2; }
    main { max-width: 960px; margin: 26px auto; padding: 0 18px 38px; }
    .grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(280px, 380px); gap: 16px; align-items: start; }
    .card {
      background: #fffaf5;
      border: 1px solid #e7d8ca;
      border-radius: 8px;
      padding: 22px;
      box-shadow: 0 8px 20px rgba(52,40,33,.08);
    }
    .auth { max-width: 440px; margin: 56px auto; }
    .eyebrow { margin: 0 0 8px; color: #9f321d; font-size: 13px; font-weight: 750; text-transform: uppercase; }
    .muted { color: #7a6a60; line-height: 1.45; }
    label { display: block; margin: 16px 0 7px; font-weight: 700; }
    input {
      width: 100%;
      padding: 12px 13px;
      border-radius: 7px;
      border: 1px solid #d8c7b8;
      background: #fff;
      color: #2d2520;
      font-size: 15px;
    }
    input:focus { outline: 3px solid rgba(216,74,43,.18); border-color: #d84a2b; }
    .button.primary { background: #d84a2b; width: 100%; margin-top: 18px; }
    .amount { font-size: 38px; font-weight: 800; margin: 8px 0 10px; }
    .status { border-left: 5px solid #d84a2b; }
    .account-line { display: flex; justify-content: space-between; gap: 12px; padding-top: 12px; border-top: 1px solid #ecdccf; color: #7a6a60; }
    table { width: 100%; border-collapse: collapse; font-size: 14px; }
    th, td { padding: 10px; border-bottom: 1px solid #eadbd0; text-align: left; }
    th { background: #f3e7dc; color: #5a4033; }
    @media (max-width: 760px) {
      .grid { grid-template-columns: 1fr; }
      header { padding: 18px; }
      main { margin-top: 18px; }
    }
  </style>
</head>
<body>
<header>
  <h1>${escapeHtml(title)}</h1>
  ${showNav ? `<nav>
    <a href="/">Главная</a>
    <a href="/events">Журнал</a>
    <a href="/logout">Выход</a>
  </nav>` : ''}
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
      await dbPool.query(`CREATE TABLE IF NOT EXISTS unsafe_events (
        id SERIAL PRIMARY KEY,
        type VARCHAR(50) NOT NULL,
        username VARCHAR(100),
        target_user VARCHAR(100),
        amount INTEGER,
        source VARCHAR(100),
        result VARCHAR(100),
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`);
      console.log('Unsafe site: database ready');
      return;
    } catch (error) {
      console.log(`Unsafe site: waiting for database ${i}/20`);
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
        'INSERT INTO unsafe_events(type, username, target_user, amount, source, result) VALUES($1,$2,$3,$4,$5,$6)',
        [item.type, item.username || null, item.to || null, Number.isInteger(item.amount) ? item.amount : null, item.source || null, item.result || null]
      );
    } catch (error) {
      console.error('Unsafe site: database write failed:', error.message);
    }
  }
}

function renderLoginForm() {
  return shell('Уязвимый банк', `
    <section class="card auth">
      <p class="eyebrow">Демо-банк без CSRF</p>
      <h2>Вход по логину</h2>
      <form method="post" action="/login">
        <label for="username">Логин</label>
        <input id="username" name="username" autocomplete="username" maxlength="32" placeholder="user1" required autofocus>
        <button class="button primary" type="submit">Войти</button>
      </form>
    </section>`, false);
}

function accountPage(session) {
  const balance = accounts.get(session.username) || 0;
  const attackerBalance = accounts.get('attacker') || 0;
  return shell('Уязвимый банк', `
    <div class="grid">
      <section class="card">
        <p class="eyebrow">Личный кабинет</p>
        <h2>${escapeHtml(session.username)}</h2>
        <div class="amount">${balance} ₽</div>
        <div class="account-line"><span>Получатель attacker</span><b>${attackerBalance} ₽</b></div>
      </section>
      <section class="card">
        <p class="eyebrow">Перевод</p>
        <h2>Новая операция</h2>
        <form method="post" action="/transfer">
          <label>Получатель</label>
          <input name="to" placeholder="attacker">
          <label>Сумма</label>
          <input name="amount" type="number" value="100" min="1">
          <button class="button primary" type="submit">Отправить</button>
        </form>
      </section>
    </div>`);
}

app.get('/', (req, res) => {
  const session = currentSession(req);
  if (!session) return res.send(renderLoginForm());
  return res.send(accountPage(session));
});

app.post('/login', async (req, res) => {
  const username = String(req.body.username || '').trim().slice(0, 32);
  if (!username) {
    return res.status(400).send(shell('Уязвимый банк', '<section class="card status"><h2>Введите логин</h2><a class="button" href="/">Назад</a></section>'));
  }
  if (!accounts.has(username)) accounts.set(username, DEFAULT_BALANCE);
  const sessionId = crypto.randomBytes(24).toString('hex');
  sessions.set(sessionId, { username, createdAt: Date.now() });
  res.cookie(COOKIE_NAME, sessionId, { httpOnly: true, sameSite: 'lax' });
  await logEvent({ type: 'login', username, source: 'unsafe-site', result: 'success' });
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
    return res.status(401).send(shell('Уязвимый банк', '<section class="card status"><h2>Вход не выполнен</h2></section>'));
  }

  const to = String(req.body.to || '').trim();
  if (!to) {
    transferTotal.inc({ result: 'blocked', source });
    await logEvent({ type: 'transfer', username: session.username, source, result: 'blocked-empty-recipient' });
    return res.status(400).send(shell('Уязвимый банк', '<section class="card status"><h2>Получатель не указан</h2><a class="button" href="/">Назад</a></section>'));
  }

  const amount = Math.max(1, Number.parseInt(req.body.amount || '0', 10));
  const current = accounts.get(session.username) || 0;
  if (current < amount) {
    transferTotal.inc({ result: 'blocked', source });
    await logEvent({ type: 'transfer', username: session.username, to, amount, source, result: 'blocked-no-money' });
    return res.status(400).send(shell('Уязвимый банк', '<section class="card status"><h2>Недостаточно средств</h2></section>'));
  }

  accounts.set(session.username, current - amount);
  accounts.set(to, (accounts.get(to) || 0) + amount);
  transferTotal.inc({ result: 'success', source });
  if (source === 'csrf-attack') csrfSuccessTotal.inc();
  await logEvent({ type: source === 'csrf-attack' ? 'csrf_attack' : 'transfer', username: session.username, to, amount, source, result: 'success' });
  res.send(shell('Уязвимый банк', `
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
  res.send(shell('Уязвимый банк', `
    <section class="card">
      <h2>Журнал</h2>
      <table>
        <thead><tr><th>Событие</th><th>Пользователь</th><th>Получатель</th><th>Сумма</th><th>Источник</th><th>Результат</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="6">Нет событий</td></tr>'}</tbody>
      </table>
    </section>`));
});

app.get('/health', (req, res) => res.json({ status: 'ok', site: 'unsafe' }));
app.get('/metrics', async (req, res) => {
  res.set('Content-Type', registry.contentType);
  res.end(await registry.metrics());
});

initDb().then(() => {
  app.listen(PORT, () => console.log(`Unsafe site started on port ${PORT}`));
});
