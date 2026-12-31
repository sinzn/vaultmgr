const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/vaultmanager')
  .then(() => console.log('Connected to MongoDB'))
  .catch(err => console.error('MongoDB connection error:', err));

// --- AES-256-GCM ENCRYPTION FOR PASSWORD VAULT ---
const ENCRYPTION_KEY = crypto
  .createHash('sha256')
  .update(process.env.ENCRYPTION_KEY || 'fallback_encryption_secret_key')
  .digest();

function encryptPassword(plainText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  let encrypted = cipher.update(plainText, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
}

function decryptPassword(encryptedData) {
  const [ivHex, authTagHex, encryptedHex] = encryptedData.split(':');
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  decipher.setAuthTag(authTag);
  let decrypted = decipher.update(encryptedHex, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

// --- MODELS ---
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true, trim: true, lowercase: true },
  password: { type: String, required: true }
});

const linkSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  title: { type: String, required: true, trim: true },
  url: { type: String, required: true, trim: true },
  description: { type: String, default: '', trim: true },
  createdAt: { type: Date, default: Date.now }
});

const passwordEntrySchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  websiteLink: { type: String, required: true, trim: true },
  username: { type: String, required: true, trim: true },
  encryptedPassword: { type: String, required: true },
  description: { type: String, default: '', trim: true },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Link = mongoose.model('Link', linkSchema);
const PasswordEntry = mongoose.model('PasswordEntry', passwordEntrySchema);

// --- MIDDLEWARE ---
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET || 'fallbacksecretkey',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

const requireAuth = (req, res, next) => {
  if (req.session && req.session.userId) return next();
  res.redirect('/login');
};

const requireAuthApi = (req, res, next) => {
  if (req.session && req.session.userId) return next();
  res.status(401).json({ error: 'Unauthorized' });
};

function setActiveApp(req, appName) {
  if (req.session) {
    req.session.activeApp = appName === 'pass' ? 'pass' : 'link';
  }
}

function escapeHTML(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function escapeJS(str) {
  if (!str) return '';
  return String(str)
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\$/g, '\\$')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r');
}

function normalizeHref(rawUrl) {
  if (!rawUrl) return '#';
  const trimmed = rawUrl.trim();
  return /^https?:\/\//i.test(trimmed) ? trimmed : 'https://' + trimmed;
}

function getShortUrl(rawUrl) {
  if (!rawUrl) return '';
  const href = normalizeHref(rawUrl);
  try {
    const parsed = new URL(href);
    const hasPathOrQuery = (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash;
    return hasPathOrQuery ? `${parsed.origin}...` : parsed.origin;
  } catch (e) {
    return rawUrl.length > 28 ? rawUrl.substring(0, 28) + '...' : rawUrl;
  }
}

function formatLinkDate(date) {
  const d = new Date(date);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  let h = d.getHours();
  const ampm = h >= 12 ? 'pm' : 'am';
  h = h % 12 || 12;
  return `${d.getDate()} ${months[d.getMonth()]} ${d.getFullYear()}, ${h}:${String(d.getMinutes()).padStart(2, '0')}:${String(d.getSeconds()).padStart(2, '0')} ${ampm}`;
}

function formatPassDate(date) {
  const d = new Date(date);
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const yyyy = d.getFullYear();
  let h = d.getHours();
  const min = String(d.getMinutes()).padStart(2, '0');
  const ampm = h >= 12 ? 'PM' : 'AM';
  h = h % 12 || 12;
  return `${dd}-${mm}-${yyyy} ${String(h).padStart(2, '0')}:${min}${ampm}`;
}

const authStyles = `
  body { font-family: "Times New Roman", Times, serif; text-align: center; margin-top: 40px; background: #fff; color: #000; }
  h1 { margin-bottom: 5px; font-size: 24px; }
  h2 { font-size: 18px; margin: 10px 0 20px; }
  form { display: inline-block; text-align: left; margin-bottom: 15px; }
  .form-group { margin-bottom: 8px; display: flex; align-items: center; justify-content: flex-end; }
  .form-group label { margin-right: 10px; font-size: 14px; }
  .form-group input { width: 170px; font-family: "Times New Roman", Times, serif; font-size: 14px; padding: 1px 3px; }
  .btn-container { text-align: center; margin-top: 10px; }
  button { font-family: "Times New Roman", Times, serif; font-size: 13px; padding: 1px 6px; cursor: pointer; }
  a { color: blue; text-decoration: underline; font-size: 13px; margin-left: 5px; }
  .footer { font-size: 11px; margin-top: 25px; }
  .error { color: red; font-size: 13px; margin-bottom: 10px; }
`;

// --- AUTH ROUTES ---

app.get('/login', (req, res) => {
  if (req.session.userId) return res.redirect('/');
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Manager - Login</title><style>${authStyles}</style>
</head>
<body>
  <h1>Link &amp; Password Manager</h1><h2>Login</h2>
  ${req.query.error ? `<div class="error">${escapeHTML(decodeURIComponent(req.query.error))}</div>` : ''}
  ${req.query.success ? `<div style="color:green;font-size:13px;margin-bottom:10px;">${escapeHTML(decodeURIComponent(req.query.success))}</div>` : ''}
  <form action="/login" method="POST">
    <div class="form-group"><label for="email">Email:</label><input type="email" id="email" name="email" required></div>
    <div class="form-group"><label for="password">Password:</label><input type="password" id="password" name="password" required></div>
    <div class="btn-container"><button type="submit">Login</button><a href="/register">Register</a></div>
  </form>
  <div class="footer">Demo app. Don't use in production without hardening.</div>
</body></html>`);
});

app.post('/login', async (req, res) => {
  try {
    const user = await User.findOne({ email: (req.body.email || '').toLowerCase().trim() });
    if (!user || !(await bcrypt.compare(req.body.password, user.password))) {
      return res.redirect('/login?error=' + encodeURIComponent('Invalid email or password'));
    }
    req.session.userId = user._id;
    req.session.email = user.email;
    req.session.activeApp = 'link';
    res.redirect('/?app=link');
  } catch (err) {
    res.redirect('/login?error=' + encodeURIComponent('An error occurred during login'));
  }
});

app.get('/register', (req, res) => {
  if (req.session.userId) return res.redirect('/');
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Manager - Register</title><style>${authStyles}</style>
</head>
<body>
  <h1>Link &amp; Password Manager</h1><h2>Register</h2>
  ${req.query.error ? `<div class="error">${escapeHTML(decodeURIComponent(req.query.error))}</div>` : ''}
  <form action="/register" method="POST">
    <div class="form-group"><label for="email">Email:</label><input type="email" id="email" name="email" required></div>
    <div class="form-group"><label for="password">Password:</label><input type="password" id="password" name="password" required></div>
    <div class="btn-container"><button type="submit">Register</button><a href="/login">Login</a></div>
  </form>
  <div class="footer">Demo app. Don't use in production without hardening.</div>
</body></html>`);
});

app.post('/register', async (req, res) => {
  const { email, password } = req.body;
  try {
    if (!email || !password) return res.redirect('/register?error=' + encodeURIComponent('All fields are required'));
    const normalizedEmail = email.toLowerCase().trim();
    if (await User.findOne({ email: normalizedEmail })) {
      return res.redirect('/register?error=' + encodeURIComponent('Email already registered'));
    }
    const hashedPassword = await bcrypt.hash(password, 10);
    await new User({ email: normalizedEmail, password: hashedPassword }).save();
    res.redirect('/login?success=' + encodeURIComponent('Registration successful! Please login.'));
  } catch (err) {
    res.redirect('/register?error=' + encodeURIComponent('Error registering user'));
  }
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

// --- ACTIVE APP SESSION API ---

app.post('/api/active-app', requireAuthApi, (req, res) => {
  setActiveApp(req, req.body && req.body.app);
  res.json({ activeApp: req.session.activeApp });
});

// --- COMBINED DASHBOARD ---

app.get('/', requireAuth, async (req, res) => {
  const userId = req.session.userId;
  const email = req.session.email;
  const isMobile = /mobile|android|iphone|ipad|phone/i.test(req.headers['user-agent'] || '');
  const limit = isMobile ? 20 : 10;

  const activeApp = (req.query.app === 'pass' || req.query.app === 'link')
    ? req.query.app
    : (req.session.activeApp === 'pass' ? 'pass' : 'link');
  req.session.activeApp = activeApp;

  const showLink = activeApp === 'link';
  const showPass = activeApp === 'pass';

  try {
    const [links, linkCount, passwords, passCount] = await Promise.all([
      Link.find({ userId }).sort({ createdAt: -1 }).limit(limit),
      Link.countDocuments({ userId }),
      PasswordEntry.find({ userId }).select('-encryptedPassword').sort({ createdAt: -1 }).limit(limit),
      PasswordEntry.countDocuments({ userId })
    ]);

    const linkTotalPages = Math.max(1, Math.ceil(linkCount / limit));
    const passTotalPages = Math.max(1, Math.ceil(passCount / limit));

    const linkRowsHtml = links.length === 0
      ? '<tr><td colspan="5" style="text-align:center; padding:10px;">No links found</td></tr>'
      : links.map(link => `
          <tr>
            <td>${escapeHTML(link.title)}</td>
            <td><a href="${escapeHTML(normalizeHref(link.url))}" target="_blank" rel="noopener noreferrer" title="${escapeHTML(link.url)}">${escapeHTML(getShortUrl(link.url))}</a></td>
            <td>${escapeHTML(link.description || '')}</td>
            <td class="col-date">${formatLinkDate(link.createdAt)}</td>
            <td class="col-actions">
              <button onclick="editLink('${link._id}', \`${escapeJS(link.title)}\`, \`${escapeJS(link.url)}\`, \`${escapeJS(link.description || '')}\`)">Edit</button>
              <a class="delete-link" href="/links/delete/${link._id}" onclick="return confirm('Delete this link?')">Delete</a>
            </td>
          </tr>`).join('');

    const passRowsHtml = passwords.length === 0
      ? '<tr><td colspan="5" style="text-align:center; padding:10px;">No entries found</td></tr>'
      : passwords.map(entry => `
          <tr>
            <td><a href="${escapeHTML(normalizeHref(entry.websiteLink))}" target="_blank" rel="noopener noreferrer" title="${escapeHTML(entry.websiteLink)}">${escapeHTML(getShortUrl(entry.websiteLink))}</a></td>
            <td>${escapeHTML(entry.username)}</td>
            <td class="col-date">${formatPassDate(entry.createdAt)}</td>
            <td>${escapeHTML(entry.description || '')}</td>
            <td class="col-actions">
              <button onclick="copyPassword('${entry._id}', this)">Copy</button>
              <a class="delete-link" href="/passwords/delete/${entry._id}" onclick="return confirm('Delete this entry?')">Delete</a>
            </td>
          </tr>`).join('');

    res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Link &amp; Password Manager</title>
  <style>
    body { font-family: "Times New Roman", Times, serif; text-align: center; margin-top: 25px; background: #fff; color: #000; }
    h1 { margin: 0 0 5px; font-size: 24px; }
    .meta-nav { font-size: 13px; margin-bottom: 10px; }
    .meta-nav a { color: blue; text-decoration: underline; }
    .app-switcher { font-size: 14px; margin: 10px 0 18px; }
    .app-switcher label { margin: 0 10px; cursor: pointer; }
    .app-switcher input { vertical-align: middle; margin-right: 4px; }
    h2 { font-size: 16px; margin: 15px 0 10px; }

    .add-form { display: inline-block; text-align: left; margin-bottom: 22px; }
    .form-group { margin-bottom: 6px; display: flex; align-items: center; justify-content: flex-end; }
    .form-group label { margin-right: 10px; font-size: 13px; }
    .form-group input { width: 170px; font-family: "Times New Roman", Times, serif; font-size: 13px; padding: 1px 3px; }
    .btn-center { text-align: center; margin-top: 8px; }
    .btn-center button { font-family: "Times New Roman", Times, serif; font-size: 13px; padding: 1px 6px; cursor: pointer; }

    .search-box { margin-bottom: 12px; }
    .search-box input { width: 195px; font-family: "Times New Roman", Times, serif; font-size: 12px; padding: 2px 4px; text-align: center; }

    .table-container { width: 100%; max-width: 96vw; margin: 0 auto; overflow-x: auto; -webkit-overflow-scrolling: touch; }
    table { border-collapse: collapse; margin: 0 auto; width: 100%; min-width: 680px; max-width: 920px; font-size: 13px; }
    table, th, td { border: 1px solid #000; }
    th { font-weight: bold; padding: 4px 10px; text-align: center; white-space: nowrap; }
    td { padding: 4px 8px; text-align: left; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 220px; }
    .col-date, .col-actions { text-align: center; white-space: nowrap; }
    td a { color: blue; text-decoration: underline; }
    td button { font-family: "Times New Roman", Times, serif; font-size: 11px; padding: 0 5px; cursor: pointer; margin-right: 4px; vertical-align: middle; }
    .delete-link { font-size: 12px; color: blue; text-decoration: underline; vertical-align: middle; }

    .pagination { margin: 15px 0 8px; font-size: 13px; }
    .pagination a { color: blue; text-decoration: underline; margin: 0 5px; }
    .footer { font-size: 11px; margin-top: 15px; }
    .hidden { display: none; }

    @media (max-width: 768px) {
      body { margin-top: 15px; padding: 0 5px; }
      table { font-size: 11px; min-width: 580px; }
      th, td { padding: 3px 6px; }
      td button { padding: 0 4px; font-size: 10px; margin-right: 3px; }
      .delete-link { font-size: 11px; }
    }
  </style>
</head>
<body>
  <h1>Link &amp; Password Manager</h1>
  <div class="meta-nav">
    Logged in as <strong>${escapeHTML(email)}</strong> | <a href="/logout">Logout</a>
  </div>

  <div class="app-switcher">
    <label><input type="checkbox" id="chkLinkMgr" ${showLink ? 'checked' : ''} onchange="selectApp('link')"> Link Manager</label>
    <label><input type="checkbox" id="chkPassMgr" ${showPass ? 'checked' : ''} onchange="selectApp('pass')"> Password Manager</label>
  </div>

  <!-- LINK MANAGER SECTION -->
  <section id="linkManagerSection" class="${showLink ? '' : 'hidden'}">
    <h2 id="link-form-heading">Add Link</h2>
    <form class="add-form" action="/links/add" method="POST" id="link-form">
      <input type="hidden" id="link-edit-id" name="id">
      <div class="form-group"><label for="title">Title:</label><input type="text" id="title" name="title" required></div>
      <div class="form-group"><label for="url">URL:</label><input type="url" id="url" name="url" required></div>
      <div class="form-group"><label for="description">Description:</label><input type="text" id="description" name="description"></div>
      <div class="btn-center">
        <button type="submit" id="link-submit-btn">Add</button>
        <button type="button" id="link-cancel-btn" style="display:none; margin-left:5px;" onclick="resetLinkForm()">Cancel</button>
      </div>
    </form>

    <h2>Your Links</h2>
    <div class="search-box">
      <input type="text" id="linkSearchInput" placeholder="Search across all links..." onkeyup="debounceLinkSearch()">
    </div>
    <div class="table-container">
      <table>
        <thead>
          <tr><th>Title</th><th>URL</th><th>Description</th><th>Date &amp; Time</th><th>Actions</th></tr>
        </thead>
        <tbody id="links-tbody">${linkRowsHtml}</tbody>
      </table>
    </div>
    <div class="pagination" id="link-pagination">
      <span id="link-page-indicator">Page 1 of ${linkTotalPages}</span>
      ${linkTotalPages > 1 ? '<a href="javascript:void(0)" onclick="goToLinkPage(2)">Next</a>' : ''}
    </div>
  </section>

  <!-- PASSWORD MANAGER SECTION -->
  <section id="passwordManagerSection" class="${showPass ? '' : 'hidden'}">
    <h2>Add Password</h2>
    <form class="add-form" action="/passwords/add" method="POST">
      <div class="form-group"><label for="websiteLink">Website Link:</label><input type="text" id="websiteLink" name="websiteLink" placeholder="https://..." required></div>
      <div class="form-group"><label for="username">Username:</label><input type="text" id="username" name="username" required></div>
      <div class="form-group"><label for="password">Password:</label><input type="password" id="password" name="password" required></div>
      <div class="form-group"><label for="passDescription">Description:</label><input type="text" id="passDescription" name="description"></div>
      <div class="btn-center"><button type="submit">Add</button></div>
    </form>

    <h2>Your Passwords</h2>
    <div class="search-box">
      <input type="text" id="passSearchInput" placeholder="Search across all passwords..." onkeyup="debouncePassSearch()">
    </div>
    <div class="table-container">
      <table>
        <thead>
          <tr><th>Website Link</th><th>Username</th><th>Date &amp; Time</th><th>Description</th><th>Action</th></tr>
        </thead>
        <tbody id="passwords-tbody">${passRowsHtml}</tbody>
      </table>
    </div>
    <div class="pagination" id="pass-pagination">
      <span id="pass-page-indicator">Page 1 of ${passTotalPages}</span>
      ${passTotalPages > 1 ? '<a href="javascript:void(0)" onclick="goToPassPage(2)">Next</a>' : ''}
    </div>
  </section>

  <div class="footer">Demo app. Don't use in production without hardening.</div>

  <script>
    let linkPage = 1, passPage = 1, linkTimer = null, passTimer = null;

    function getLimit() {
      return window.innerWidth <= 768 ? 20 : 10;
    }

    function selectApp(appName) {
      const chkLink = document.getElementById('chkLinkMgr');
      const chkPass = document.getElementById('chkPassMgr');

      if (appName === 'link') {
        chkLink.checked = true;
        chkPass.checked = false;
      } else {
        chkPass.checked = true;
        chkLink.checked = false;
      }

      document.getElementById('linkManagerSection').classList.toggle('hidden', !chkLink.checked);
      document.getElementById('passwordManagerSection').classList.toggle('hidden', !chkPass.checked);

      fetch('/api/active-app', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ app: appName })
      }).catch(() => {});
    }

    function normalizeHref(rawUrl) {
      if (!rawUrl) return '#';
      const trimmed = rawUrl.trim();
      return /^https?:\\/\\//i.test(trimmed) ? trimmed : 'https://' + trimmed;
    }

    function getShortUrl(rawUrl) {
      if (!rawUrl) return '';
      const href = normalizeHref(rawUrl);
      try {
        const parsed = new URL(href);
        const hasPathOrQuery = (parsed.pathname && parsed.pathname !== '/') || parsed.search || parsed.hash;
        return hasPathOrQuery ? parsed.origin + '...' : parsed.origin;
      } catch (e) {
        return rawUrl.length > 28 ? rawUrl.substring(0, 28) + '...' : rawUrl;
      }
    }

    function escapeHTML(str) {
      if (!str) return '';
      return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
    }

    function escapeQuote(str) {
      if (!str) return '';
      return String(str).replace(/\\\\/g, '\\\\\\\\').replace(/\`/g, '\\\\\`').replace(/\\"/g, '\\\\"').replace(/\\$/g, '\\\\$');
    }

    function formatLinkDate(dateStr) {
      const d = new Date(dateStr);
      const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      let h = d.getHours();
      const ampm = h >= 12 ? 'pm' : 'am';
      h = h % 12 || 12;
      return d.getDate() + ' ' + months[d.getMonth()] + ' ' + d.getFullYear() + ', ' + h + ':' + String(d.getMinutes()).padStart(2, '0') + ':' + String(d.getSeconds()).padStart(2, '0') + ' ' + ampm;
    }

    function formatPassDate(dateStr) {
      const d = new Date(dateStr);
      const dd = String(d.getDate()).padStart(2, '0');
      const mm = String(d.getMonth() + 1).padStart(2, '0');
      const yyyy = d.getFullYear();
      let h = d.getHours();
      const min = String(d.getMinutes()).padStart(2, '0');
      const ampm = h >= 12 ? 'PM' : 'AM';
      h = h % 12 || 12;
      return dd + '-' + mm + '-' + yyyy + ' ' + String(h).padStart(2, '0') + ':' + min + ampm;
    }

    function debounceLinkSearch() {
      linkPage = 1;
      clearTimeout(linkTimer);
      linkTimer = setTimeout(fetchLinks, 300);
    }

    function goToLinkPage(p) { linkPage = p; fetchLinks(); }

    function fetchLinks() {
      const q = document.getElementById('linkSearchInput').value;
      fetch('/api/links?q=' + encodeURIComponent(q) + '&page=' + linkPage + '&limit=' + getLimit())
        .then(r => r.json())
        .then(data => {
          const tbody = document.getElementById('links-tbody');
          tbody.innerHTML = !data.links || data.links.length === 0
            ? '<tr><td colspan="5" style="text-align:center; padding:10px;">No links found</td></tr>'
            : data.links.map(link => \`
                <tr>
                  <td>\${escapeHTML(link.title)}</td>
                  <td><a href="\${escapeHTML(normalizeHref(link.url))}" target="_blank" rel="noopener noreferrer" title="\${escapeHTML(link.url)}">\${escapeHTML(getShortUrl(link.url))}</a></td>
                  <td>\${escapeHTML(link.description || '')}</td>
                  <td class="col-date">\${formatLinkDate(link.createdAt)}</td>
                  <td class="col-actions">
                    <button onclick="editLink('\${link._id}', \\\`\${escapeQuote(link.title)}\\\`, \\\`\${escapeQuote(link.url)}\\\`, \\\`\${escapeQuote(link.description || '')}\\\`)">Edit</button>
                    <a class="delete-link" href="/links/delete/\${link._id}" onclick="return confirm('Delete this link?')">Delete</a>
                  </td>
                </tr>\`).join('');

          let pag = '';
          if (data.page > 1) pag += '<a href="javascript:void(0)" onclick="goToLinkPage(' + (data.page - 1) + ')">Previous</a> ';
          pag += '<span>Page ' + data.page + ' of ' + data.totalPages + '</span>';
          if (data.page < data.totalPages) pag += ' <a href="javascript:void(0)" onclick="goToLinkPage(' + (data.page + 1) + ')">Next</a>';
          document.getElementById('link-pagination').innerHTML = pag;
        });
    }

    function editLink(id, title, url, description) {
      document.getElementById('link-form-heading').innerText = 'Edit Link';
      document.getElementById('link-form').action = '/links/edit';
      document.getElementById('link-edit-id').value = id;
      document.getElementById('title').value = title;
      document.getElementById('url').value = url;
      document.getElementById('description').value = description;
      document.getElementById('link-submit-btn').innerText = 'Save';
      document.getElementById('link-cancel-btn').style.display = 'inline-block';
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    function resetLinkForm() {
      document.getElementById('link-form-heading').innerText = 'Add Link';
      document.getElementById('link-form').action = '/links/add';
      document.getElementById('link-edit-id').value = '';
      document.getElementById('title').value = '';
      document.getElementById('url').value = '';
      document.getElementById('description').value = '';
      document.getElementById('link-submit-btn').innerText = 'Add';
      document.getElementById('link-cancel-btn').style.display = 'none';
    }

    function debouncePassSearch() {
      passPage = 1;
      clearTimeout(passTimer);
      passTimer = setTimeout(fetchPasswords, 300);
    }

    function goToPassPage(p) { passPage = p; fetchPasswords(); }

    function fetchPasswords() {
      const q = document.getElementById('passSearchInput').value;
      fetch('/api/passwords?q=' + encodeURIComponent(q) + '&page=' + passPage + '&limit=' + getLimit())
        .then(r => r.json())
        .then(data => {
          const tbody = document.getElementById('passwords-tbody');
          tbody.innerHTML = !data.entries || data.entries.length === 0
            ? '<tr><td colspan="5" style="text-align:center; padding:10px;">No entries found</td></tr>'
            : data.entries.map(entry => \`
                <tr>
                  <td><a href="\${escapeHTML(normalizeHref(entry.websiteLink))}" target="_blank" rel="noopener noreferrer" title="\${escapeHTML(entry.websiteLink)}">\${escapeHTML(getShortUrl(entry.websiteLink))}</a></td>
                  <td>\${escapeHTML(entry.username)}</td>
                  <td class="col-date">\${formatPassDate(entry.createdAt)}</td>
                  <td>\${escapeHTML(entry.description || '')}</td>
                  <td class="col-actions">
                    <button onclick="copyPassword('\${entry._id}', this)">Copy</button>
                    <a class="delete-link" href="/passwords/delete/\${entry._id}" onclick="return confirm('Delete this entry?')">Delete</a>
                  </td>
                </tr>\`).join('');

          let pag = '';
          if (data.page > 1) pag += '<a href="javascript:void(0)" onclick="goToPassPage(' + (data.page - 1) + ')">Previous</a> ';
          pag += '<span>Page ' + data.page + ' of ' + data.totalPages + '</span>';
          if (data.page < data.totalPages) pag += ' <a href="javascript:void(0)" onclick="goToPassPage(' + (data.page + 1) + ')">Next</a>';
          document.getElementById('pass-pagination').innerHTML = pag;
        });
    }

    async function copyPassword(id, btn) {
      const original = btn.innerText;
      btn.innerText = '...';
      try {
        const res = await fetch('/api/passwords/copy/' + id);
        if (!res.ok) throw new Error('Failed');
        const data = await res.json();
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(data.password);
        } else {
          const ta = document.createElement('textarea');
          ta.value = data.password;
          ta.style.position = 'fixed';
          ta.style.opacity = '0';
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          document.body.removeChild(ta);
        }
        btn.innerText = 'Copied!';
        setTimeout(() => { btn.innerText = original; }, 1500);
      } catch (e) {
        btn.innerText = 'Error';
        setTimeout(() => { btn.innerText = original; }, 1500);
      }
    }

    window._lastLimit = getLimit();
    window.addEventListener('resize', () => {
      const cur = getLimit();
      if (window._lastLimit !== cur) {
        window._lastLimit = cur;
        fetchLinks();
        fetchPasswords();
      }
    });
    fetchLinks();
    fetchPasswords();
  </script>
</body>
</html>`);
  } catch (err) {
    res.status(500).send('Server Error: ' + err.message);
  }
});

// --- LINK MANAGER ROUTES ---

app.post('/links/add', requireAuth, async (req, res) => {
  try {
    setActiveApp(req, 'link');
    await new Link({
      userId: req.session.userId,
      title: req.body.title.trim(),
      url: req.body.url.trim(),
      description: (req.body.description || '').trim()
    }).save();
    res.redirect('/?app=link');
  } catch (err) {
    res.status(500).send('Error adding link');
  }
});

app.post('/links/edit', requireAuth, async (req, res) => {
  try {
    setActiveApp(req, 'link');
    await Link.findOneAndUpdate(
      { _id: req.body.id, userId: req.session.userId },
      { title: req.body.title.trim(), url: req.body.url.trim(), description: (req.body.description || '').trim() }
    );
    res.redirect('/?app=link');
  } catch (err) {
    res.status(500).send('Error updating link');
  }
});

app.get('/links/delete/:id', requireAuth, async (req, res) => {
  try {
    setActiveApp(req, 'link');
    await Link.findOneAndDelete({ _id: req.params.id, userId: req.session.userId });
    res.redirect('/?app=link');
  } catch (err) {
    res.status(500).send('Error deleting link');
  }
});

app.get('/api/links', requireAuthApi, async (req, res) => {
  const q = (req.query.q || '').trim();
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  try {
    const filter = { userId: req.session.userId };
    if (q) {
      filter.$or = [
        { title: { $regex: q, $options: 'i' } },
        { url: { $regex: q, $options: 'i' } },
        { description: { $regex: q, $options: 'i' } }
      ];
    }
    const totalCount = await Link.countDocuments(filter);
    const totalPages = Math.max(1, Math.ceil(totalCount / limit));
    const links = await Link.find(filter).sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit);
    res.json({ links, page, totalPages, totalCount });
  } catch (err) {
    res.status(500).json({ error: 'Search failed' });
  }
});

// --- PASSWORD MANAGER ROUTES ---

app.post('/passwords/add', requireAuth, async (req, res) => {
  try {
    setActiveApp(req, 'pass');
    await new PasswordEntry({
      userId: req.session.userId,
      websiteLink: req.body.websiteLink.trim(),
      username: req.body.username.trim(),
      encryptedPassword: encryptPassword(req.body.password),
      description: (req.body.description || '').trim()
    }).save();
    res.redirect('/?app=pass');
  } catch (err) {
    res.status(500).send('Error saving password');
  }
});

app.get('/passwords/delete/:id', requireAuth, async (req, res) => {
  try {
    setActiveApp(req, 'pass');
    await PasswordEntry.findOneAndDelete({ _id: req.params.id, userId: req.session.userId });
    res.redirect('/?app=pass');
  } catch (err) {
    res.status(500).send('Error deleting entry');
  }
});

app.get('/api/passwords/copy/:id', requireAuthApi, async (req, res) => {
  try {
    const entry = await PasswordEntry.findOne({ _id: req.params.id, userId: req.session.userId });
    if (!entry) return res.status(404).json({ error: 'Not found' });
    res.json({ password: decryptPassword(entry.encryptedPassword) });
  } catch (err) {
    res.status(500).json({ error: 'Decryption failed' });
  }
});

app.get('/api/passwords', requireAuthApi, async (req, res) => {
  const q = (req.query.q || '').trim();
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  try {
    const filter = { userId: req.session.userId };
    if (q) {
      filter.$or = [
        { websiteLink: { $regex: q, $options: 'i' } },
        { username: { $regex: q, $options: 'i' } },
        { description: { $regex: q, $options: 'i' } }
      ];
    }
    const totalCount = await PasswordEntry.countDocuments(filter);
    const totalPages = Math.max(1, Math.ceil(totalCount / limit));
    const entries = await PasswordEntry.find(filter).select('-encryptedPassword').sort({ createdAt: -1 }).skip((page - 1) * limit).limit(limit);
    res.json({ entries, page, totalPages, totalCount });
  } catch (err) {
    res.status(500).json({ error: 'Search failed' });
  }
});

app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT}`));
