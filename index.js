// index.js — SurveyCash: grå landing + gul tema + auth-modal (login/signup)
require('dotenv').config();

const { createClient } = require('@supabase/supabase-js');

const supabaseAdmin = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

const supabasePublic = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');

const rateLimit = require('express-rate-limit');

// Baseline limiter (fx login/signup)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 min
  max: 20,                 // 20 requests pr. IP pr. 15 min
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many attempts. Please try again later.',
});

// Hårdere limiter kun for login (anti brute-force)
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10, // 10 login attempts pr IP pr 15 min
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many login attempts. Please try again later.',
});


const fs = require('fs');
const path = require('path');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const IS_PROD = process.env.NODE_ENV === 'production';


const fetch = (...args) =>
  import('node-fetch').then(({ default: fetch }) => fetch(...args));


function md5(s) {
  return crypto
    .createHash('md5')
    .update(String(s), 'utf8')
    .digest('hex');
}


const app = express();

app.set('trust proxy', 1);


app.use(express.json());


app.use(express.static(path.join(__dirname, 'public')));

const PORT = process.env.PORT || 6000;
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;

const CPX_APP_ID = process.env.CPX_APP_ID || '30422';
const CPX_APP_SECURE_HASH =
  process.env.CPX_APP_SECURITY_HASH?.trim() || process.env.CPX_APP_SECURE_HASH?.trim() || '';

const USERS_FILE = path.join(__dirname, 'users.json');
const BCRYPT_ROUNDS = 10;

const CPX_POSTBACK_FILE = path.join(__dirname, 'cpx_postbacks.json');

let cpxPostbacks = {};
try {
  cpxPostbacks = JSON.parse(fs.readFileSync(CPX_POSTBACK_FILE, 'utf8'));
} catch {
  cpxPostbacks = {};
}

function saveCpxPostbacks() {
  fs.writeFileSync(CPX_POSTBACK_FILE, JSON.stringify(cpxPostbacks, null, 2));
}


// (simpel valuta – vi viser nu kun tal + $ i UI)
const CURRENCY = process.env.CURRENCY || 'USD';


// ---------- User storage (simple fil-database) ----------
// Vi bruger ÉN sandhed: globalt "users" objekt (key = email) + saveUsers() til at skrive filen.

let users = {};
try {
  const raw = fs.readFileSync(USERS_FILE, 'utf8');
  users = JSON.parse(raw) || {};
} catch {
  users = {};
}

function saveUsers() {
  try {
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
  } catch (e) {
    console.error('Kunne ikke gemme users.json:', e.message);
  }
}

// Hjælper: sikrer at en user har alle felter vi forventer
function ensureUserFields(user) {
  let changed = false;

  if (typeof user.balanceCents !== 'number') {
    user.balanceCents = 0;
    changed = true;
  }
  if (typeof user.totalEarnedCents !== 'number') {
    user.totalEarnedCents = user.balanceCents || 0;
    changed = true;
  }
  if (typeof user.completedSurveys !== 'number') {
    user.completedSurveys = 0;
    changed = true;
  }
  if (typeof user.completedOffers !== 'number') {
    user.completedOffers = 0;
    changed = true;
  }

  // Sørg for at user har en stabil id vi kan sende til CPX
  // (vi bruger den senere som ext_user_id, så postbacks matcher)
  if (!user.id) {
    user.id = String(user.email || '').toLowerCase();
    changed = true;
  }

  return changed;
}

function getUserFromReq(req) {
  return req.user || null;
}



// -------- helpers ----------
const isLoggedIn = (req) => !!getUserFromReq(req);

// vi laver en separat reference til users.json kun til stats
const USERS_FILE_STATS = path.join(__dirname, 'users.json');

// cents -> USD string
function formatUsdFromCents(cents) {
  return ((typeof cents === 'number' ? cents : 0) / 100).toFixed(2);
}

// Cashout presets (som cards): $5, $10, $15, $25, $50, $100, $200
const CASHOUT_DEFAULT_CENTS = 500;
const CASHOUT_ALLOWED_CENTS = [500, 1000, 1500, 2500, 5000, 7500, 10000, 15000, 20000];
const CASHOUT_ALLOWED_SET = new Set(CASHOUT_ALLOWED_CENTS);



function isValidEmail(s) {
  const str = String(s || '').trim();
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(str);
}


function createSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}

async function createSession(userId) {
  const token = createSessionToken();
  const expiresAt = new Date(Date.now() + 1000 * 60 * 60 * 24 * 30); // 30 dage

  const { error } = await supabaseAdmin
    .from('sessions')
    .insert({
      token,
      user_id: userId,
      expires_at: expiresAt,
    });

  if (error) throw error;

  return { token, expiresAt };
}


async function getProfileByUserId(userId) {
  const { data, error } = await supabaseAdmin
    .from('profiles')
    .select('user_id, balance_cents, pending_cents')
    .eq('user_id', userId)
    .single();

  if (error) throw error;
  return data;
}


// kun brugt til statistik – uafhængig af anden user-logik
function loadUsersForStats() {
  try {
    if (!fs.existsSync(USERS_FILE_STATS)) return [];

    const raw = fs.readFileSync(USERS_FILE_STATS, 'utf8');
    if (!raw.trim()) return [];

    const data = JSON.parse(raw);

    if (Array.isArray(data)) return data;
    if (data && typeof data === 'object') return Object.values(data);
    return [];
  } catch (err) {
    console.error('Failed to read users for stats', err);
    return [];
  }
}

// Saml platform-statistik
function aggregatePlatformStats() {
  const users = loadUsersForStats();

  const stats = {
    totalUsers: users.length,
    totalEarnedCents: 0,
    totalCompletedSurveys: 0,
    topUser: null,
  };

  for (const u of users) {
    const earned =
      typeof u.totalEarnedCents === 'number'
        ? u.totalEarnedCents
        : (u.balanceCents || 0);

    stats.totalEarnedCents += earned;

    if (typeof u.completedSurveys === 'number') {
      stats.totalCompletedSurveys += u.completedSurveys;
    }

    if (!stats.topUser || earned > stats.topUser.earned) {
      stats.topUser = {
        name: u.username || (u.email ? u.email.split('@')[0] : 'User'),
        earned,
      };
    }
  }

  return stats;
}

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// --- Auth middleware: cookie -> Supabase profile -> req.user ---
async function loadUserFromCookie(req, res, next) {
  try {
    const token = req.cookies.session;

    if (!token) {
      req.user = null;
      return next();
    }

    const { data: session, error: sErr } = await supabaseAdmin
      .from('sessions')
      .select('user_id, expires_at')
      .eq('token', token)
      .maybeSingle();

    if (sErr || !session) {
      res.clearCookie('session');
      req.user = null;
      return next();
    }

    if (new Date(session.expires_at) < new Date()) {
      await supabaseAdmin.from('sessions').delete().eq('token', token);
      res.clearCookie('session');
      req.user = null;
      return next();
    }

    // ✅ Email skal være verificeret i Supabase Auth
    const { data: authUserData, error: authUserErr } =
      await supabaseAdmin.auth.admin.getUserById(session.user_id);

    if (
      authUserErr ||
      !authUserData?.user ||
      !authUserData.user.email_confirmed_at
    ) {
      await supabaseAdmin.from('sessions').delete().eq('token', token);
      res.clearCookie('session');
      req.user = null;
      return next();
    }

    const { data: profile, error: pErr } = await supabaseAdmin
      .from('profiles')
      .select('*')
      .eq('user_id', session.user_id)
      .maybeSingle();

    if (pErr || !profile) {
      res.clearCookie('session');
      req.user = null;
      return next();
    }

    req.user = {
      id: profile.user_id,
      email: profile.email,
      username: profile.username,
      createdAt: new Date(profile.created_at).getTime(),
      balanceCents: Number(profile.balance_cents || 0),
      totalEarnedCents: Number(profile.total_earned_cents || 0),
      completedSurveys: Number(profile.completed_surveys || 0),
      completedOffers: Number(profile.completed_offers || 0),
      usernameChangedAt: Number(profile.username_changed_at || 0),
      passwordChangedAt: Number(profile.password_changed_at || 0),
    };

    return next();
  } catch (e) {
    console.error('loadUserFromCookie error:', e);
    res.clearCookie('session');
    req.user = null;
    return next();
  }
}

app.use(loadUserFromCookie);


// Browser only. No Google script or request before explicit opt-in.
function surveyCashConsent(id) {
  const key = 'sc_statistics_v1';
  const panel = document.getElementById('sc-consent');
  const settings = document.getElementById('sc-settings');
  const decline = document.getElementById('sc-decline');
  const accept = document.getElementById('sc-accept');
  const titles = { '/': 'Home', '/surveys': 'Surveys', '/games': 'Games' };
  const path = location.pathname;
  const eligible = Object.hasOwn(titles, path) &&
    location.origin === 'https://surveycash.website' && window.top === window;
  let started = false;
  let storageBlocked = false;
  function read() {
    if (storageBlocked) return 'no';
    try {
      const record = JSON.parse(localStorage.getItem(key));
      if (record && record.until > Date.now() &&
          ['yes', 'no'].includes(record.choice)) return record.choice;
    } catch {}
    return null;
  }
  function stop() {
    window['ga-disable-' + id] = true;
    for (const name of ['_ga', '_ga_' + id.slice(2)]) {
      try { document.cookie = name + '=; Path=/; Max-Age=0; Secure; SameSite=Lax'; } catch {}
    }
    if (started && !storageBlocked) location.reload();
  }
  function start() {
    if (!eligible || started || read() !== 'yes') return;
    started = true;
    window['ga-disable-' + id] = false;
    window.dataLayer = window.dataLayer || [];
    function gtag() { window.dataLayer.push(arguments); }
    gtag('consent', 'default', {
      analytics_storage: 'granted', ad_storage: 'denied',
      ad_user_data: 'denied', ad_personalization: 'denied'
    });
    gtag('js', new Date());
    const page = {
      page_location: location.origin + path,
      page_title: 'SurveyCash | ' + titles[path],
      page_referrer: ''
    };
    gtag('set', page);
    gtag('config', id, {
      ...page, send_page_view: false, cookie_domain: 'none',
      cookie_expires: 15552000, cookie_update: false,
      allow_google_signals: false, allow_ad_personalization_signals: false
    });
    gtag('event', 'page_view', { ...page, send_to: id });
    const script = document.createElement('script');
    script.async = true;
    script.referrerPolicy = 'no-referrer';
    script.src = 'https://www.googletagmanager.com/gtag/js?id=' + id;
    document.head.appendChild(script);
  }
  function choose(choice) {
    try {
      localStorage.setItem(key, JSON.stringify({
        choice, at: Date.now(), until: Date.now() + 15552000000
      }));
      storageBlocked = false;
      settings.textContent = 'Cookie settings';
    } catch {
      try { localStorage.removeItem(key); } catch {}
      storageBlocked = true;
      choice = 'no';
      settings.textContent = 'Cookie settings · Could not save preference. Analytics is off.';
    }
    panel.hidden = true;
    settings.focus({ preventScroll: true });
    if (choice === 'yes') start();
    else stop();
  }
  settings.onclick = () => { panel.hidden = false; decline.focus(); };
  decline.onclick = () => choose('no');
  accept.onclick = () => choose('yes');
  function sync() {
    const choice = read();
    panel.hidden = !!choice || !eligible;
    if (choice === 'yes') start();
    else if (started || choice === 'no') stop();
  }
  window.addEventListener('storage', e => {
    if (!e.key || e.key === key) sync();
  });
  window.addEventListener('pageshow', e => { if (e.persisted) sync(); });
  sync();
}

function analyticsControls() {
  const id = (process.env.GA4_MEASUREMENT_ID || '').trim();
  if (!/^G-[A-Z0-9]{10}$/.test(id)) return '';
  return `
    <style>
      #sc-settings { display:block; margin:12px auto; padding:10px; background:none;
        border:0; color:#fbbf24; text-decoration:underline; font:inherit; font-size:14px; cursor:pointer }
      #sc-consent[hidden] { display:none!important }
      #sc-consent { position:fixed; bottom:calc(16px + env(safe-area-inset-bottom)); left:16px;
        z-index:10000; box-sizing:border-box; width:min(418px,100% - 32px); padding:20px;
        max-height:80vh; overflow:auto; background:#182338; color:#fff; text-align:left;
        border:1px solid #39475f; border-radius:16px; box-shadow:0 12px 40px #0005;
        font:16px/1.45 system-ui,sans-serif }
      #sc-consent p { font:14px/1.55 system-ui,sans-serif; margin:8px 0 16px; color:#d5deeb }
      #sc-consent a { color:#fbbf24; text-decoration:underline }
      #sc-consent div { display:flex; gap:10px }
      #sc-consent button { flex:1; padding:12px 6px; background:#fbbf24; color:#111827;
        border:0; border-radius:10px; font:bold 14px/1.5 system-ui,sans-serif; cursor:pointer }
      #sc-consent button:hover { background:#fcd34d }
      #sc-consent button:focus-visible, #sc-settings:focus-visible { outline:2px solid white; outline-offset:3px }
    </style>
    <button id="sc-settings" type="button" aria-controls="sc-consent">Cookie settings</button>
    <aside id="sc-consent" aria-labelledby="sc-cookie-title" hidden>
      <strong id="sc-cookie-title">Help improve SurveyCash</strong>
      <p>We use essential cookies to keep you signed in. May we also use Google Analytics cookies to see which pages people visit and how often they return? You can change your choice in Cookie settings. <a href="/privacy#cookies" target="_blank" rel="noopener noreferrer">Privacy policy</a></p>
      <div><button id="sc-decline" type="button">Decline</button><button id="sc-accept" type="button">Accept</button></div>
    </aside>
    <script>(${surveyCashConsent.toString()})('${id}');</script>`;
}

function layout({ title, active, bodyHtml, loggedIn }) {
  const tab = (path, label) => {
    const isActive = active === path;
    return `<a href="${path}" class="nav-item ${isActive ? 'active' : ''}">${label}</a>`;
  };

  // loggedIn er nu enten null eller user-objekt
  const user = loggedIn || null;

  // Navn der vises i chippen (username først, ellers email-del før @)
  const displayName =
    user && user.username && user.username.trim()
      ? user.username.trim()
      : user && user.email
        ? String(user.email).split('@')[0]
        : '';

  // Avatar-initial: ALTID første tegn i displayName (username),
  // fallback til første tegn i email hvis displayName er tom
  const userInitial =
    displayName && displayName.trim().length > 0
      ? displayName.trim().charAt(0).toUpperCase()
      : (user && user.email
          ? String(user.email).trim().charAt(0).toUpperCase()
          : '');

  // balance (cents -> "0.00")
  const balanceCents =
    user && typeof user.balanceCents === 'number' ? user.balanceCents : 0;
  const balanceAmountText = (balanceCents / 100).toFixed(2);

  const clientScript = `
<script>
(function () {
  var backdrop = document.getElementById('auth-backdrop');
  var modeInput = document.getElementById('auth-mode');
  var titleEl = document.getElementById('auth-title');
  var submitLabel = document.getElementById('auth-submit-label');
  var form = document.getElementById('auth-form');
  var switchText = document.getElementById('auth-switch-text');
  var switchLink = document.getElementById('auth-switch-link');
  var errorBox = document.getElementById('auth-error');
  var emailInput = form ? form.querySelector('input[name="email"]') : null;
  var passInput  = form ? form.querySelector('input[name="password"]') : null;
  var usernameField = document.getElementById('field-username');
  var ageCheck = document.getElementById('ageConfirm');

  if (!backdrop) return;

  var infoPop = document.getElementById('auth-info-pop');

  function clearInfo() {
    if (!infoPop) return;
    infoPop.style.display = 'none';
    infoPop.innerHTML = '';
  }

  function showInfoPopup(title, text) {
    if (!infoPop) return;
    infoPop.innerHTML =
      '<div class="auth-info-title">' + title + '</div>' +
      '<div class="auth-info-text">' + text + '</div>' +
      '<div class="auth-info-actions">' +
        '<button type="button" class="auth-info-btn" onclick="window.location.reload()">Refresh</button>' +
        '<button type="button" class="auth-info-btn primary" onclick="closeAuth()">OK</button>' +
      '</div>';
    infoPop.style.display = 'block';
  }

  function clearError() {
    if (errorBox) {
      errorBox.style.display = 'none';
      errorBox.textContent = '';
    }
    clearInfo();
  }

  function resetAgeGate() {
    if (!ageCheck || !submitLabel) return;
    ageCheck.checked = false;
    submitLabel.disabled = true;
    submitLabel.style.opacity = 0.5;
    submitLabel.style.cursor = 'not-allowed';
  }

  function setMode(mode) {
    modeInput.value = mode;
    clearError();
    if (mode === 'login') {
      titleEl.textContent = 'Log in';
      submitLabel.textContent = 'Log in';
      form.action = '/login';
      switchText.textContent = "Don't have an account?";
      switchLink.textContent = ' Sign up';
      if (usernameField) usernameField.style.display = 'none';
    } else {
      titleEl.textContent = 'Sign up';
      submitLabel.textContent = 'Sign up with email';
      form.action = '/signup';
      switchText.textContent = 'Already have an account?';
      switchLink.textContent = ' Log in';
      if (usernameField) usernameField.style.display = 'block';
    }
    // hver gang vi skifter mode, reset 18+ checkbox
    resetAgeGate();
  }

  function openAuth(mode) {
    if (!mode) mode = 'login';
    setMode(mode);
    backdrop.classList.add('open');
  }

  function closeAuth() {
    backdrop.classList.remove('open');
    clearError();
  }

  window.openAuth = openAuth;
  window.closeAuth = closeAuth;

var forgotBackdrop = document.getElementById('forgot-backdrop');
var forgotOpen = document.getElementById('forgotPasswordOpen');
var forgotClose = document.getElementById('forgot-close');
var forgotForm = document.getElementById('forgot-form');
var forgotEmail = document.getElementById('forgot-email');
var forgotSubmit = document.getElementById('forgot-submit');
var forgotMessage = document.getElementById('forgot-message');

function setForgotMessage(text, isError) {
  forgotMessage.textContent = text || '';
  forgotMessage.style.color = isError ? '#fca5a5' : '#86efac';
}

function openForgotPassword() {
  forgotBackdrop.hidden = false;
  setForgotMessage('', false);
  setTimeout(function () {
    if (forgotEmail) forgotEmail.focus();
  }, 20);
}

function closeForgotPassword() {
  forgotBackdrop.hidden = true;
  if (forgotForm) forgotForm.reset();
  setForgotMessage('', false);
  if (forgotSubmit) forgotSubmit.disabled = false;
}

if (forgotOpen) {
  forgotOpen.addEventListener('click', function (e) {
    e.preventDefault();
    openForgotPassword();
  });
}

if (forgotClose) {
  forgotClose.addEventListener('click', function () {
    closeForgotPassword();
  });
}

if (forgotBackdrop) {
  forgotBackdrop.addEventListener('click', function (e) {
    if (e.target === forgotBackdrop) closeForgotPassword();
  });
}

if (forgotForm) {
  forgotForm.addEventListener('submit', async function (e) {
    e.preventDefault();

    var email = (forgotEmail.value || '').trim();
    if (!email) {
      setForgotMessage('Enter your email.', true);
      return;
    }

    forgotSubmit.disabled = true;
    setForgotMessage('Sending reset link...', false);

    try {
      var res = await fetch('/auth/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email })
      });

      var data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || 'Something went wrong.');
      }

      setForgotMessage('If the account exists, a reset link has been sent to your email.', false);
    } catch (err) {
      setForgotMessage(err.message || 'Could not send reset email.', true);
    } finally {
      forgotSubmit.disabled = false;
    }
  });
}
 
// ✅ resend verify email + cooldown
var resendBtn = null;
var resendHint = null;
var resendSecsEl = null;

var resendCooldown = 0;
var resendTimer = null;

// ✅ VERIFY OVERLAY FUNCTIONS
function openVerify() {
  var vb = document.getElementById('verify-backdrop');
  if (vb) vb.classList.add('open');

  // ✅ find elements hver gang overlay åbnes
  resendBtn = document.getElementById('verify-resend-btn');
  resendHint = document.getElementById('verify-resend-hint');
  resendSecsEl = document.getElementById('verify-resend-secs');

// ✅ start cooldown med det samme (anti spam)
startResendCooldown(60);

// ✅ tjek automatisk om email er verified
startVerifyPolling();
}

function closeVerify() {
  var vb = document.getElementById('verify-backdrop');
  if (vb) vb.classList.remove('open');
}

window.openVerify = openVerify;
window.closeVerify = closeVerify;


var verifyPollTimer = null;

function startVerifyPolling() {
  if (verifyPollTimer) {
    clearInterval(verifyPollTimer);
    verifyPollTimer = null;
  }

  verifyPollTimer = setInterval(async function () {
    try {
      var r = await fetch('/auth/check-verified', {
        credentials: 'same-origin'
      });

      var j = await r.json();

      if (j && j.verified) {
        clearInterval(verifyPollTimer);
        verifyPollTimer = null;
        window.location.reload();
      }
    } catch (e) {}
  }, 5000);
}

function startResendCooldown(seconds) {
  resendCooldown = seconds || 60;
  if (!resendBtn) return;

  // ✅ stop gammel timer så den ikke kører dobbelt
  if (resendTimer) {
    clearInterval(resendTimer);
    resendTimer = null;
  }

  resendBtn.disabled = true;
  if (resendHint) resendHint.style.display = 'block';

  function tick() {
    if (!resendBtn) return;
    if (resendSecsEl) resendSecsEl.textContent = String(resendCooldown);

    if (resendCooldown <= 0) {
      resendBtn.disabled = false;
      resendBtn.textContent = 'Resend email';
      if (resendHint) resendHint.style.display = 'none';
      clearInterval(resendTimer);
      resendTimer = null;
      return;
    }

    resendBtn.textContent = 'Resend in ' + resendCooldown + 's';
    resendCooldown--;
  }

  tick();
  resendTimer = setInterval(tick, 1000);
}

window.resendVerifyEmail = async function () {
  if (!resendBtn || resendBtn.disabled) return;

  resendBtn.disabled = true;
  resendBtn.textContent = 'Sending...';

  try {
    const r = await fetch('/auth/resend-verify', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  credentials: 'same-origin',
  body: JSON.stringify({}),
});

    const j = await r.json().catch(() => null);

    if (!r.ok || !j?.ok) {
      resendBtn.disabled = false;
      resendBtn.textContent = 'Resend email';
      alert('Could not resend email. Please try again later.');
      return;
    }

    // ✅ start cooldown 60 sek
    startResendCooldown(60);
  } catch (e) {
    resendBtn.disabled = false;
    resendBtn.textContent = 'Resend email';
    alert('Network error. Please try again.');
  }
};


  // VI LUKKER IKKE LÆNGERE MODAL VED KLIK UDENFOR
  // backdrop.addEventListener('click', function (e) {
  //   if (e.target === backdrop) closeAuth();
  // });

 var authClose = document.getElementById('auth-close');

if (authClose) {
  authClose.addEventListener('click', function () {
    closeAuth();
  });
}

  switchLink?.addEventListener('click', function (e) {
    e.preventDefault();
    var newMode = modeInput.value === 'login' ? 'signup' : 'login';
    setMode(newMode);
  });

  // skjul fejl når man begynder at skrive
  [emailInput, passInput].forEach(function (inp) {
    if (!inp) return;
    inp.addEventListener('input', clearError);
  });

  // 18+ checkbox styrer om knappen er aktiv
  if (ageCheck && submitLabel) {
    function updateAgeState() {
      if (ageCheck.checked) {
        submitLabel.disabled = false;
        submitLabel.style.opacity = 1;
        submitLabel.style.cursor = 'pointer';
      } else {
        submitLabel.disabled = true;
        submitLabel.style.opacity = 0.5;
        submitLabel.style.cursor = 'not-allowed';
      }
    }
    ageCheck.addEventListener('change', updateAgeState);
    updateAgeState();
  }

// --- vis auth fejl fra querystring ---
var params = new URLSearchParams(window.location.search);
var err = params.get('authError');
var modeFromUrl = params.get('mode') || 'login';

if (err) {
  // reset visning
  clearError();

  // ✅ CHECKEMAIL: kun verify overlay (ingen auth modal bagved)
  if (err === 'checkemail') {
    openVerify();

    // fjern fejl-parametre fra URL så den ikke kommer igen ved refresh
    window.history.replaceState(
      null,
      '',
      window.location.pathname + window.location.hash
    );
    return;
  }

  // ✅ Alle andre errors: åbn auth modal og vis rød boks
  setMode(modeFromUrl);
  openAuth(modeFromUrl);

  if (errorBox) {
    if (err === 'nouser') {
      errorBox.textContent = "This account doesn't exist.";
    } else if (err === 'badpass') {
      errorBox.textContent = "Wrong password.";
    } else if (err === 'exists') {
      errorBox.textContent = "This e-mail is already in use.";
    } else if (err === 'username_taken') {
      errorBox.textContent = "Name already in use.";
    } else if (err === 'notconfirmed') {
      errorBox.textContent = "Please confirm your e-mail before logging in.";
    } else if (err === 'invalid') {
      errorBox.textContent = "Please enter a valid e-mail, password and username.";
    } else {
      errorBox.textContent = "Something went wrong. Please try again.";
    }

    errorBox.style.display = 'block';
  }

  // fjern fejl-parametre fra URL så de ikke kommer igen ved refresh
  window.history.replaceState(
    null,
    '',
    window.location.pathname + window.location.hash
  );
}

   // default-mode: login (username skjult)
  if (usernameField && modeInput.value === 'login') {
    usernameField.style.display = 'none';
  }

  // --- Sync login/logout mellem faner ---
  window.addEventListener('storage', function (e) {
    if (e.key === 'surveycash:login' || e.key === 'surveycash:logout') {
      window.location.reload();
    }
  });

})();



    var notifWrap = document.getElementById('notifWrap');
  var notifBtn = document.getElementById('notifBtn');
  var notifDot = document.getElementById('notifDot');
  var notifPanel = document.getElementById('notifPanel');
  var notifList = document.getElementById('notifList');
  var notifMarkRead = document.getElementById('notifMarkRead');

  var notifications = [];

  function escapeNotifHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function formatNotifDate(value) {
    try {
      var d = new Date(value);
      return d.toLocaleString();
    } catch (e) {
      return '';
    }
  }

  function hasUnreadNotifications(list) {
    return Array.isArray(list) && list.some(function (n) { return !n.is_read; });
  }

  function renderNotifications(list) {
    if (!notifList) return;

    if (!Array.isArray(list) || list.length === 0) {
      notifList.innerHTML = '<div class="notif-empty">No notifications yet.</div>';
      return;
    }

    notifList.innerHTML = list.map(function (item) {
      var unreadClass = item.is_read ? '' : ' unread';
      return '' +
        '<div class="notif-item' + unreadClass + '">' +
          '<div class="notif-item-top">' +
            '<div class="notif-item-title">' + escapeNotifHtml(item.title) + '</div>' +
            '<button class="notif-remove" type="button" data-id="' + Number(item.id) + '">Remove</button>' +
          '</div>' +
          '<div class="notif-item-date">' + escapeNotifHtml(formatNotifDate(item.created_at)) + '</div>' +
          '<div class="notif-item-body">' + escapeNotifHtml(item.body) + '</div>' +
        '</div>';
    }).join('');

    var removeBtns = notifList.querySelectorAll('.notif-remove');
    removeBtns.forEach(function (btn) {
      btn.addEventListener('click', async function (e) {
        e.stopPropagation();
        var id = Number(btn.getAttribute('data-id') || 0);
        if (!id) return;
        await removeNotification(id);
      });
    });
  }

  function updateNotifBell(list) {
    if (!notifBtn || !notifDot) return;
    var unread = hasUnreadNotifications(list);
    notifBtn.classList.toggle('has-unread', unread);
    notifDot.hidden = !unread;
  }

  async function loadNotifications() {
    try {
      if (!notifBtn) return;

      var r = await fetch('/api/notifications', {
        credentials: 'same-origin'
      });

      var data = await r.json();
      notifications = Array.isArray(data) ? data : [];
      renderNotifications(notifications);
      updateNotifBell(notifications);
    } catch (err) {
      console.error('loadNotifications error:', err);
    }
  }

  async function markNotificationsRead() {
    try {
      if (!hasUnreadNotifications(notifications)) return;

      await fetch('/api/notifications/read', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin'
      });

      notifications = notifications.map(function (item) {
        return Object.assign({}, item, { is_read: true });
      });

      renderNotifications(notifications);
      updateNotifBell(notifications);
    } catch (err) {
      console.error('markNotificationsRead error:', err);
    }
  }

  async function removeNotification(id) {
    try {
      var r = await fetch('/api/notifications/remove', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ id: id })
      });

      var j = await r.json();
      if (!j || !j.ok) return;

      notifications = notifications.filter(function (item) {
        return Number(item.id) !== Number(id);
      });

      renderNotifications(notifications);
      updateNotifBell(notifications);
    } catch (err) {
      console.error('removeNotification error:', err);
    }
  }

  function openNotifPanel() {
    if (!notifPanel) return;
    notifPanel.hidden = false;
    markNotificationsRead();
  }

  function closeNotifPanel() {
    if (!notifPanel) return;
    notifPanel.hidden = true;
  }

  if (notifBtn && notifPanel && notifWrap) {
    notifBtn.addEventListener('click', function (e) {
      e.stopPropagation();

      if (notifPanel.hidden) {
        openNotifPanel();
      } else {
        closeNotifPanel();
      }
    });

    if (notifMarkRead) {
      notifMarkRead.addEventListener('click', function (e) {
        e.stopPropagation();
        markNotificationsRead();
      });
    }

    document.addEventListener('click', function (e) {
      if (!notifWrap.contains(e.target)) {
        closeNotifPanel();
      }
    });

    loadNotifications();
    setInterval(loadNotifications, 15000);
  }



// SURVEYCASH - LIVE BALANCE + REWARD ANIMATION
(function () {
  var amount = document.getElementById('liveBalanceAmount');
  var bell = document.getElementById('notifBtn');
  if (!amount) return;

  var currentCents = Math.round(Number(amount.textContent || 0) * 100);
  var initialized = false;
  var busy = false;

  var style = document.createElement('style');
  style.textContent = \`
    @keyframes scBellRing {
      0%,100% { transform: rotate(0); }
      15%,45% { transform: rotate(18deg); }
      30%,60% { transform: rotate(-18deg); }
    }
    @keyframes scBalanceGlow {
      0% { color: #fff; transform: scale(1); }
      45% { color: #22c55e; transform: scale(1.22); }
      100% { color: #fff; transform: scale(1); }
    }
    .sc-bell-ring svg {
      animation: scBellRing .8s ease-in-out;
      transform-origin: 50% 20%;
    }
    .sc-balance-up {
      animation: scBalanceGlow 1.2s ease;
    }
    .sc-reward-toast {
      position: fixed;
      top: 85px;
      right: 22px;
      z-index: 99999;
      padding: 16px 22px;
      border-radius: 14px;
      background: #172b24;
      border: 1px solid #22c55e;
      color: #86efac;
      font-weight: 800;
      box-shadow: 0 15px 40px rgba(0,0,0,.35);
      transition: opacity .4s, transform .4s;
    }
  \`;
  document.head.appendChild(style);

  function animateBalance(from, to) {
    var start = performance.now();
    var duration = 1100;

    amount.classList.remove('sc-balance-up');
    void amount.offsetWidth;
    amount.classList.add('sc-balance-up');

    function frame(now) {
      var progress = Math.min((now - start) / duration, 1);
      var eased = 1 - Math.pow(1 - progress, 3);
      var value = Math.round(from + (to - from) * eased);
      amount.textContent = (value / 100).toFixed(2);
      if (progress < 1) requestAnimationFrame(frame);
    }

    requestAnimationFrame(frame);
  }

  function rewardAnimation(increase) {
    if (bell) {
      bell.classList.remove('sc-bell-ring');
      void bell.offsetWidth;
      bell.classList.add('sc-bell-ring');
    }

    var toast = document.createElement('div');
    toast.className = 'sc-reward-toast';
    toast.textContent = '+$' + (increase / 100).toFixed(2) + ' added to your balance';
    document.body.appendChild(toast);

    setTimeout(function () {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(-12px)';
      setTimeout(function () { toast.remove(); }, 450);
    }, 3500);
  }

  async function refreshBalance() {
    if (busy || document.hidden || !document.hasFocus()) return;
    busy = true;

    try {
      var response = await fetch('/api/live-balance', {
        credentials: 'same-origin',
        cache: 'no-store'
      });

      if (!response.ok) return;

      var data = await response.json();
      var next = Number(data.balanceCents);

      if (!Number.isSafeInteger(next)) return;

      if (!initialized) {
        currentCents = next;
        amount.textContent = (next / 100).toFixed(2);
        initialized = true;
        return;
      }

      if (document.hidden || !document.hasFocus()) return;

      if (next !== currentCents) {
        var previous = currentCents;
        currentCents = next;
        animateBalance(previous, next);
        if (next > previous) rewardAnimation(next - previous);
      }
    } catch (error) {
      console.error('Balance refresh failed:', error);
    } finally {
      busy = false;
    }
  }

  refreshBalance();
  setInterval(refreshBalance, 5000);

  window.addEventListener('focus', refreshBalance);

  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) refreshBalance();
  });
})();



// --- profil-menu til avatar i header ---
window.toggleProfileMenu = function () {
  var menu = document.getElementById('profile-menu');
  if (!menu) return;
  menu.style.display = (menu.style.display === 'block') ? 'none' : 'block';
};

document.addEventListener('click', function (e) {
  var menu = document.getElementById('profile-menu');
  if (!menu) return;
  if (!e.target.closest('.profile-wrap')) {
    menu.style.display = 'none';
  }
});
</script>`;

  return `<!doctype html>
<html lang="en">

<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>

<link rel="stylesheet"
      href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">

<title>${title}</title>
<meta name="description" content="Get paid for testing games, apps and answering surveys. Earn rewards quickly by completing tasks and surveys on SurveyCash.">
<meta name="robots" content="index, follow">

<!-- TrustBox script -->
<script
  type="text/javascript"
  src="//widget.trustpilot.com/bootstrap/v5/tp.widget.bootstrap.min.js"
  async>
</script>
<!-- End TrustBox script -->

<style>
  :root { color-scheme: dark; }
  * {
    box-sizing: border-box;
    -webkit-user-select: none;
    -ms-user-select: none;
    user-select: none;       /* ALT tekst kan ikke markeres som standard */
  }

body {
  margin: 0;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  background: #111827;
  color: #e5e7eb;
}

  /* Header */
  header {
    position: sticky;
    top: 0;
    background: #151c2e; /* lidt lysere end baggrund */
    border-bottom: 1px solid #1f2937;
    padding: 12px 20px;
    z-index: 20;
    display: flex;
    align-items: center;
    gap: 16px;
  }

  .logo {
    font-size: 26px;
    font-weight: 900;
    color: #fff;
    letter-spacing: .2px;
    margin-right: 8px;
  }
  .logo .accent { color: #fbbf24; }

  nav { display:flex; gap:16px; flex:1; justify-content:center; }

  .nav-item {
    color:#d1d5db;
    text-decoration:none;
    font-weight:600;
    padding:8px 14px;
    border-radius:10px;
    transition:background .15s, color .15s;
  }
  .nav-item:hover{ background:#1f2937; color:#fff; }
  .nav-item.active{ background:#fbbf24; color:#111827; }

  .auth { margin-left:auto; display:flex; gap:10px; }

  .btn {
    display:inline-flex;
    align-items:center;
    justify-content:center;
    padding:8px 16px;
    border-radius:999px;
    text-decoration:none;
    font-weight:600;
    font-size:14px;
    cursor:pointer;
    border:1px solid #374151;
    background:transparent;
    color:#e5e7eb;
    transition:background .15s, border-color .15s, color .15s;
  }
  .btn:hover {
    background:#1f2937;
    border-color:#4b5563;
  }

  .btn-signup {
    background:#fbbf24;
    border-color:#d97706;
    color:#111827;
  }
  .btn-signup:hover {
    background:#f59e0b;
    border-color:#d97706;
    color:#111827;
  }

  .btn-logout {
    text-decoration:none;
  }

  .profile-wrap {
    position: relative;
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .balance-pill {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 8px 16px;
    border-radius: 6px;
    background: linear-gradient(
      to bottom,
      rgba(251, 191, 36, 0.15) 0%,
      rgba(251, 191, 36, 0.05) 100%
    );
    border: none; /* ingen outline */
    height: 38px;
  }

  .balance-symbol {
    color: #fbbf24;
    font-weight: 900;
    font-size: 20px;
    margin-top: -1px;
  }

  .balance-amount {
    color: #ffffff;
    font-weight: 700;
    font-size: 15px; /* lidt mindre end før */
  }

  /* Profil-chip — fade ligesom balance pill */
  .profile-chip {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 14px;
    border-radius: 12px;
    background: linear-gradient(
      to bottom,
      rgba(251, 191, 36, 0.15) 0%,
      rgba(251, 191, 36, 0.05) 100%
    );
    border: none;
    box-shadow: 0 4px 14px rgba(0,0,0,0.25);
    cursor: pointer;
    user-select: none;
    transition: background 0.15s ease, box-shadow 0.15s ease, transform 0.1s ease;
  }

  .profile-chip:hover {
    background: #25314e;
    transform: translateY(-1px);
    box-shadow: 0 8px 20px rgba(0,0,0,0.35);
  }

  /* Avatar — ren gul cirkel */
  .profile-avatar {
    width: 32px;
    height: 32px;
    border-radius: 50%;
    background: #fbbf24;
    display: flex;
    align-items: center;
    justify-content: center;
    user-select: none;
    cursor: pointer;
    box-shadow: none;
  }

  .profile-avatar span {
    font-weight: 800;
    font-size: 17px;
    color: #ffffff;
  }

  /* Username */
  .profile-name {
    font-size: 14px;
    font-weight: 600;
    color: #e5e7eb;
    user-select: none;
    cursor: pointer;
    white-space: nowrap;
    max-width: 180px;
    overflow: hidden;
    text-overflow: ellipsis;
  }


.notif-wrap{
  position:relative;
}

.notif-bell{
  position:relative;
  border:none;
  background:transparent;
  display:flex;
  align-items:center;
  justify-content:center;
  cursor:pointer;
  padding:0;
  width:42px;
  height:42px;
  transform:translateY(3px);
}

.notif-bell svg{
  width:32px;
  height:32px;
  fill:#9ca3af;
  opacity:.95;
  transition:fill .15s ease;
}

.notif-bell:hover svg{
  fill:#d5d9e6;
}

/* unread = samme design, bare gul klokke */
.notif-bell.has-unread svg{
  fill:#fbbf24;
}

.notif-bell.has-unread:hover svg{
  fill:#f59e0b;
}

/* rød dot */
.notif-dot{
  position:absolute;
  top:7px;
  right:4px;
  width:9px;
  height:9px;
  border-radius:999px;
  background:#ef4444;
  box-shadow:0 0 0 2px #151c2e;
}

.notif-panel{
  position:absolute;
  top:48px;
  right:0;
  width:370px;
  max-height:430px;
  overflow:hidden;
  border-radius:16px;
  border:1px solid rgba(255,255,255,.08);
  background:#151c2e;
  box-shadow:0 24px 60px rgba(0,0,0,.45);
  z-index:300;
}

.notif-panel-head{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:12px;
  padding:14px 14px 12px;
  border-bottom:1px solid rgba(255,255,255,.06);
}

.notif-panel-title{
  font-size:20px;
  font-weight:800;
  color:#fff;
}

.notif-mark-read{
  border:0;
  background:transparent;
  color:#fbbf24;
  font-size:14px;
  font-weight:800;
  cursor:pointer;
}

.notif-mark-read:hover{
  color:#f59e0b;
}

.notif-list{
  max-height:360px;
  overflow:auto;
  padding:12px;
}

.notif-item{
  position:relative;
  border-radius:14px;
  background:rgba(255,255,255,.03);
  border:1px solid rgba(255,255,255,.05);
  padding:14px 14px 14px;
  margin-bottom:12px;
}

.notif-item:last-child{
  margin-bottom:0;
}

.notif-item.unread{
  border-color:rgba(239,68,68,.28);
  box-shadow:inset 0 0 0 1px rgba(239,68,68,.08);
}

.notif-item-top{
  display:flex;
  align-items:flex-start;
  justify-content:space-between;
  gap:12px;
  margin-bottom:6px;
}

.notif-item-title{
  font-size:14px;
  font-weight:800;
  color:#fff;
}

.notif-remove{
  border:0;
  background:transparent;
  color:#94a3b8;
  font-size:13px;
  font-weight:700;
  cursor:pointer;
  padding:0;
  line-height:1;
}

.notif-remove:hover{
  color:#ef4444;
}

.notif-item-date{
  font-size:12px;
  color:#94a3b8;
  margin-bottom:8px;
}

.notif-item-body{
  font-size:14px;
  line-height:1.5;
  color:#dbe4f0;
}

.notif-empty{
  color:#94a3b8;
  font-size:14px;
  padding:10px 4px;
}

  .profile-menu {
    position: absolute;
    right: 0;
    top: 46px;
    background: #1a1f2b;
    border: 1px solid #2a3240;
    border-radius: 10px;
    padding: 4px 0; /* mindre */
    min-width: 120px; /* mindre */
    display: none;
    z-index: 40;
  }
  .profile-menu a {
    display:block;
    padding:7px 12px;
    text-decoration:none;
    color:#e5e7eb;
    font-size:13px;
  }
  .profile-menu a:hover {
    background:#111827;
  }


@media (max-width:760px){

  header{
    padding:8px 10px;
    gap:8px;
    flex-wrap:wrap;
    align-items:center;
  }

  .logo{
    font-size:18px;
    margin-right:0;
    order:1;
  }

  .auth{
    margin-left:auto;
    order:2;
    display:flex;
    align-items:center;
    gap:8px;
  }

  nav{
    display:flex !important;
    justify-content:center;
    gap:10px;
    width:100%;
    flex:0 0 100%;
    order:3;
    margin-top:4px;
  }

  .nav-item{
    font-size:13px;
    padding:6px 10px;
  }

  .profile-name{
    display:none;
  }

  .balance-pill{
    padding:6px 10px;
    height:34px;
  }

  .balance-symbol{
    font-size:17px;
  }

  .balance-amount{
    font-size:13px;
  }

  .notif-bell{
    width:34px;
    height:34px;
    transform:none;
  }

  .notif-bell svg{
    width:24px;
    height:24px;
  }

  .notif-panel{
    position:fixed !important;
    top:150px !important;
    left:10px !important;
    right:10px !important;
    width:auto !important;
    max-width:none !important;
    max-height:360px !important;
    border-radius:18px !important;
    z-index:99999 !important;
  }

  .notif-panel-head{
    padding:12px 12px 10px;
  }

  .notif-panel-title{
    font-size:18px;
  }

  .notif-mark-read{
    font-size:13px;
    white-space:nowrap;
  }

  .notif-list{
    max-height:280px;
    padding:10px;
  }

  .profile-chip{
    padding:4px 8px;
    gap:6px;
  }

  .profile-avatar{
    width:28px;
    height:28px;
  }

  .profile-avatar span{
    font-size:15px;
  }
}


  main { max-width: 1100px; margin: 0 auto; padding: 40px 20px 60px; }

  .btn-ghost{
    display:inline-block;
    padding:10px 16px;
    border-radius:10px;
    border:1px solid #374151;
    text-decoration:none;
    color:#e5e7eb;
  }
  .btn-ghost:hover{ background:#111827; }

  pre{
    background:#020617;
    padding:12px;
    border-radius:10px;
    overflow:auto;
  }

/* Landing hero */
.hero-wrap{
  max-width:900px;
  margin:45px auto 0;
  text-align:center;
}

.hero-title{
  font-size:44px;
  font-weight:900;
  line-height:1.15;
  margin-bottom:10px;
}
.hero-title .green{ color:#fbbf24; }

.hero-sub{
  color:#cbd5e1;
  margin-bottom:18px;
  font-size:15px;
}

.hero-cta{
  display:flex;
  justify-content:center;
  gap:10px;
}

.hero-cta .btn{
  padding:10px 26px;
  border-radius:18px;
}


/* ===== Landing: How it works + Trustpilot (DARK BLUE / NO SHADOW / NO OUTLINE) ===== */
:root{
  /* ✅ mørkeblå cards (ikke grå) - kun lidt mørkere end baggrund */
  --bg-card: rgba(8, 12, 22, .55);
  --bg-card-hover: rgba(8, 12, 22, .68);

  /* ❌ ingen kant */
  --card-border: transparent;

  /* ❌ ingen shadow */
  --card-shadow: none;
}

/* ===== Landing: How it works ===== */
.hiw-wrap{
  margin-top: 78px;
  max-width: 1050px;
  margin-left: auto;
  margin-right: auto;
  text-align: center;
  padding: 0 10px;
}

.hiw-title{
  margin: 0 0 18px;
  font-size: 32px;
  font-weight: 900;
  color: #ffffff;
  letter-spacing: .2px;
}

.hiw-grid{
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 16px;
  margin-top: 14px;
}

/* ✅ Cards: ingen outline / ingen hover outline */
.hiw-card{
  text-align:left;
  padding: 18px 18px 16px;
  border-radius: 18px;
  min-height: 108px;

  background: var(--bg-card);
  border: 0 !important;
  outline: none !important;
  box-shadow: none;

  transition: transform .15s ease, background .15s ease;
}

.hiw-card:hover{
  transform: translateY(-2px);
  background: var(--bg-card-hover);
}

.hiw-num{
  font-size: 28px;
  font-weight: 900;
  color: #fbbf24;
  line-height: 1;
  margin-bottom: 10px;
}

.hiw-head{
  font-size: 15px;
  font-weight: 850;
  color: #ffffff;
  margin-bottom: 5px;
}

.hiw-text{
  font-size: 12.5px;
  color: rgba(203,213,225,.92);
  line-height: 1.5;
}


/* ===== Landing: Trustpilot footer strip ===== */
.tp-wrap{
  margin-top: 55px;
  max-width: 1050px;
  margin-left: auto;
  margin-right: auto;
  padding-bottom: 30px;
  padding-left: 10px;
  padding-right: 10px;
}

.tp-card{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;

  border-radius: 18px;
  padding: 14px 16px;

  background: var(--bg-card);
  border: 0 !important;
  outline: none !important;
  box-shadow: none;

  transition: transform .15s ease, background .15s ease;
}

.tp-card:hover{
  transform: translateY(-1px);
  background: var(--bg-card-hover);
}

.tp-left{
  display: flex;
  align-items: center;
  gap: 14px;
}

.tp-logo{
  width: 130px;
  height: auto;
  opacity: .95;
}

.tp-title{
  font-weight: 900;
  color: #ffffff;
  margin-bottom: 2px;
}

.tp-sub{
  font-size: 12px;
  color: rgba(203,213,225,.92);
}

.tp-btn{
  border-radius: 14px;
  padding: 10px 16px;
}


/* responsive */
@media (max-width: 900px){
  .hiw-grid{ grid-template-columns: 1fr; }
  .tp-card{ flex-direction: column; align-items: flex-start; }
  .tp-btn{ width: 100%; text-align: center; }
}

/* ===== Trustpilot bar (NO STARS / clean layout) ===== */

.tp-wrap{
  margin-top:55px;
  max-width:1050px;
  margin-left:auto;
  margin-right:auto;
  padding:0 10px 30px;
}

.tp-bar{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:16px;

  text-decoration:none;
  border-radius:18px;
  padding:18px 20px;

  background: rgba(8,12,22,.55);
  transition: all .15s ease;
}

.tp-bar:hover{
  transform: translateY(-1px);
  background: rgba(8,12,22,.68);
}

/* left area */
.tp-bar-left{
  display:flex;
  align-items:center;
  gap:14px;
}

/* text + logo inline */
.tp-bar-bottom{
  display:flex;
  align-items:center;
  gap:10px;
}

/* større tekst */
.tp-copy{
  font-size:15px;
  color:rgba(203,213,225,.95);
  font-weight:500;
}

/* Trustpilot logo */
.tp-mark-inline{
  width:18px;
  height:18px;
}

/* TRUSTPILOT ord */
.tp-brand{
  font-size:18px;
  font-weight:900;
  color:#ffffff;
  letter-spacing:.2px;
}

/* right button */
.tp-pill{
  background:#22c55e;        /* Trustpilot grøn */
  color:#ffffff;             /* hvid tekst */
  font-weight:800;
  padding:10px 16px;
  border-radius:14px;
  font-size:13px;
  transition: all .15s ease;
}

.tp-pill:hover{
  background:#16a34a;        /* mørkere grøn hover */
  transform: translateY(-1px);
}


/* mobile */
@media (max-width:900px){
  .tp-bar{
    flex-direction:column;
    align-items:flex-start;
  }

  .tp-pill{
    width:100%;
    text-align:center;
  }
}

.forgot-backdrop{
  position:fixed;
  inset:0;
  background:rgba(12,16,28,.82);   /* samme backdrop som auth */
  display:flex;
  align-items:center;
  justify-content:center;
  padding:20px;
  z-index:99999;
}

.forgot-backdrop[hidden]{
  display:none !important;
}

.forgot-modal{
  position:relative;
  width:100%;
  max-width:420px;

  background:#1a1f2b;              /* samme som signup */
  border:1px solid #1f2937;        /* samme border */
  border-radius:24px;

  padding:32px 28px 28px;

  box-shadow:0 32px 90px rgba(0,0,0,.75);

  color:#fff;
}

.forgot-modal h2{
  margin:0 0 14px;
  font-size:24px;
  font-weight:700;                 /* samme som signup */
  text-align:center;
  color:#ffffff;
}

.forgot-modal p{
  margin:0 0 18px;
  color:#cbd5e1;
  font-size:14px;
  line-height:1.5;
}

#forgot-form{
  display:flex;
  flex-direction:column;
  gap:14px;
}

#forgot-email{
  width:100%;
  padding:12px 14px;
  border-radius:10px;

  border:1px solid #2a3240;   /* samme som signup */
  background:#131822;         /* samme som signup */

  color:#e5e7eb;
  font-size:16px;
  margin-bottom:14px;

  outline:none;
  box-sizing:border-box;
}

#forgot-email::placeholder{
  color:#9ca3af;
}

#forgot-email:focus{
  border-color:#4b5563;   
  box-shadow:none;
}

#forgot-submit{
  width:100%;
  height:42px;

  border:none;
  border-radius:12px;

  background:#fbbf24;
  color:#111827;

  font-size:14px;
  font-weight:600;                 /* mindre tyk (signup style) */

  cursor:pointer;
}

#forgot-submit:disabled{
  opacity:0.65;
  cursor:not-allowed;
}

.forgot-message{
  margin-top:6px;
  min-height:18px;
  font-size:13px;
  color:#9ca3af;
}

.forgot-close{
  position:absolute;
  right:18px;
  top:16px;

  width:28px;
  height:28px;

  border-radius:999px;
  border:1px solid #4b5563;
  background:#111827;

  color:#e5e7eb;
  font-size:18px;

  display:flex;
  align-items:center;
  justify-content:center;

  cursor:pointer;
}

  /* ===== Account / profil layout ===== */
  .account-wrap {
    margin-top: 40px;
    display: grid;
    grid-template-columns: minmax(0, 2fr) minmax(0, 2fr);
    gap: 24px;
  }

  /* Venstre profilkort – gul/premium */
  .account-main-card {
    background:
      radial-gradient(circle at 0 0, rgba(251, 191, 36, 0.16), transparent 55%),
      #121826;
    border-radius: 18px;
    border: 1px solid rgba(251, 191, 36, 0.10);
    padding: 24px 24px 20px;
    display: flex;
    align-items: center;
    gap: 20px;
    box-shadow: 0 22px 60px rgba(0,0,0,0.55);
  }

  .account-avatar-big {
    width: 110px;
    height: 110px;
    border-radius: 999px;
    background: radial-gradient(circle at 30% 20%, #fef9c3 0, #facc15 35%, #f59e0b 100%);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .account-avatar-big span {
    font-size: 56px;
    font-weight: 700;
    color: #ffffff;
  }

  .account-main-info {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .account-main-name {
    font-size: 24px;
    font-weight: 700;
  }

  .account-main-joined {
    font-size: 13px;
    color: #9ca3af;
  }

  .account-main-email {
    font-size: 13px;
    color: #cbd5e1;
  }

  /* Stats til højre */
  .account-stat-grid {
    display: grid;
    grid-template-columns: 1fr;
    gap: 16px;
  }

  .account-stat-card {
    background:
      radial-gradient(circle at 0 0, rgba(251, 191, 36, 0.10), transparent 55%),
      #121826;
    border-radius: 18px;
    border: 1px solid rgba(15, 23, 42, 0.9);
    padding: 18px 20px;
    box-shadow: 0 18px 50px rgba(0,0,0,0.5);
  }

/* === Stats: IKONER + TEKST === */
.account-stat-label-row {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 8px;
  font-size: 13px;
  color: #ffffff; /* TEKST → HVID */
}


/* Tal → Gul */
.account-stat-value {
  font-size: 22px;
  font-weight: 800;
  color: #ffcf3a;
  letter-spacing: 0.01em;
}

@media (max-width: 900px) {
  .account-wrap {
    grid-template-columns: minmax(0, 1fr);
  }

  .account-main-card{
    flex-direction:column;
    text-align:center;
    padding:24px 18px;
  }

  .account-main-info{
    align-items:center;
  }
}

@media (max-width: 640px){

  .account-main-card{
    gap:14px;
  }

  .account-avatar-big{
    width:90px;
    height:90px;
  }

  .account-avatar-big span{
    font-size:46px;
  }

  .account-main-name{
    font-size:22px;
  }

  .account-stat-card{
    padding:16px;
  }

  .account-stat-value{
    font-size:20px;
  }
}

  /* Auth modal */
  .auth-backdrop{
    position:fixed;
    inset:0;
    background:rgba(12,16,28,.82);
    display:none;
    align-items:center;
    justify-content:center;
    z-index:50;
  }
  .auth-backdrop.open{ display:flex; }

  .auth-modal{
    width:100%;
    max-width:420px;
    background:#1a1f2b;
    border-radius:24px;
    border:1px solid #1f2937;
    padding:32px 28px 28px;
    box-shadow:0 32px 90px rgba(0,0,0,.75);
    position:relative;
    min-height:360px;
  }

  .auth-title{
    font-size:24px;
    font-weight:700;
    text-align:center;
    margin-bottom:16px;
  }

  .auth-close{
    position:absolute;
    right:18px;
    top:16px;
    width:28px;
    height:28px;
    border-radius:999px;
    border:1px solid #4b5563;
    background:#111827;
    color:#e5e7eb;
    display:flex;
    align-items:center;
    justify-content:center;
    font-size:18px;
    cursor:pointer;
  }

  .auth-error{
    display:none;
    background:#7f1d1d;
    color:#fecaca;
    padding:8px 12px;
    font-size:13px;
    border-radius:8px;
    margin-bottom:12px;
    border:1px solid #b91c1c;
    text-align:center;
  }

/* ===== Verify your email overlay (DARK, taller, not wide) ===== */
.verify-backdrop{
  position:fixed;
  inset:0;
  background: rgba(0,0,0,.72);
  backdrop-filter: blur(6px);
  -webkit-backdrop-filter: blur(6px);
  display:none;
  align-items:center;
  justify-content:center;
  z-index:9999;
}
.verify-backdrop.open{ display:flex; }

.verify-modal{
  width:100%;
  max-width:520px;              /* ✅ normal bredde */
  min-height:260px;             /* ✅ gør den højere */
  background: #1a1f2b;          /* ✅ dark design */
  color: #e5e7eb;
  border-radius: 22px;
  padding: 40px 32px;           /* ✅ mere vertical space */
  text-align:center;
  border: 1px solid rgba(255,255,255,.08);
  box-shadow: 0 40px 120px rgba(0,0,0,.70);
  position:relative;
}

/* titel */
.verify-modal h2{
  margin:0 0 14px;
  font-size:28px;
  font-weight:900;
  color:#ffffff;
}

/* tekst */
.verify-modal p{
  margin:0 auto 26px;
  font-size:14px;
  line-height:1.6;
  color:#cbd5e1;
  max-width:420px;
}

/* knapper */
.verify-actions{
  display:flex;
  flex-direction:column;
  gap:10px;
  justify-content:center;
  align-items:center;
  margin-top: 6px;
}

.verify-note{
  margin-top:10px;
  font-size:12px;
  color:#9ca3af;
}


.verify-btn{
  min-width: 210px;
  border-radius:999px;
  padding:11px 18px;
  font-weight:800;
  font-size:14px;
  cursor:pointer;
  border: 1px solid rgba(255,255,255,.12);
  background: rgba(255,255,255,.06);
  color:#e5e7eb;
  transition: transform .12s ease, background .12s ease, border-color .12s ease;
}


.verify-btn:hover{
  transform: translateY(-1px);
  background: rgba(255,255,255,.10);
  border-color: rgba(255,255,255,.20);
}

/* primary = gul SurveyCash vibe */
.verify-btn.primary{
  background:#fbbf24;
  border-color:#d97706;
  color:#111827;
}

.verify-btn.primary:hover{
  background:#f59e0b;
}

.verify-btn.primary:disabled{
  opacity:.55;
  cursor:not-allowed;
  transform:none;
}
.verify-btn.primary:disabled:hover{
  background:#fbbf24; /* hold samme farve */
}


/* close icon */
.verify-close{
  position:absolute;
  right:16px;
  top:16px;
  width:34px;
  height:34px;
  border-radius:999px;
  border:1px solid rgba(255,255,255,.12);
  background: rgba(15,23,42,.55);
  color:#ffffff;
  font-size:18px;
  line-height:1;
  cursor:pointer;
}

.verify-close:hover{
  background: rgba(15,23,42,.80);
}


  .field input{
    width:100%;
    padding:12px 14px;
    border-radius:10px;
    border:1px solid #2a3240;
    background:#131822;
    color:#e5e7eb;
    font-size:16px;
    margin-bottom:14px;

    /* input må gerne kunne markeres/kopieres */
    -webkit-user-select: text;
    -ms-user-select: text;
    user-select: text;
  }
  .field input::placeholder{ color:#6b7280; }
  .field input:focus{
    border-color:#4b5563;
    outline:none;
  }

  /* 18+ checkbox */
  .age-check {
    display:flex;
    align-items:center;
    gap:10px;
    margin: 4px 0 14px;
    font-size:13px;
    color:#e5e7eb;
  }
  .age-check input[type="checkbox"] {
    width:18px;
    height:18px;
    cursor:pointer;
  }
  .age-check label {
    cursor:pointer;
    user-select:none;
    color:#d1d5db;
  }

  .cta-main{
    width:100%;
    padding:12px 14px;
    border-radius:10px;
    border:1px solid #d97706;
    background:#fbbf24;
    font-weight:700;
    color:#111827;
    cursor:pointer;
    margin-top:6px;
  }
  .cta-main:hover{
    background:#f59e0b;
  }

  .top-links{
    display:flex;
    justify-content:space-between;
    font-size:12px;
    margin-top:18px;
  }
  .top-links a{ color:#fbbf24; text-decoration:none; }

  .fineprint{
    margin-top:18px;
    font-size:11px;
    color:#6b7280;
    text-align:center;
  }
  .fineprint a{ color:#fbbf24; text-decoration:none; }

  @media (max-width:768px){
    nav{ display:none; }
    .hero-title{ font-size:34px; }
    .auth-modal{ margin:0 10px; }
  }

  /* ===== Cashout UI (notice + card) ===== */
  .notice{
    margin: 14px 0 14px;
    padding: 12px 14px;
    border-radius: 12px;
    font-weight: 700;
    border: 1px solid rgba(255,255,255,.10);
    background: rgba(15,23,42,.55);
  }
  .notice.success{
    border-color: rgba(34,197,94,.35);
    background: rgba(34,197,94,.10);
  }
  .notice.error{
    border-color: rgba(239,68,68,.35);
    background: rgba(239,68,68,.10);
  }

  .card{
    margin-top: 14px;
    padding: 16px;
    border-radius: 16px;
    border: 1px solid rgba(255,255,255,.08);
    background: rgba(15,23,42,.45);
  }

  .card input{
    width: 100%;
    padding: 12px 12px;
    border-radius: 10px;
    border: 1px solid #2a3240;
    background: #131822;
    color: #e5e7eb;
    margin-bottom: 10px;
    -webkit-user-select: text;
    user-select: text;
  }

  .card button{
    width: 100%;
    padding: 12px 14px;
    border-radius: 10px;
    border: 1px solid #d97706;
    background: #fbbf24;
    color: #111827;
    font-weight: 800;
    cursor: pointer;
  }

.card button:disabled{
  opacity: .55;
  cursor: not-allowed;
}

/* ===== Landing page redesign ===== */

main{
  max-width:none !important;
  width:100% !important;
  margin:0 !important;
  padding:0 !important;
  background:#07101F;
}

.landing-new{
  width:100%;
  max-width:1320px;
  margin:0 auto;
  padding:42px 0 40px;
  box-sizing:border-box;
  background:#07101F;
}

.landing-hero-section{
  display:grid;
  grid-template-columns:520px 1fr;
  align-items:center;
  gap:70px;
}

.landing-left{width:520px;}

.landing-title{
  margin:0;
  font-size:52px;
  line-height:1.08;
  font-weight:900;
  letter-spacing:-1.4px;
  color:#f8fafc;
  text-shadow:0 3px 14px rgba(0,0,0,.28);
}

.landing-title span{color:#fbbf24;}

.landing-sub{
  margin:18px 0 0;
  color:#d6deeb;
  font-size:16px;
  line-height:1.55;
  font-weight:500;
}

.landing-buttons{
  display:flex;
  gap:16px;
  margin-top:26px;
}

.landing-signup,
.landing-login{
  height:52px;
  padding:0 34px;
  border-radius:14px;
  font-size:15px;
  font-weight:850;
  cursor:pointer;
  display:inline-flex;
  align-items:center;
  justify-content:center;
  gap:10px;
}

.landing-signup{
  background:#fbbf24;
  color:#111827;
  border:1px solid #d97706;
  box-shadow:0 10px 22px rgba(251,191,36,.14);
}

.landing-login{
  background:transparent;
  color:#fff;
  border:1px solid rgba(255,255,255,.22);
}

.landing-points{
  display:flex;
  gap:26px;
  margin-top:20px;
  color:#e5e7eb;
  font-size:14px;
  font-weight:750;
}

.landing-points span{
  display:flex;
  align-items:center;
  gap:8px;
}

.landing-points i{
  font-size:15px;
  filter:none;
}

.landing-points .point-green i{color:#22c55e;}
.landing-points .point-yellow i{color:#fbbf24;}
.landing-points .point-blue i{color:#60a5fa;}

.landing-right{
  display:flex;
  justify-content:flex-end;
  align-items:center;
}

.landing-right img{
  width:690px !important;
  max-width:none !important;
  display:block;
}

/* ===== How it works ===== */

.landing-steps{
  margin-top:20px;
  display:grid;
  grid-template-columns:1fr auto 1fr auto 1fr;
  align-items:center;
  gap:18px;
  padding:20px 28px;
  background:rgba(14,22,38,.70);
  border:1px solid rgba(255,255,255,.07);
  border-radius:16px;
}

.step-item{
  position:relative;
  display:flex;
  align-items:center;
  gap:16px;
}

.step-icon,
.why-icon{
  width:66px;
  height:66px;
  border-radius:999px;
  display:flex;
  align-items:center;
  justify-content:center;
  font-size:28px;
  flex-shrink:0;
  border:1px solid rgba(255,255,255,.08);
}

.step-icon.blue,
.why-icon.blue{
  color:#60a5fa;
  background:rgba(59,130,246,.13);
  box-shadow:0 0 14px rgba(59,130,246,.12);
}

.step-icon.purple,
.why-icon.purple{
  color:#a855f7;
  background:rgba(168,85,247,.13);
  box-shadow:0 0 14px rgba(168,85,247,.12);
}

.step-icon.green,
.why-icon.green{
  color:#22c55e;
  background:rgba(34,197,94,.13);
  box-shadow:0 0 14px rgba(34,197,94,.12);
}

.why-icon.yellow{
  color:#fbbf24;
  background:rgba(251,191,36,.12);
  box-shadow:0 0 14px rgba(251,191,36,.10);
}

.step-number{
  position:absolute;
  top:-8px;
  left:50px;
  width:26px;
  height:26px;
  border-radius:999px;
  background:#fbbf24;
  color:#111827;
  display:flex;
  align-items:center;
  justify-content:center;
  font-size:13px;
  font-weight:900;
  box-shadow:0 0 10px rgba(251,191,36,.25);
}

.step-content h3{
  margin:0 0 4px;
  color:#fff;
  font-size:18px;
  font-weight:850;
  letter-spacing:-.2px;
}

.step-content p{
  margin:0;
  color:#d6deeb;
  font-size:13px;
  line-height:1.45;
  font-weight:500;
}

.step-divider{
  width:72px;
  height:0;
  border-top:3px dashed #fbbf24;
  opacity:.8;
}

.why-title{
  text-align:center;
  font-size:30px;
  margin:26px 0 18px;
  color:#fff;
  font-weight:900;
  letter-spacing:-.6px;
  text-shadow:0 3px 12px rgba(0,0,0,.25);
}

.why-title span{color:#fbbf24;}

.why-grid{
  display:grid;
  grid-template-columns:repeat(4,1fr);
  gap:16px;
}

.why-card{
  display:flex;
  align-items:center;
  gap:18px;
  min-height:96px;
  padding:20px 22px;
  border-radius:16px;
  background:rgba(14,22,38,.70);
  border:1px solid rgba(255,255,255,.07);
  color:#fff;
}

.why-card b{
  display:block;
  font-size:16px;
  margin-bottom:6px;
  font-weight:850;
  letter-spacing:-.2px;
}

.why-card p{
  margin:0;
  color:#d6deeb;
  font-size:13px;
  line-height:1.45;
  font-weight:500;
}

.landing-trustpilot{
  margin-top:20px;
  display:flex;
  align-items:center;
  justify-content:space-between;
  text-decoration:none;
  color:#fff;
  background:rgba(14,22,38,.70);
  border:1px solid rgba(255,255,255,.07);
  border-radius:16px;
  padding:18px 24px;
}

.landing-trustpilot span{
  font-weight:850;
  font-size:19px;
}

.landing-trustpilot i{
  color:#00b67a;
  margin-right:4px;
}

.landing-trustpilot strong{
  background:#22c55e;
  color:#fff;
  padding:12px 22px;
  border-radius:12px;
  font-size:14px;
  font-weight:850;
}

@media(max-width:900px){
  .landing-new{padding:26px 16px 40px;}

  .landing-hero-section{
    grid-template-columns:1fr;
    gap:24px;
  }

  .landing-left{width:100%;}

  .landing-title{font-size:38px;}

  .landing-right img{width:100% !important;}

  .landing-buttons{flex-direction:column;}

  .landing-signup,
  .landing-login{width:100%;}

  .landing-points{
    flex-direction:column;
    gap:10px;
  }

  .landing-steps{
    grid-template-columns:1fr;
    gap:26px;
    padding:24px;
  }

  .step-divider{display:none;}

  .why-grid{grid-template-columns:1fr;}

  .landing-trustpilot{
    flex-direction:column;
    gap:14px;
    align-items:flex-start;
  }

  .landing-trustpilot strong{
    width:100%;
    text-align:center;
  }
}

/* ===== Mobile auth modal fix ===== */

@media (max-width: 640px){

  .auth-backdrop{
    align-items:center;
    justify-content:center;
    padding:12px;
  }

  .auth-backdrop:not(.open){
    display:none !important;
  }

  .auth-backdrop.open{
    display:flex !important;
  }

  .auth-modal{
    width:calc(100% - 24px);
    max-width:420px;
    margin:0;
    min-height:auto;
    padding:26px 18px 22px;
    border-radius:22px;
  }

  .auth-title{
    font-size:28px;
  }

  .field input{
    font-size:16px;
    height:58px;
  }

  .cta-main{
    height:56px;
    font-size:16px;
  }

  .top-links{
    flex-direction:column;
    gap:10px;
    align-items:center;
    text-align:center;
  }

  .fineprint{
    line-height:1.5;
  }
}

/* ===== Fix auth close button click on mobile ===== */

.auth-modal{
  isolation:isolate;
}

.auth-close{
  z-index:10;
  pointer-events:auto;
}

@media (max-width:640px){
  .auth-close{
    right:14px;
    top:14px;
    width:34px;
    height:34px;
    z-index:20;
  }
}

/* ===== Forgot password responsive fix ===== */

@media (max-width:640px){

  .forgot-backdrop{
    align-items:center;
    justify-content:center;
    padding:12px;
    overflow-y:auto;
  }

  .forgot-modal{
    width:calc(100% - 24px);
    max-width:420px;
    margin:0;
    padding:26px 18px 22px;
    border-radius:22px;
  }

  #forgot-email{
    font-size:16px;
    height:58px;
  }

  #forgot-submit{
    height:56px;
    font-size:16px;
  }
}

/* ===== Verify email responsive fix ===== */

@media (max-width:640px){

  .verify-backdrop{
    align-items:center;
    justify-content:center;
    padding:12px;
    overflow-y:auto;
  }

  .verify-modal{
    width:calc(100% - 24px);
    max-width:420px;
    min-height:auto;
    padding:34px 18px 26px;
    border-radius:22px;
  }

  .verify-modal h2{
    font-size:26px;
  }

  .verify-modal p{
    font-size:14px;
    line-height:1.6;
  }

  .verify-btn{
    width:100%;
    min-width:0;
    height:52px;
    font-size:15px;
  }

  .verify-close{
    right:14px;
    top:14px;
    width:34px;
    height:34px;
  }
}

/* ===== Allow scrolling on all normal pages ===== */

html,
body{
  min-height:100%;
  overflow-x:hidden;
  overflow-y:auto;
}

html{
  background:#151c2e;
}

body{
  min-height:100vh;
}

main{
  overflow:visible;
}

</style>
</head>
<body>
  <header>
    <div class="logo">Survey<span class="accent">Cash</span></div>

    ${user ? `
<nav>
  ${tab('/surveys', 'Surveys')}
  ${tab('/games', 'Games')}
  ${tab('/cashout', 'Cash Out')}
  ${tab('/support', 'Support')}
</nav>
        ` : ``}

    <div class="auth">
      ${user
        ? `
          <div class="profile-wrap">
            <div class="balance-pill">
              <span class="balance-symbol">$</span>
              <span class="balance-amount" id="liveBalanceAmount">${balanceAmountText}</span>
            </div>

<div class="notif-wrap" id="notifWrap">
  <button class="notif-bell" id="notifBtn" type="button" aria-label="Notifications">
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <circle cx="12" cy="4" r="1.8" />
      <path d="M6 10a6 6 0 0112 0v3.2l1.2 2A1 1 0 0118.4 17H5.6a1 1 0 01-.8-1.8l1.2-2V10z"/>
      <circle cx="12" cy="18.3" r="1.2" />
    </svg>
    <span class="notif-dot" id="notifDot" hidden></span>
  </button>

  <div class="notif-panel" id="notifPanel" hidden>
    <div class="notif-panel-head">
      <div class="notif-panel-title">Notifications</div>
      <button class="notif-mark-read" id="notifMarkRead" type="button">Mark all as read</button>
    </div>

    <div class="notif-list" id="notifList">
      <div class="notif-empty">No notifications yet.</div>
    </div>
  </div>
</div>

            <div class="profile-chip" onclick="toggleProfileMenu()">
              <div class="profile-avatar">
                <span>${userInitial}</span>
              </div>
              <div class="profile-name">${displayName ? escapeHtml(displayName) : ''}</div>
            </div>

            <div id="profile-menu" class="profile-menu">
              <a href="/account">Account</a>
              <a href="/logout">Log out</a>
            </div>
          </div>
        `
        : `
          <button type="button" class="btn" onclick="openAuth('login')">Log in</button>
          <button type="button" class="btn btn-signup" onclick="openAuth('signup')">Sign up</button>
        `}
    </div>
  </header>

  <main>${bodyHtml}</main>


  <!-- Verify Email Overlay -->
  <div id="verify-backdrop" class="verify-backdrop">
    <div class="verify-modal">
      <button class="verify-close" type="button" onclick="closeVerify()">×</button>

      <h2>Verify your email</h2>
      <p>
        We’ve sent you a verification email.<br/>
        Please open your inbox and click the link to confirm your account.
      </p>

<div class="verify-actions">
  <button
    type="button"
    id="verify-resend-btn"
    class="verify-btn primary"
    onclick="resendVerifyEmail()"
  >
    Resend email
  </button>

  <div class="verify-note">
    It can take up to 15 minutes to receive the email.
  </div>
</div>

    </div>
  </div>

  <!-- Auth modal -->
  <div id="auth-backdrop" class="auth-backdrop">
    <div class="auth-modal">
      <button id="auth-close" class="auth-close" type="button">×</button>
      <div id="auth-title" class="auth-title">Log in</div>

      <div id="auth-error" class="auth-error"></div>



<!-- ✅ BIG popup (email verification) -->

      <form id="auth-form" action="/login" method="POST">
        <input type="hidden" id="auth-mode" name="_mode" value="login"/>

        <!-- Username (kun synlig i signup-mode) -->
        <div class="field" id="field-username">
          <input type="text" name="username" placeholder="Username" minlength="2" maxlength="24"/>
        </div>

        <div class="field">
          <input type="email" name="email" placeholder="E-mail address" required/>
        </div>

        <div class="field">
          <input type="password" name="password" placeholder="Password" minlength="6" required/>
        </div>

        <!-- 18+ checkbox -->
        <div class="age-check">
          <input type="checkbox" id="ageConfirm" />
          <label for="ageConfirm">I confirm that I am at least 18 years old</label>
        </div>

        <button id="auth-submit-label" class="cta-main" type="submit">Log in</button>
      </form>

<div class="top-links">
  <a href="#" id="forgotPasswordOpen">Forgot your password?</a>
  <span><span id="auth-switch-text">Don't have an account?</span><a href="#" id="auth-switch-link"> Sign up</a></span>
</div>

<div class="fineprint">
  By using SurveyCash you agree to our
  <a href="/terms" target="_blank">Terms</a>
  and
  <a href="/privacy" target="_blank">Privacy Policy</a>.
</div>


    </div>
  </div>

  ${analyticsControls()}
  ${clientScript}
</body>
</html>`;
}

const page = (req, title, active, inner) =>
  layout({ title, active, bodyHtml: inner, loggedIn: getUserFromReq(req) });

const escapeHtml = (s) =>
  String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');



// ---------- Landing (for guests) ----------
function landingHtml() {
  return `
  <section class="landing-new">

    <div class="landing-hero-section">

      <div class="landing-left">

        <h1 class="landing-title">
          Get paid for testing<br>
          games, apps<br>
          and <span>answering surveys</span>
        </h1>

        <p class="landing-sub">
          Earn rewards quickly by completing fun tasks.<br>
          Join for free and start earning today!
        </p>

        <div class="landing-buttons">

          <button type="button" class="landing-signup" onclick="openAuth('signup')">
            Sign up for free
            <i class="fa-solid fa-arrow-right"></i>
          </button>

          <button type="button" class="landing-login" onclick="openAuth('login')">
            Log in
            <i class="fa-solid fa-arrow-right"></i>
          </button>

        </div>

        <div class="landing-points">

          <span class="point-green">
            <i class="fa-solid fa-circle-check"></i>
            100% free
          </span>

<span class="point-yellow">
  <span class="payout-icon">
    <i class="fa-solid fa-dollar-sign"></i>
  </span>
  Trusted payouts
</span>

          <span class="point-blue">
            <i class="fa-solid fa-shield-halved"></i>
            Trusted partners
          </span>

        </div>

      </div>

      <div class="landing-right">
        <img src="/img/hero.png" alt="SurveyCash hero">
      </div>

    </div>

    <div class="landing-steps">

      <div class="step-item">

        <div class="step-icon blue">
          <i class="fa-solid fa-user-plus"></i>
        </div>

        <div class="step-number">1</div>

        <div class="step-content">
          <h3>Sign up</h3>
          <p>Create your free account.</p>
        </div>

      </div>

      <div class="step-divider"></div>

      <div class="step-item">

        <div class="step-icon purple">
          <i class="fa-solid fa-list-check"></i>
        </div>

        <div class="step-number">2</div>

        <div class="step-content">
          <h3>Complete tasks</h3>
          <p>Complete surveys, games and offers.</p>
        </div>

      </div>

      <div class="step-divider"></div>

      <div class="step-item">

        <div class="step-icon green">
          <i class="fa-solid fa-money-bill-wave"></i>
        </div>

        <div class="step-number">3</div>

        <div class="step-content">
          <h3>Cash out</h3>
          <p>Withdraw your earnings via PayPal.</p>
        </div>

      </div>

    </div>

    <h2 class="why-title">
      Why choose <span>SurveyCash?</span>
    </h2>

    <div class="why-grid">

      <div class="why-card">

        <div class="why-icon green">
          <i class="fa-solid fa-shield-halved"></i>
        </div>

        <div>
          <b>Verified partners</b>
          <p>We work with trusted companies to bring you the best opportunities.</p>
        </div>

      </div>

      <div class="why-card">

<div class="why-icon yellow">
  <span class="payout-icon-large">
    <i class="fa-solid fa-dollar-sign"></i>
  </span>
</div>

        <div>
<b>Trusted payouts</b>
<p>Cash out safely with trusted payment methods.</p>
        </div>

      </div>

      <div class="why-card">

        <div class="why-icon purple">
          <i class="fa-solid fa-globe"></i>
        </div>

        <div>
          <b>Global access</b>
          <p>Join thousands of users from around the world.</p>
        </div>

      </div>

      <div class="why-card">

        <div class="why-icon blue">
          <i class="fa-solid fa-gift"></i>
        </div>

        <div>
          <b>More ways to earn</b>
          <p>Surveys, games, offers and more. Always new opportunities.</p>
        </div>

      </div>

    </div>

    <a class="landing-trustpilot"
       href="https://www.trustpilot.com/review/surveycash.website"
       target="_blank"
       rel="noopener">

      <div>
        See our reviews on
        <span>
          <i class="fa-solid fa-star"></i>
          Trustpilot
        </span>
      </div>

      <strong>
        View on Trustpilot
        <i class="fa-solid fa-arrow-up-right-from-square"></i>
      </strong>

    </a>

  </section>

  <div id="forgot-backdrop" class="forgot-backdrop" hidden>
    <div class="forgot-modal">
      <button type="button" id="forgot-close" class="forgot-close">×</button>
      <h2>Forgot password?</h2>
      <p>Enter your email and we'll send you a reset link.</p>

      <form id="forgot-form">
        <input id="forgot-email" type="email" placeholder="Email address" autocomplete="email" required>
        <button type="submit" id="forgot-submit">Send reset link</button>
      </form>

      <div id="forgot-message" class="forgot-message"></div>
    </div>
  </div>
  `;
}


// ---------- Routes ----------

// Gamle links fra CPX skal sendes til Surveys
app.get('/earn', (req, res) => {
  return res.redirect('/surveys');
});

app.get(['/', '/surveys'], async (req, res) => {
  if (req.path === '/' && isLoggedIn(req)) {
    return res.redirect('/surveys');
  }

  if (req.path === '/surveys' && !isLoggedIn(req)) {
    return res.redirect('/');
  }

  if (!isLoggedIn(req)) {
    return res.send(
      layout({
        title: 'SurveyCash — Earn by testing apps, games & surveys',
        active: null,
        bodyHtml: landingHtml(),
        loggedIn: null,
      }),
    );
  }

  const bodyHtml = `
  <style>

    html, body{
      min-height:100%;
      margin:0;
      overflow-x:hidden;
      background:#111827;
    }

    main{
      position:relative;
      max-width:none !important;
      margin:0 !important;
      padding:0 !important;
      background:#111827;
    }

.earn-page{
  position:relative;
  width:100%;
  box-sizing:border-box;
  background:#111827;

  min-height:calc(100vh - 64px);
  display:flex;
  flex-direction:column;
}

.earn-area{
  background:#111827;
  padding:24px 0 0;
  flex:1;
}

    .earn-wrap{
      width:1080px;
      max-width:1080px;
      margin:0 auto;
      padding:0 14px;
    }

    .earn-section{
      margin-bottom:26px;
    }

    .earn-section:last-child{
      margin-bottom:0;
    }

    .earn-head{
      display:flex;
      align-items:center;
      justify-content:space-between;
      gap:12px;
      margin-bottom:10px;
    }

    .earn-section-title{
      margin:0;
      font-size:26px;
      font-weight:800;
      color:#ffffff;
      letter-spacing:-0.01em;
    }

    .earn-grid{
      display:grid;
      grid-template-columns:repeat(6, 1fr);
      gap:10px;
    }

    .earn-card{
      position:relative;
      aspect-ratio:1 / 1.40;
      border-radius:13px;
      border:1px solid rgba(255,255,255,.06);
      background:
        radial-gradient(circle at top left, rgba(255,255,255,.04), transparent 45%),
        rgba(18,24,40,.92);
      padding:10px 8px;
      overflow:hidden;
      text-decoration:none;
      display:flex;
      flex-direction:column;
      justify-content:center;
      align-items:center;
      transition:transform .15s ease, border-color .15s ease, background .15s ease;
    }

    .earn-card:hover{
      transform:translateY(-2px);
      border-color:rgba(255,255,255,.11);
      background:
        radial-gradient(circle at top left, rgba(255,255,255,.06), transparent 45%),
        rgba(24,32,52,.98);
    }

    .earn-card.clickable{
      cursor:pointer;
    }

    .earn-card-top{
      position:relative;
      z-index:2;
      display:flex;
      align-items:center;
      justify-content:center;
      text-align:center;
      min-height:58px;
      width:100%;
    }

    .earn-card-top img{
      max-width:92px;
      max-height:24px;
      width:auto;
      height:auto;
      display:block;
    }

    .earn-card-brand{
      margin:0;
      font-size:19px;
      line-height:1.15;
      font-weight:900;
      color:#ffffff;
    }

    .earn-soon{
      display:inline-flex;
      align-items:center;
      justify-content:center;
      min-height:28px;
      padding:0 10px;
      border-radius:9px;
      font-size:11px;
      font-weight:800;
      color:#9ca3af;
      border:1px solid rgba(255,255,255,.06);
      background:rgba(255,255,255,.03);
    }

    .cpx-card{
      overflow:hidden;
    }

.cpx-card img{
  max-width:128px;
  max-height:38px;
}

.cpx-bg{
  position:absolute;
  inset:0;
  background:
    linear-gradient(
      to top,
      rgba(34,197,94,.34) 0%,
      rgba(34,197,94,.18) 28%,
      rgba(34,197,94,.07) 52%,
      rgba(34,197,94,.02) 72%,
      transparent 100%
    );
  pointer-events:none;
}

.polltastic-card{
  overflow:hidden;
}

.polltastic-bg{
  position:absolute;
  inset:0;
  background:
    linear-gradient(
      to top,
      rgba(236,72,153,.30) 0%,
      rgba(236,72,153,.16) 28%,
      rgba(236,72,153,.06) 52%,
      rgba(236,72,153,.02) 72%,
      transparent 100%
    );
  pointer-events:none;
}

    .partner-glow{
      position:absolute;
      inset:auto 0 0 0;
      height:42px;
      pointer-events:none;
      z-index:1;
    }

    .glow-green{
      background:linear-gradient(to top, rgba(34,197,94,.18) 0%, rgba(34,197,94,.06) 40%, rgba(34,197,94,0) 100%);
    }

    .glow-orange{
      background:linear-gradient(to top, rgba(249,115,22,.18) 0%, rgba(249,115,22,.06) 40%, rgba(249,115,22,0) 100%);
    }

    .earn-bottom-fill{
  display:none;
}

.earn-footer-content{
  position:relative;
  width:100%;
  height:auto;
  display:block;
  margin-top:30px;
  background:#151c2e;
  border-top:1px solid rgba(255,255,255,.04);
}

    .earn-footer-inner{
      width:100%;
      max-width:1280px;
      padding:26px 36px 0;
      display:grid;
      grid-template-columns:1.7fr 1fr 1fr 1fr 1fr;
      gap:36px;
      box-sizing:border-box;
      pointer-events:auto;
    }

    .footer-brand{
      display:flex;
      flex-direction:column;
      align-items:flex-start;
    }

    .footer-logo{
      font-size:22px;
      font-weight:900;
      line-height:1;
      color:#fff;
      margin-bottom:18px;
    }

    .footer-logo .white{
      color:#ffffff;
    }

    .footer-logo .accent{
      color:#fbbf24;
    }

    .footer-brand-text{
      max-width:380px;
      color:rgba(255,255,255,.62);
      font-size:14px;
      line-height:1.55;
      margin-bottom:18px;
    }

    .footer-trust{
      display:flex;
      align-items:center;
    }

    .footer-trust-link{
      display:flex;
      align-items:center;
      gap:10px;
      color:#ffffff;
      text-decoration:none;
      font-size:12px;
      font-weight:700;
    }

    .footer-trust-img{
      height:42px;
      width:auto;
      display:block;
    }

    .footer-trust-link:hover{
      text-decoration:underline;
    }

    .footer-trust-link span{
      font-size:14px;
    }

    .footer-col-title{
      color:#fbbf24;
      font-size:16px;
      font-weight:900;
      margin:0 0 22px;
    }

    .footer-link{
      display:block;
      color:#ffffff;
      text-decoration:none;
      font-size:15px;
      font-weight:700;
      margin-bottom:22px;
      opacity:.95;
    }

    .footer-link:hover{
      opacity:1;
    }


@media (min-width:1101px){
  .earn-wrap{
    margin-left:24px;
    margin-right:0;
  }
}

@media (min-width:761px){
  html, body{
    overflow-x:hidden;
    overflow-y:auto;
  }

  main{
    min-height:auto;
    height:auto;
    overflow:visible;
  }
}

    @media (max-width:1200px){
      .earn-footer-inner{
        grid-template-columns:1.7fr 1fr 1fr 1fr;
        gap:28px;
      }

      .footer-col.social{
        display:none;
      }
    }

    @media (max-width:1100px){
      .earn-wrap{
        width:100%;
        max-width:100%;
      }

      .earn-grid{
        grid-template-columns:repeat(4, 1fr);
      }

      .earn-footer-inner{
        grid-template-columns:1.5fr 1fr 1fr;
        gap:28px;
      }

      .footer-col.legal{
        display:none;
      }
    }

    @media (max-width:760px){
      html, body, main, .earn-page, .earn-area{
        background:#111827;
      }

      main{
        min-height:auto;
      }

      .earn-area{
        padding:20px 0 0;
      }

      .earn-wrap{
        width:100%;
        max-width:100%;
        padding:0 10px;
        box-sizing:border-box;
      }

      .earn-grid{
        grid-template-columns:repeat(4, 1fr);
        gap:8px;
      }

      .earn-card{
        aspect-ratio:1 / 1.18;
        padding:8px 6px;
      }

      .earn-card-top{
        min-height:42px;
      }

      .earn-card-top img{
        max-width:72px;
        max-height:20px;
      }

      .earn-card-brand{
        font-size:16px;
      }

      .earn-soon{
        min-height:24px;
        padding:0 8px;
        font-size:10px;
      }

      .earn-section-title{
        font-size:22px;
      }

      .earn-bottom-fill{
        display:none;
      }

      .earn-footer-content{
        position:relative;
        left:auto;
        transform:none;
        bottom:auto;
        width:100%;
        height:auto;
        display:block;
        margin-top:18px;
        padding:16px 0 12px;
        background:#151c2e;
        border-top:1px solid rgba(255,255,255,.04);
      }

      .earn-footer-inner{
        width:100%;
        max-width:100%;
        padding:0 14px 8px;
        grid-template-columns:1fr 1fr 1fr;
        gap:18px;
        box-sizing:border-box;
        align-items:start;
      }

      .footer-brand{
        grid-column:1 / -1;
      }

      .footer-logo{
        font-size:18px;
        margin-bottom:10px;
      }

      .footer-brand-text{
        max-width:none;
        font-size:12px;
        line-height:1.45;
        margin-bottom:10px;
      }

      .footer-trust-link{
        gap:8px;
      }

      .footer-trust-link span{
        font-size:12px;
      }

      .footer-trust-img{
        height:24px;
      }

      .footer-col-title{
        font-size:14px;
        margin:0 0 10px;
      }

      .footer-link{
        font-size:13px;
        margin-bottom:10px;
      }

      .footer-col:nth-of-type(2){
        display:none;
      }

      .footer-col.legal,
      .footer-col.social{
        display:block;
      }
    }

    @media (max-width:560px){
      .earn-wrap{
        padding:0 10px;
      }

      .earn-grid{
        grid-template-columns:repeat(4, 1fr);
        gap:8px;
      }

      .earn-card{
        aspect-ratio:1 / 1.12;
        padding:7px 6px;
      }

      .earn-card-top{
        min-height:38px;
      }

      .earn-card-top img{
        max-width:64px;
        max-height:18px;
      }

      .earn-card-brand{
        font-size:15px;
      }

      .earn-footer-inner{
        grid-template-columns:1fr 1fr 1fr;
        gap:14px;
        padding:0 12px 8px;
      }

      .footer-brand{
        grid-column:1 / -1;
      }

      .footer-logo{
        font-size:17px;
      }

      .footer-brand-text{
        font-size:11px;
        line-height:1.4;
      }

      .footer-col-title{
        font-size:13px;
      }

      .footer-link{
        font-size:12px;
        margin-bottom:8px;
      }

      .footer-trust-link span{
        font-size:11px;
      }

      .footer-trust-img{
        height:22px;
      }

      .footer-col:nth-of-type(2){
        display:none;
      }

      .footer-col.legal,
      .footer-col.social{
        display:block;
      }
    }

  </style>

  <div class="earn-page">
    <div class="earn-area">
      <div class="earn-wrap">




<style>




/* ==========================================
   SURVEYCASH - PREMIUM SURVEYS DESIGN
   ========================================== */

.earn-area {
  padding-top: 0 !important;
}

.earn-wrap {
  width: 100%;
  max-width: none !important;
  padding: 0 !important;
  margin: 0 !important;
}

/* MAIN PAGE */

.sc-surveys {
  --sc-bg: #111827;
  --sc-card: #172131;
  --sc-card-hover: #1c293b;
  --sc-border: rgba(148, 163, 184, .12);
  --sc-muted: #9baac0;
  --sc-yellow: #fbbf24;
  --sc-green: #34d399;

  width: 100%;
  min-height: 70vh;
  padding: 16px 30px 65px;

  background: var(--sc-bg);
  color: #f8fafc;
}

.sc-surveys-inner {
  width: 100%;
  max-width: 1500px;
  margin: 0 auto;
}

/* ==========================================
   SORTING NAVIGATION
   ========================================== */

.sc-sort-tabs {
  display: flex;
  justify-content: center;
  align-items: stretch;
  gap: 12px;

  width: 100%;
  margin: 0 0 30px;

  border-bottom: 1px solid rgba(148, 163, 184, .16);
}

.sc-sort-btn {
  position: relative;
  min-width: 215px;
  padding: 19px 24px 21px;

  border: 0;
  background: transparent;

  color: #94a3b8;
  font-family: inherit;
  font-size: 14px;
  font-weight: 700;
  letter-spacing: .1px;

  cursor: pointer;

  transition:
    color .2s ease,
    background .2s ease;
}

.sc-sort-btn::after {
  content: "";
  position: absolute;
  bottom: -1px;
  left: 0;
  right: 0;

  height: 3px;
  border-radius: 3px 3px 0 0;

  background: var(--sc-yellow);

  transform: scaleX(0);
  transform-origin: center;

  transition: transform .22s ease;
}

.sc-sort-btn:hover {
  color: #f8fafc;
}

.sc-sort-btn.active {
  color: #fff;
}

.sc-sort-btn.active::after {
  transform: scaleX(1);
}

.sc-sort-btn:focus-visible {
  outline: 2px solid var(--sc-yellow);
  outline-offset: -4px;
  border-radius: 6px;
}

/* ==========================================
   SURVEY GRID - 6 CARDS PER ROW
   ========================================== */

.sc-survey-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 16px;
  align-items: stretch;
}

/* ==========================================
   PREMIUM SURVEY CARDS
   ========================================== */

.sc-survey-card {
  position: relative;

  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: space-between;

  width: 100%;
  min-width: 0;
  min-height: 172px;

  padding: 21px 10px 19px;
  gap: 14px;

  overflow: hidden;
  isolation: isolate;

  border-radius: 16px;

  background: linear-gradient(
    155deg,
    #1a2637 0%,
    #172131 48%,
    #151e2c 100%
  );

  border: 1px solid var(--sc-border);

  color: #f8fafc;
  text-decoration: none;

  box-shadow:
    0 4px 15px rgba(0, 0, 0, .08),
    inset 0 1px 0 rgba(255, 255, 255, .025);

  transition:
    transform .22s ease,
    border-color .22s ease,
    background .22s ease,
    box-shadow .22s ease;
}

/* Fine highlight along top edge */

.sc-survey-card::before {
  content: "";
  position: absolute;

  top: 0;
  left: 18%;
  right: 18%;
  height: 1px;

  background: linear-gradient(
    90deg,
    transparent,
    rgba(255, 255, 255, .13),
    transparent
  );

  pointer-events: none;
}

/* Small decorative glow on hover */

.sc-survey-card::after {
  content: "";
  position: absolute;

  top: -80px;
  left: 50%;

  width: 180px;
  height: 110px;

  transform: translateX(-50%);

  background: radial-gradient(
    ellipse,
    rgba(251, 191, 36, .075) 0%,
    transparent 70%
  );

  opacity: 0;
  pointer-events: none;

  transition: opacity .25s ease;
}

/* Hover */

.sc-survey-card:hover {
  transform: translateY(-4px);

  background: linear-gradient(
    155deg,
    #202e42 0%,
    #1a2638 55%,
    #172131 100%
  );

  border-color: rgba(251, 191, 36, .40);

  box-shadow:
    0 14px 32px rgba(0, 0, 0, .20),
    inset 0 1px 0 rgba(255, 255, 255, .045);
}

.sc-survey-card:hover::after {
  opacity: 1;
}

.sc-survey-card:focus-visible {
  outline: 2px solid var(--sc-yellow);
  outline-offset: 3px;
}

/* ==========================================
   SURVEY DURATION
   ========================================== */

.sc-survey-time {
  position: relative;
  z-index: 1;

  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;

  color: #a9b7ca;

  font-size: 12px;
  font-weight: 500;
  line-height: 1.3;

  white-space: nowrap;
}

.sc-survey-time i {
  color: #cbd5e1;
  font-size: 15px;
  font-weight: 400;
}

/* ==========================================
   CASH REWARD
   ========================================== */

.sc-survey-reward {
  position: relative;
  z-index: 1;

  display: flex;
  flex: 1;
  align-items: center;
  justify-content: center;

  width: 100%;
  min-width: 0;

  color: var(--sc-green);

  font-size: 26px;
  font-weight: 800;
  line-height: 1.15;
  letter-spacing: -.65px;

  text-align: center;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;

  text-shadow: none;

  transition:
    color .2s ease,
    transform .2s ease;
}

.sc-survey-card:hover .sc-survey-reward {
  color: #6ee7b7;
  transform: scale(1.035);
}

/* ==========================================
   SURVEY RATING
   ========================================== */

.sc-survey-rating {
  position: relative;
  z-index: 1;

  display: flex;
  align-items: center;
  justify-content: center;
  gap: 7px;

  color: #a5b3c7;

  font-size: 12px;
  font-weight: 500;
  line-height: 1.3;

  white-space: nowrap;
}

.sc-survey-rating i {
  color: var(--sc-yellow);
  font-size: 16px;

  filter: drop-shadow(
    0 1px 3px rgba(251, 191, 36, .12)
  );
}

/* ==========================================
   LOADING / ERROR / EMPTY STATE
   ========================================== */

.sc-survey-status {
  width: min(100%, 520px);
  margin: 45px auto;

  padding: 30px 25px;

  border-radius: 18px;
  border: 1px solid rgba(148, 163, 184, .14);

  background: linear-gradient(
    145deg,
    #192437,
    #151e2d
  );

  box-shadow:
    0 10px 30px rgba(0, 0, 0, .08);

  color: #a9b7ca;

  font-size: 14px;
  font-weight: 500;
  line-height: 1.7;
  text-align: center;
}

.sc-survey-status[hidden] {
  display: none !important;
}

/* RETRY BUTTON */

.sc-retry {
  display: block;

  margin: 18px auto 0;
  padding: 11px 24px;

  border: 0;
  border-radius: 10px;

  background: #fbbf24;
  color: #111827;

  font-family: inherit;
  font-size: 13px;
  font-weight: 800;

  cursor: pointer;

  box-shadow:
    0 4px 14px rgba(251, 191, 36, .12);

  transition:
    transform .2s ease,
    background .2s ease,
    box-shadow .2s ease;
}

.sc-retry:hover {
  background: #facc15;
  transform: translateY(-2px);

  box-shadow:
    0 7px 18px rgba(251, 191, 36, .20);
}

.sc-retry:focus-visible {
  outline: 2px solid #fff;
  outline-offset: 3px;
}

/* ==========================================
   RESPONSIVE
   ========================================== */

/* 5 cards */

@media (max-width: 1250px) {
  .sc-survey-grid {
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 13px;
  }
}

/* 4 cards */

@media (max-width: 1050px) {
  .sc-survey-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}

/* 3 cards */

@media (max-width: 750px) {
  .sc-surveys {
    padding: 10px 15px 40px;
  }

  .sc-sort-tabs {
    gap: 0;
    margin-bottom: 22px;
  }

  .sc-sort-btn {
    flex: 1;
    min-width: 0;
    padding: 17px 5px 18px;
    font-size: 12px;
  }

  .sc-survey-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }

  .sc-survey-card {
    min-height: 155px;
    padding: 17px 7px 16px;
    gap: 11px;
    border-radius: 13px;
  }

  .sc-survey-reward {
    font-size: 22px;
  }

  .sc-survey-time,
  .sc-survey-rating {
    font-size: 11px;
  }
}

/* 2 cards */

@media (max-width: 430px) {
  .sc-survey-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }

  .sc-sort-btn {
    font-size: 11px;
    padding: 15px 3px 17px;
  }

  .sc-survey-card {
    min-height: 150px;
  }

  .sc-survey-reward {
    font-size: 23px;
  }
}

/* Reduced motion accessibility */

@media (prefers-reduced-motion: reduce) {
  .sc-survey-card,
  .sc-survey-card::after,
  .sc-survey-reward,
  .sc-sort-btn,
  .sc-sort-btn::after,
  .sc-retry {
    transition: none;
  }

  .sc-survey-card:hover,
  .sc-retry:hover {
    transform: none;
  }

  .sc-survey-card:hover .sc-survey-reward {
    transform: none;
  }
}




</style>

<div class="sc-surveys">
  <div class="sc-surveys-inner">

    <div class="sc-sort-tabs">
      <button
        type="button"
        class="sc-sort-btn active"
        data-sort="match"
      >Best Match</button>

      <button
        type="button"
        class="sc-sort-btn"
        data-sort="short"
      >Short Surveys</button>

      <button
        type="button"
        class="sc-sort-btn"
        data-sort="pay"
      >Highest Paying</button>
    </div>

    <div
      class="sc-survey-status"
      id="sc-survey-status"
    >
      Finding surveys for you...
    </div>

    <div
      class="sc-survey-grid"
      id="sc-survey-grid"
    ></div>

  </div>
</div>

<script>
(function () {
  var surveys = [];
  var currentSort = 'match';

  var grid = document.getElementById('sc-survey-grid');
  var status = document.getElementById('sc-survey-status');

  function showStatus(message, retry) {
    status.hidden = false;
    status.textContent = message;

    if (retry) {
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'sc-retry';
      button.textContent = 'Try again';

      button.addEventListener('click', loadSurveys);

      status.appendChild(button);
    }
  }

  document.querySelectorAll('.sc-sort-btn').forEach(function (button) {
    button.addEventListener('click', function () {
      currentSort = button.dataset.sort;

      document.querySelectorAll('.sc-sort-btn').forEach(function (b) {
        b.classList.toggle('active', b === button);
      });

      renderSurveys();
    });
  });

  function renderSurveys() {
    grid.textContent = '';

    if (!surveys.length) {
      showStatus('No surveys available right now. Please check back later.', true);
      return;
    }

    status.hidden = true;

    var sorted = surveys.slice();

    if (currentSort === 'short') {
      sorted.sort(function (a, b) {
        return a.minutes - b.minutes ||
          b.reward - a.reward;
      });
    } else if (currentSort === 'pay') {
      sorted.sort(function (a, b) {
        return b.reward - a.reward ||
          a.minutes - b.minutes;
      });
    } else {
      sorted.sort(function (a, b) {
        return Number(b.top) - Number(a.top) ||
          b.score - a.score ||
          b.conversionRate - a.conversionRate ||
          b.reward - a.reward;
      });
    }

    sorted.forEach(function (survey) {
      var card = document.createElement('a');

      try {
        var url = new URL(survey.href);

        if (url.protocol !== 'https:') return;

        card.href = url.href;
      } catch (e) {
        return;
      }

card.className = 'sc-survey-card';
card.target = '_self';

      card.addEventListener('click', function () {
        try {
          localStorage.setItem('sc-cpx-survey-started', String(Date.now()));
        } catch (e) {}
      });

      // TIME
      var time = document.createElement('div');
      time.className = 'sc-survey-time';

      var clock = document.createElement('i');
      clock.className = 'fa-regular fa-clock';

      time.appendChild(clock);
time.appendChild(document.createTextNode(
  survey.minutes !== null &&
  survey.minutes !== undefined &&
  Number.isFinite(Number(survey.minutes)) &&
  Number(survey.minutes) > 0
    ? Math.round(Number(survey.minutes)) + ' min'
    : 'Time varies'
));

      // REWARD
      var reward = document.createElement('div');
      reward.className = 'sc-survey-reward';

      reward.textContent =
        '$' + Number(survey.reward).toFixed(2);

      // RATING
      var rating = document.createElement('div');
      rating.className = 'sc-survey-rating';

      var star = document.createElement('i');

      var hasRating =
        Number(survey.rating) > 0 &&
        Number(survey.ratingCount) > 0;

      star.className = hasRating
        ? 'fa-solid fa-star'
        : 'fa-regular fa-star';

      rating.appendChild(star);

      var ratingText = hasRating
        ? Number(survey.rating).toFixed(1) +
          ' (' + survey.ratingCount + ')'
        : 'New';

      rating.appendChild(
        document.createTextNode(ratingText)
      );

      card.appendChild(time);
      card.appendChild(reward);
      card.appendChild(rating);

      grid.appendChild(card);
    });
  }

  async function loadSurveys() {
    showStatus('Finding surveys for you...', false);

    try {
      var response = await fetch('/api/cpx-surveys', {
        credentials: 'same-origin',
        cache: 'no-store'
      });

      var data = await response.json();

      if (!response.ok) {
        throw new Error(data.error || 'provider_unavailable');
      }

      surveys = Array.isArray(data.surveys)
        ? data.surveys
        : [];

      renderSurveys();

    } catch (error) {
      if (surveys.length) {
        status.hidden = true;
        return;
      }

      var message = error.message === 'public_ip_required'
        ? 'Live survey matching requires a public visitor IP.'
        : 'Surveys could not be loaded right now.';

      showStatus(message, true);
    }
  }

  loadSurveys();

  setInterval(loadSurveys, 120000);
})();
</script>





<style>
.sc-cpx-overlay {
  position: fixed;
  inset: 0;
  z-index: 999999;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: rgba(2,6,23,.75);
  backdrop-filter: blur(5px);
}

.sc-cpx-popup {
  position: relative;
  width: 100%;
  max-width: 400px;
  padding: 36px 26px 28px;
  text-align: center;
  background: #182338;
  border: 1px solid #34445c;
  border-radius: 22px;
  box-shadow: 0 25px 70px rgba(0,0,0,.5);
  animation: scCpxAppear .3s ease-out;
}

@keyframes scCpxAppear {
  from { opacity: 0; transform: translateY(15px) scale(.95); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}

.sc-cpx-close {
  position: absolute;
  top: 12px;
  right: 15px;
  background: transparent;
  border: none;
  color: #94a3b8;
  font-size: 26px;
  cursor: pointer;
}

.sc-cpx-icon {
  font-size: 42px;
  color: #fbbf24;
  margin-bottom: 14px;
}

.sc-cpx-heading {
  font-size: 23px;
  font-weight: 800;
  color: white;
  margin-bottom: 10px;
}

.sc-cpx-description {
  font-size: 14px;
  line-height: 1.6;
  color: #cbd5e1;
}

.sc-cpx-reward {
  margin-top: 15px;
  font-size: 30px;
  font-weight: 900;
  color: #22c55e;
}

.sc-cpx-timer {
  height: 3px;
  margin-top: 24px;
  background: #374151;
  border-radius: 10px;
  overflow: hidden;
}

.sc-cpx-timer-fill {
  height: 100%;
  background: #fbbf24;
  animation: scCpxTimer 5s linear forwards;
}

@keyframes scCpxTimer {
  from { width: 100%; }
  to { width: 0; }
}
</style>




<script>
(function () {
  var params = new URLSearchParams(window.location.search);
  var messageId = params.get('cpx_message_id');

  if (!messageId) return;
  if (!/^[a-zA-Z0-9_-]{1,150}$/.test(messageId)) return;

  params.delete('cpx_message_id');
  window.history.replaceState(
    null,
    '',
    window.location.pathname +
      (params.toString() ? '?' + params.toString() : '') +
      window.location.hash
  );

  var overlay = document.createElement('div');
  overlay.className = 'sc-cpx-overlay';

  var popup = document.createElement('div');
  popup.className = 'sc-cpx-popup';

  var closeBtn = document.createElement('button');
  closeBtn.className = 'sc-cpx-close';
  closeBtn.type = 'button';
  closeBtn.textContent = '×';
  closeBtn.setAttribute('aria-label', 'Close popup');

  var icon = document.createElement('div');
  icon.className = 'sc-cpx-icon';
  icon.innerHTML = '<i class="fa-solid fa-clock"></i>';

  var heading = document.createElement('div');
  heading.className = 'sc-cpx-heading';
  heading.textContent = 'Checking Survey Result';

  var description = document.createElement('div');
  description.className = 'sc-cpx-description';
  description.textContent = 'Checking your reward...';

  var reward = document.createElement('div');
  reward.className = 'sc-cpx-reward';

  var timer = document.createElement('div');
  timer.className = 'sc-cpx-timer';

  var timerFill = document.createElement('div');
  timerFill.className = 'sc-cpx-timer-fill';
  timer.appendChild(timerFill);

  popup.append(closeBtn, icon, heading, description, reward, timer);
  overlay.appendChild(popup);
  document.body.appendChild(overlay);

  var pollTimer = null;
  var closeTimer = null;
  var attempts = 0;
  var finished = false;

  function closePopup() {
    finished = true;
    clearInterval(pollTimer);
    clearTimeout(closeTimer);
    overlay.remove();
  }

  closeBtn.addEventListener('click', closePopup);

  function showResult(title, message, amount) {
    if (finished) return;
    finished = true;

    clearInterval(pollTimer);

    heading.textContent = title;
    description.textContent = message;
    reward.textContent = amount || '';

    icon.innerHTML =
      '<i class="fa-solid fa-circle-check"></i>';

    closeTimer = setTimeout(closePopup, 5000);
  }

  var started = 0;

  try {
    started = Number(
      localStorage.getItem('sc-cpx-survey-started') || 0
    );
  } catch (e) {}

  async function checkResult() {
    if (finished || document.hidden || !document.hasFocus()) return;

    attempts++;

    try {
      var response = await fetch('/api/notifications', {
        credentials: 'same-origin',
        cache: 'no-store'
      });

      if (!response.ok) throw new Error('Request failed');

      var notifications = await response.json();

      if (!Array.isArray(notifications)) {
        throw new Error('Invalid response');
      }

      var match = notifications.find(function (item) {
        var created = Date.parse(item.created_at || '');
        var title = String(item.title || '');

        return started > 0 &&
          created >= started &&
          (
            title === 'Survey completed' ||
            title === 'Survey screened out bonus'
          );
      });

      if (match) {
        var bonus = match.title === 'Survey screened out bonus';

        var amountMatch = String(match.body || '').match(
          /\$([0-9]+(?:\.[0-9]{1,2})?)/
        );

        var amountText = amountMatch
          ? '+$' + Number(amountMatch[1]).toFixed(2)
          : '';

        showResult(
          bonus ? 'Survey Screened Out!' : 'Survey Completed!',
          bonus
            ? "You've earned a small bonus!"
            : 'Your reward has been added to your balance!',
          amountText
        );

        return;
      }
    } catch (error) {
      console.error('Survey result check:', error);
    }

    if (attempts >= 10) {
      showResult(
        'Result Not Yet Confirmed',
        'Your balance will update if a reward is confirmed.',
        ''
      );
    }
  }

  pollTimer = setInterval(checkResult, 2000);
  checkResult();
})();
</script>



      </div>
    </div>

    <div class="earn-bottom-fill"></div>

    <div class="earn-footer-content">
      <div class="earn-footer-inner">

        <div class="footer-brand">
          <div class="footer-logo"><span class="white">Survey</span><span class="accent">Cash</span></div>

          <div class="footer-brand-text">
            SurveyCash is built to make earning simple. Complete surveys, explore offers and turn your time online into real rewards with quick payouts.
          </div>

          <div class="footer-trust">
            <a href="https://www.trustpilot.com/review/surveycash.website" target="_blank" class="footer-trust-link">
              <span>Rate us on Trustpilot</span>
              <img src="/img/trustpilot-mission.png" class="footer-trust-img">
            </a>
          </div>
        </div>

        <div class="footer-col">
          <div class="footer-col-title">SurveyCash</div>
          <a href="/surveys" class="footer-link">Surveys</a>
<a href="/games" class="footer-link">Games</a>
          <a href="/cashout" class="footer-link">Cash Out</a>
          <a href="/support" class="footer-link">Support</a>
        </div>

        <div class="footer-col">
          <div class="footer-col-title">Help</div>
          <a href="/support" class="footer-link">FAQ</a>
          <a href="/support" class="footer-link">Contact</a>
        </div>

        <div class="footer-col legal">
          <div class="footer-col-title">Info</div>
          <a href="/terms" class="footer-link">Terms</a>
          <a href="/privacy" class="footer-link">Privacy</a>
        </div>

        <div class="footer-col social">
          <div class="footer-col-title">Social</div>
          <a href="https://www.tiktok.com/@surveycashh?lang=da" target="_blank" rel="noopener noreferrer" class="footer-link">TikTok</a>
          <a href="https://x.com/SurveyCashh" target="_blank" rel="noopener noreferrer" class="footer-link">X</a>
        </div>

      </div>
    </div>
  </div>
  `;

  return res.send(
    page(
      req,
      'Surveys — SurveyCash',
      '/surveys',
      bodyHtml,
    ),
  );
});




app.get('/earn2', async (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  const bodyHtml = `
    <style>
      html, body{
        background:#111827;
        font-family:'Inter',system-ui,sans-serif;
      }

      main{
        max-width:none !important;
        margin:0 !important;
        padding:0 !important;
        background:#111827;
      }

      .earn2-layout{
        display:grid;
        grid-template-columns:260px 1fr;
        min-height:calc(100vh - 64px);
      }

      .sidebar{
        background:#151c2e;
        border-right:1px solid rgba(255,255,255,.08);
      }

      .sidebar-inner{
        padding:24px 16px;
      }

      .side-link{
        display:flex;
        align-items:center;
        gap:14px;
        height:56px;
        padding:0 18px;
        margin-bottom:10px;
        border-radius:13px;
        color:#f3f4f6;
        text-decoration:none;
        font-size:17px;
        font-weight:600;
        letter-spacing:-0.01em;
        transition:all .18s ease;
      }

      .side-link:hover{
        background:#20293b;
      }

      .side-link.active{
        background:linear-gradient(90deg,#8d6508,#62450f);
        color:#fbbf24;
      }

      .side-icon{
        width:24px;
        height:24px;
        flex-shrink:0;
        stroke:currentColor;
        fill:none;
        stroke-width:1.8;
        stroke-linecap:round;
        stroke-linejoin:round;
      }

      .content{
        background:#111827;
        padding:40px 44px 70px;
        overflow:hidden;
      }

      .hero{
        margin-bottom:54px;
      }

      .hero h1{
        margin:0;
        color:#fff;
        font-size:44px;
        line-height:1.16;
        letter-spacing:-.04em;
      }

      .hero h1 span{
        color:#fbbf24;
      }

      .hero p{
        margin:12px 0 0;
        color:#e5e7eb;
        font-size:18px;
      }

      .partners-section{
        margin-top:42px;
      }

      .partners-section h2{
        margin:0 0 16px;
        color:#fff;
        font-size:28px;
        line-height:1;
        letter-spacing:-.03em;
      }

      .partner-cards{
        display:grid;
        grid-template-columns:repeat(6, 170px);
        gap:12px;
      }

      .partner-card{
        position:relative;
        height:180px;
        border-radius:12px;
        background:
          radial-gradient(circle at top left, rgba(255,255,255,.04), transparent 45%),
          rgba(18,24,40,.92);
        border:1px solid rgba(255,255,255,.07);
        background-clip:padding-box;
        display:flex;
        align-items:center;
        justify-content:center;
        text-decoration:none;
        overflow:hidden;
        color:#cbd5e1;
        font-weight:800;
        transition:transform .15s ease, border-color .15s ease, background .15s ease;
      }

      .partner-card:hover{
        transform:translateY(-2px);
        border-color:rgba(255,255,255,.13);
        background:
          radial-gradient(circle at top left, rgba(255,255,255,.06), transparent 45%),
          rgba(24,32,52,.98);
      }

      .partner-card span{
        position:relative;
        z-index:2;
        padding:7px 12px;
        border-radius:8px;
        background:#1b2335;
        border:1px solid rgba(255,255,255,.08);
        font-size:12px;
      }

      .partner-card img{
        position:relative;
        z-index:2;
        max-width:110px;
        max-height:34px;
        width:auto;
        height:auto;
        display:block;
      }

      .cpx-card,
      .polltastic-card{
        background:
          radial-gradient(circle at top left, rgba(255,255,255,.04), transparent 45%),
          rgba(18,24,40,.92);
      }

      .cpx-bg,
      .polltastic-bg{
        position:absolute;
        inset:0;
        pointer-events:none;
        z-index:1;
      }

      .cpx-bg{
        background:
          linear-gradient(
            to top,
            rgba(34,197,94,.34) 0%,
            rgba(34,197,94,.18) 28%,
            rgba(34,197,94,.07) 52%,
            rgba(34,197,94,.02) 72%,
            transparent 100%
          );
      }

      .polltastic-bg{
        background:
          linear-gradient(
            to top,
            rgba(236,72,153,.30) 0%,
            rgba(236,72,153,.16) 28%,
            rgba(236,72,153,.06) 52%,
            rgba(236,72,153,.02) 72%,
            transparent 100%
          );
      }

      .polltastic-card img{
        max-width:116px;
        max-height:34px;
      }

      .earn2-footer{
        width:100%;
        margin-top:0;
        background:#151c2e;
        border-top:1px solid rgba(255,255,255,.04);
      }

      .earn2-footer-inner{
        padding:26px 36px;
        display:grid;
        grid-template-columns:1.7fr 1fr 1fr 1fr;
        gap:36px;
        box-sizing:border-box;
      }

      .footer-brand{
        display:flex;
        flex-direction:column;
        align-items:flex-start;
      }

      .footer-logo{
        font-size:22px;
        font-weight:900;
        line-height:1;
        color:#fff;
        margin-bottom:18px;
      }

      .footer-logo .white{ color:#fff; }
      .footer-logo .accent{ color:#fbbf24; }

      .footer-brand-text{
        max-width:380px;
        color:rgba(255,255,255,.62);
        font-size:14px;
        line-height:1.55;
        margin-bottom:18px;
      }

      .footer-trust-link{
        display:flex;
        align-items:center;
        gap:10px;
        color:#fff;
        text-decoration:none;
        font-size:12px;
        font-weight:700;
      }

      .footer-trust-img{
        height:42px;
        width:auto;
        display:block;
      }

      .footer-col-title{
        color:#fbbf24;
        font-size:16px;
        font-weight:900;
        margin:0 0 22px;
      }

      .footer-link{
        display:block;
        color:#fff;
        text-decoration:none;
        font-size:15px;
        font-weight:700;
        margin-bottom:22px;
        opacity:.95;
      }

      .footer-link:hover{
        opacity:1;
      }
    </style>
    <div class="earn2-layout">
      <aside class="sidebar">
        <div class="sidebar-inner">

          <a href="/" class="side-link active">
            <svg class="side-icon" viewBox="0 0 24 24">
              <circle cx="12" cy="12" r="7"/>
              <path d="M12 8v8"/>
              <path d="M15 10c-.7-.8-1.8-1.2-3-1.2-1.7 0-2.8.8-2.8 2 0 1.3 1.1 1.8 2.8 2.1 1.8.4 2.8.8 2.8 2.1 0 1.3-1.2 2.1-3.1 2.1-1.4 0-2.5-.5-3.3-1.3"/>
            </svg>
            <span>Earn</span>
          </a>

          <a href="#" class="side-link">
            <svg class="side-icon" viewBox="0 0 24 24">
              <path d="M6 12h4"/>
              <path d="M8 10v4"/>
              <path d="M15 11h.01"/>
              <path d="M18 13h.01"/>
              <path d="M7 8h10a5 5 0 0 1 4.6 7l-.5 1.4A3 3 0 0 1 18.3 18h-.6a3 3 0 0 1-2.1-.9l-.7-.7h-5.8l-.7.7a3 3 0 0 1-2.1.9h-.6a3 3 0 0 1-2.8-1.9L2.4 15A5 5 0 0 1 7 8z"/>
            </svg>
            <span>My Games</span>
          </a>

          <a href="/cashout" class="side-link">
            <svg class="side-icon" viewBox="0 0 24 24">
              <rect x="3" y="7" width="18" height="12" rx="2"/>
              <path d="M3 10h18"/>
              <path d="M7 15h4"/>
              <path d="M17 13l2 2 2-2"/>
              <path d="M19 11v4"/>
            </svg>
            <span>Cash Out</span>
          </a>

          <a href="/support" class="side-link">
            <svg class="side-icon" viewBox="0 0 24 24">
              <path d="M20 11.5c0 4.2-3.6 7.5-8 7.5H8l-4 2 1.3-3.8A7.4 7.4 0 0 1 4 11.5C4 7.4 7.6 4 12 4s8 3.4 8 7.5z"/>
              <circle cx="9" cy="11.5" r=".7"/>
              <circle cx="12" cy="11.5" r=".7"/>
              <circle cx="15" cy="11.5" r=".7"/>
            </svg>
            <span>Support</span>
          </a>

          <a href="#" class="side-link">
            <svg class="side-icon" viewBox="0 0 24 24">
              <path d="M8 21h8"/>
              <path d="M12 17v4"/>
              <path d="M7 4h10v5a5 5 0 0 1-10 0V4z"/>
              <path d="M5 6H3v2a4 4 0 0 0 4 4"/>
              <path d="M19 6h2v2a4 4 0 0 1-4 4"/>
            </svg>
            <span>Leaderboard</span>
          </a>

          <a href="/account" class="side-link">
            <svg class="side-icon" viewBox="0 0 24 24">
              <circle cx="12" cy="8" r="4"/>
              <path d="M4 21a8 8 0 0 1 16 0"/>
            </svg>
            <span>Profile</span>
          </a>

        </div>
      </aside>

      <div class="content">

        <section class="hero">
          <h1>Explore offers and<br>earn <span>rewards</span></h1>
          <p>Complete surveys, try apps, play games and more to earn cash.</p>
        </section>

        <section class="partners-section">
          <h2>Offers</h2>

          <div class="partner-cards">
            <div class="partner-card"><span>Coming soon</span></div>
            <div class="partner-card"><span>Coming soon</span></div>
            <div class="partner-card"><span>Coming soon</span></div>
            <div class="partner-card"><span>Coming soon</span></div>
            <div class="partner-card"><span>Coming soon</span></div>
            <div class="partner-card"><span>Coming soon</span></div>
          </div>
        </section>

        <section class="partners-section">
          <h2>Surveys</h2>

          <div class="partner-cards">
            <a href="/surveys/cpx" class="partner-card cpx-card">
              <div class="cpx-bg"></div>
              <img src="/partners/cpx.png" alt="CPX Research">
            </a>

            <a href="/surveys/ayet" class="partner-card polltastic-card">
              <div class="polltastic-bg"></div>
              <img src="/partners/polltastic.png" alt="Polltastic">
            </a>

            <div class="partner-card"><span>Coming soon</span></div>
            <div class="partner-card"><span>Coming soon</span></div>
          </div>
        </section>

      </div>
    </div>
    <footer class="earn2-footer">
      <div class="earn2-footer-inner">

        <div class="footer-brand">
          <div class="footer-logo">
            <span class="white">Survey</span><span class="accent">Cash</span>
          </div>

          <div class="footer-brand-text">
            SurveyCash is built to make earning simple.
            Complete surveys, explore offers and turn your
            time online into real rewards with quick payouts.
          </div>

          <a href="https://www.trustpilot.com/review/surveycash.website"
   target="_blank"
   rel="noopener noreferrer"
   class="footer-trust-link">
            <span>Rate us on Trustpilot</span>
            <img
  class="footer-trust-img"
  src="/img/trustpilot-mission.png"
  alt="Trustpilot">
          </a>
        </div>

        <div class="footer-col">
          <h4 class="footer-col-title">Help</h4>
          <a class="footer-link" href="/support">FAQ</a>
          <a class="footer-link" href="/support">Contact</a>
        </div>

        <div class="footer-col">
          <h4 class="footer-col-title">Info</h4>
          <a class="footer-link" href="/terms">Terms</a>
          <a class="footer-link" href="/privacy">Privacy</a>
        </div>

        <div class="footer-col">
          <h4 class="footer-col-title">Social</h4>
          <a class="footer-link" href="#">TikTok</a>
          <a class="footer-link" href="#">X</a>
        </div>

      </div>
    </footer>
  `;

  return res.send(
    page(
      req,
      'Earn 2 — SurveyCash',
      '/earn2',
      bodyHtml
    )
  );
});



app.get('/ping', (req, res) => {
  res.send('ok');
});

// --------- Account / profil-side (ny version) ----------
app.get('/account', (req, res) => {
  const user = getUserFromReq(req);
  if (!user) return res.redirect('/');

  // sikre felter
  user.username =
    user.username || (user.email ? user.email.split('@')[0] : 'User');
  user.usernameChangedAt = user.usernameChangedAt || 0;
  user.passwordChangedAt = user.passwordChangedAt || 0;

  const displayName = String(user.username);
  const avatarInitial = displayName.trim().charAt(0).toUpperCase();

  const created = user.createdAt ? new Date(user.createdAt) : new Date();
  const joinedDate = created.toLocaleDateString('en-US', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });

  const totalEarnedCents =
    typeof user.totalEarnedCents === 'number'
      ? user.totalEarnedCents
      : user.balanceCents || 0;
  const lifetimeEarned = (totalEarnedCents / 100).toFixed(2);
  const completedSurveys =
    typeof user.completedSurveys === 'number' ? user.completedSurveys : 0;
  const completedOffers =
    typeof user.completedOffers === 'number' ? user.completedOffers : 0;

  // 7-dages regel for brugernavn
  const MS_PER_DAY = 24 * 60 * 60 * 1000;
  const SEVEN_DAYS_MS = 7 * MS_PER_DAY;
  const now = Date.now();
  const sinceUsernameChange = now - (user.usernameChangedAt || 0);
  const canChangeUsername =
    user.usernameChangedAt === 0 || sinceUsernameChange >= SEVEN_DAYS_MS;
  const daysLeftToChange = canChangeUsername
    ? 0
    : Math.ceil((SEVEN_DAYS_MS - sinceUsernameChange) / MS_PER_DAY);

const nameNoteText = canChangeUsername
  ? 'You can change your username every 7 days.'
  : `You cannot change your username right now. You can change it again in ${daysLeftToChange} day${daysLeftToChange !== 1 ? 's' : ''}.`;

// 7-dages regel for password (samme logik)
const sincePasswordChange = now - (user.passwordChangedAt || 0);
const canChangePassword =
  user.passwordChangedAt === 0 || sincePasswordChange >= SEVEN_DAYS_MS;
const daysLeftPassword = canChangePassword
  ? 0
  : Math.ceil((SEVEN_DAYS_MS - sincePasswordChange) / MS_PER_DAY);

const passwordNoteText = canChangePassword
  ? 'You can change your password every 7 days.'
  : `You cannot change your password right now. You can change it again in ${daysLeftPassword} day${daysLeftPassword !== 1 ? 's' : ''}.`;

  // icons
  const svgDollar = `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M12 1v2m0 18v2M17 5.5c-1-1-2.5-1.5-5-1.5s-4 .5-5 1.5M7 18.5c1 1 2.5 1.5 5 1.5s4-.5 5-1.5M12 7v10" fill="currentColor"/></svg>`;
  const svgCheck = `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M20.3 6.3l-11 11-5.6-5.6L6 10l4.7 4.7L18.6 5.9z" fill="currentColor"/></svg>`;
  const svgStar = `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="M12 2.6l2.6 5.3 5.9.9-4.3 4.2 1 5.9L12 16.9 6.8 19.8l1-5.9L3.6 9.7l5.9-.9z" fill="currentColor"/></svg>`;

const accountClientScript = `
<script>
(function () {
window.toggleAccountSection = function (kind) {
  var card = document.getElementById(kind + '-settings-card');
  if (!card) return;
  card.classList.toggle('open');

  // hvis vi lukker password-menuen → fjern fejl/klar input
  if (kind === 'password' && !card.classList.contains('open')) {
    clearPwError(); // sørger for at "Wrong password" bliver væk
  }
};


  var pwErrorEl = document.getElementById('acct-password-error');

  function showPwError(msg) {
    if (!pwErrorEl) return;
    pwErrorEl.textContent = msg;
    pwErrorEl.style.display = 'block';
  }

  function clearPwError() {
    if (!pwErrorEl) return;
    pwErrorEl.textContent = '';
    pwErrorEl.style.display = 'none';
  }

  // frontend password-validering
var pwForm = document.getElementById('form-change-password');
if (pwForm) {
  pwForm.addEventListener('submit', function (e) {
    clearPwError();

    var oldp = document.getElementById('old-password').value || '';
    var newp = document.getElementById('new-password').value || '';
    var newp2 = document.getElementById('new-password-2').value || '';

    // UDEN old password → stop her
    if (!oldp) {
      e.preventDefault();
      showPwError('Please enter your current password.');
      return;
    }

    // UDEN gyldigt nyt password → stop her
    if (newp.length < 6) {
      e.preventDefault();
      showPwError('New password must be at least 6 characters.');
      return;
    }

    // ⚠️ Vi TJEKKER IKKE MISMATCH HER!
    // Mismatch håndteres på serveren → der kan vi prioritere "Wrong password"

  });
}

  // læs evt. server-fejl fra URL (?pwError=...)
  var params = new URLSearchParams(window.location.search);
  var pwErr = params.get('pwError');
  if (pwErr) {
    var msg = '';
    if (pwErr === 'badpass') {
      msg = 'Wrong password.';
    } else if (pwErr === 'mismatch') {
      msg = 'The new passwords do not match.';
    } else if (pwErr === 'short') {
      msg = 'New password must be at least 6 characters.';
    } else if (pwErr === 'cooldown') {
      msg = 'You can only change your password once every 7 days.';
    } else if (pwErr === 'missingold') {
      msg = 'Please enter your current password.';
    } else if (pwErr === 'unknown') {
      msg = 'Something went wrong. Please try again.';
    }

    if (msg) {
      // sørg for at password-kortet er åbent
      var pwCard = document.getElementById('password-settings-card');
      if (pwCard) pwCard.classList.add('open');
      showPwError(msg);
    }

    // fjern pwError fra URL så den ikke bliver hængende ved refresh
    window.history.replaceState(null, '', window.location.pathname);
  }
})();
</script>
`;


  const extraCss = `
<style>
  /* LIFT WHOLE ACCOUNT PAGE A BIT UP */
  main, .page-main, .page-inner {
    margin-top: -20px !important; /* move everything up a bit */
  }

  h1 {
    margin-top: 8px; /* title closer to navbar */
  }

  .account-wrap {
    margin-top: 4px; /* profile card closer to "Account" */
  }

  /* ------------ SETTINGS CARDS (under profile) ------------ */
  .account-settings {
    max-width: 1100px;
    margin: 28px auto 20px; /* some space above, less at bottom so less scrolling */
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .account-settings-card {
    background:
      linear-gradient(
        145deg,
        rgba(35, 43, 61, 0.55) 0%,
        rgba(20, 26, 40, 0.60) 60%,
        rgba(12, 16, 26, 0.70) 100%
      ),
      radial-gradient(
        circle at 0% 0%,
        rgba(251, 191, 36, 0.06),
        transparent 55%
      );
    border-radius: 16px;
    border: 1px solid rgba(255, 255, 255, 0.04);
    box-shadow: 0 18px 50px rgba(0,0,0,0.60);
    padding: 18px 24px;
    transition: box-shadow 0.2s ease, transform 0.15s ease, background 0.2s ease;
  }

  .account-settings-card:hover {
    background:
      linear-gradient(
        145deg,
        rgba(45, 55, 78, 0.65) 0%,
        rgba(25, 32, 48, 0.68) 60%,
        rgba(15, 20, 32, 0.75) 100%
      ),
      radial-gradient(
        circle at 0% 0%,
        rgba(251, 191, 36, 0.08),
        transparent 55%
      );
    transform: translateY(-2px);
    box-shadow: 0 22px 60px rgba(0,0,0,0.70);
  }

  .account-settings-row {
    display: flex;
    align-items: center;
    gap: 18px;
  }

  .settings-label {
    width: 110px;
    font-size: 13px;
    color: #9ca3af;
  }

  .settings-main {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .settings-value {
    font-size: 15px;
    font-weight: 600;
    color: #e5e7eb;
  }

  .settings-note {
    font-size: 12px;
    color: #9ca3af;
  }

  .settings-error {
    font-size: 12px;
    color: #fca5a5;      /* rødlig tekst */
    margin-top: 4px;
  }


  .settings-right {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .settings-right span {
    font-size: 12px;
    color: #9ca3af;
  }

.settings-btn {
    background: none !important;
    border: none !important;
    box-shadow: none !important;
    color: #ffffff !important;
    font-weight: 700;
    font-size: 14px;
    cursor: pointer;
    padding: 0; /* ingen knap-padding → ren tekst */
}
.settings-btn:hover {
    text-decoration: underline; /* valgfrit når man hover */
}

  .settings-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
    box-shadow: 0 0 0 1px rgba(148,163,184,0.4);
    background: #4b5563;
    color: #e5e7eb;
    border-color: #4b5563;
  }

  .settings-form {
    display: none;
    margin-top: 12px;
    padding-top: 12px;
    border-top: 1px solid #1f2937;
    flex-wrap: wrap;
    gap: 10px;
  }

  .account-settings-card.open .settings-form {
    display: flex;
  }

 .settings-form-group {
    min-width: 220px;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-right: 38px; /* større spacing */
}

.settings-form-group:last-of-type {
    margin-right: 0;
}

  .settings-form-label {
    font-size: 12px;
    color: #9ca3af;
  }

 .settings-form .field-input {
    width: 260px; /* kortere og pænere */
    padding: 8px 12px;
    border-radius: 6px;
    border: 1px solid #1f2937; 
    background: #2c3443;
    color: #e5e7eb;
    font-size: 14px;
    outline: none;
}

.settings-form .field-input:hover {
    border-color: #374151;
}

.settings-form .field-input:focus {
    border-color: #facc15; 
    background: #323a4c;
}

 .settings-form-actions {
    flex: 1;                    /* skub mod højre */
    display: flex;
    align-items: center;        /* vertikal midt */
    justify-content: flex-end;  /* helt ude til højre */
    margin-top: 0;
}

  @media (max-width: 900px) {
    .account-settings-row {
      flex-direction: column;
      align-items: flex-start;
    }
    .settings-label {
      width: auto;
    }
    .settings-right {
      width: 100%;
      justify-content: space-between;
    }
  }
</style>
  `;

  const accountHtml = `
    <h1>Account</h1>

    <!-- TOP: profile + stats -->
    <section class="account-wrap">
      <div class="account-main-card">
        <div class="account-avatar-big">
          <span>${avatarInitial}</span>
        </div>
        <div class="account-main-info">
          <div class="account-main-name">${escapeHtml(displayName)}</div>
          <div class="account-main-joined">Joined ${escapeHtml(joinedDate)}</div>
          <div class="account-main-email">${escapeHtml(user.email || '')}</div>
        </div>
      </div>

      <div class="account-stat-grid">
        <div class="account-stat-card">
          <div class="account-stat-label-row">
            <div class="account-stat-icon">${svgDollar}</div>
            <span>Total earnings</span>
          </div>
          <div class="account-stat-value">$ ${lifetimeEarned}</div>
        </div>

        <div class="account-stat-card">
          <div class="account-stat-label-row">
            <div class="account-stat-icon account-stat-icon-alt">${svgCheck}</div>
            <span>Completed surveys</span>
          </div>
          <div class="account-stat-value">${completedSurveys}</div>
        </div>

        <div class="account-stat-card">
          <div class="account-stat-label-row">
            <div class="account-stat-icon account-stat-icon-alt">${svgStar}</div>
            <span>Completed offers</span>
          </div>
          <div class="account-stat-value">${completedOffers}</div>
        </div>
      </div>
    </section>

    <!-- BOTTOM: three separate settings cards -->
    <section class="account-settings">

      <!-- Name card -->
      <div class="account-settings-card" id="name-settings-card">
        <div class="account-settings-row">
          <div class="settings-label">Name</div>
          <div class="settings-main">
            <div class="settings-value">${escapeHtml(displayName)}</div>
            <div class="settings-note" id="acct-username-note">${escapeHtml(nameNoteText)}</div>
          </div>
        </div>

      </div>

      <!-- Password card -->
      <div class="account-settings-card" id="password-settings-card">
        <div class="account-settings-row">
          <div class="settings-label">Password</div>
          <div class="settings-main">
  <div class="settings-value">********</div>
  <div class="settings-note">${escapeHtml(passwordNoteText)}</div>
  <div class="settings-error" id="acct-password-error" style="display:none;"></div>
</div>
<div class="settings-right">
  <button
    class="settings-btn"
    type="button"
    id="acct-password-btn"
    ${canChangePassword ? '' : 'disabled'}
    onclick="toggleAccountSection('password')"
  >
    Change password
  </button>
</div>

        </div>

        <form
          id="form-change-password"
          class="settings-form"
          action="/account/change-password"
          method="POST"
        >
          <div class="settings-form-group">
            <label class="settings-form-label" for="old-password">Current password</label>
            <input
              id="old-password"
              name="oldPassword"
              type="password"
              class="field-input"
              placeholder="Current password"
            />
          </div>
          <div class="settings-form-group">
            <label class="settings-form-label" for="new-password">
              New password (min. 6 characters)
            </label>
            <input
              id="new-password"
              name="newPassword"
              type="password"
              class="field-input"
              placeholder="New password"
            />
          </div>
          <div class="settings-form-group">
            <label class="settings-form-label" for="new-password-2">Repeat new password</label>
            <input
              id="new-password-2"
              name="newPassword2"
              type="password"
              class="field-input"
              placeholder="Repeat new password"
            />
          </div>
          <div class="settings-form-actions">
            <button class="settings-btn" type="submit">Save password</button>
          </div>
        </form>
      </div>

      <!-- Email card (info only) -->
      <div class="account-settings-card" id="email-settings-card">
        <div class="account-settings-row">
          <div class="settings-label">Email</div>
          <div class="settings-main">
            <div class="settings-value">${escapeHtml(user.email || '')}</div>
            <div class="settings-note">Registered email address.</div>
          </div>
        </div>
      </div>

    </section>

    ${accountClientScript}
  `;

  res.send(
    page(
      req,
      'Account — SurveyCash',
      '/account',
      extraCss + accountHtml
    )
  );
});



// ---------- Privacy Policy ----------
app.get('/privacy', (req, res) => {
  res.send(`
    <html>
      <head>
        <title>Privacy Policy - SurveyCash</title>
        <style>
          body { font-family: Arial; padding: 40px; background:#0f172a; color:#e5e7eb; line-height:1.6; }
          h1 { color:#facc15; }
          h3 { color:#facc15; margin-top:28px; }
          p { max-width:800px; }
        </style>
      </head>
      <body>
        <h1>Privacy Policy</h1>

        <p><strong>Last updated: December 2026</strong></p>

        <p>
        SurveyCash respects your privacy and is committed to protecting your personal information.
        </p>

        <h3>Information We Collect</h3>
        <p>
        We may collect basic information such as email address, IP address, device information,
        browser information, and usage data to operate the platform, prevent fraud, and ensure
        proper reward attribution.
        </p>

        <h3>How We Use Information</h3>
        <p>
        The information collected may be used to operate the SurveyCash platform,
        verify user activity, prevent fraudulent behavior, process rewards and payouts,
        and communicate with users regarding their accounts.
        </p>

        <h3>Third-Party Services</h3>
        <p>
        SurveyCash works with third-party survey and offer providers. These partners may
        collect additional data according to their own privacy policies when users
        participate in surveys or offers.
        </p>

        <h3>Data Protection</h3>
        <p>
        We take reasonable measures to protect user data from unauthorized access,
        misuse, or disclosure.
        </p>

        <h3>Data Sharing</h3>
        <p>
        SurveyCash does not sell personal information. Limited information may be shared
        with trusted partners only when necessary to provide surveys, offers, or rewards.
        </p>

        <h3 id="cookies">Cookies and optional analytics</h3>
        <p>We use essential cookies for sign-in and account verification. SurveyCash works even if you decline analytics.</p>
        <p>With your permission, Google Analytics measures visits to our home, Surveys and Games pages, repeat visits, device information and approximate location. Google processes this information to provide usage reports. We configure page views to exclude URL parameters and do not send your account email, survey answers or payout details as analytics events.</p>
        <p>We remember your choice in this browser for 180 days using local storage. Analytics cookies (_ga and _ga_*) are set for up to 180 days. Choose Decline in Cookie settings to withdraw consent and remove these cookies in this browser. This does not erase previously collected data.
        <a href="https://policies.google.com/technologies/partner-sites" style="color:#fbbf24" rel="noreferrer">How Google uses data</a>.</p>
        ${analyticsControls()}

        <h3>Policy Updates</h3>
        <p>
        This Privacy Policy may be updated from time to time. Continued use of the
        platform after updates indicates acceptance of the revised policy.
        </p>

        <h3>Contact</h3>
        <p>
        contact@surveycash.website
        </p>
      </body>
    </html>
  `);
});


// ---------- Terms of Service ----------
app.get('/terms', (req, res) => {
  res.send(`
    <html>
      <head>
        <title>Terms of Service - SurveyCash</title>
        <style>
          body { font-family: Arial; padding: 40px; background:#0f172a; color:#e5e7eb; line-height:1.6; }
          h1 { color:#facc15; }
          h3 { color:#facc15; margin-top:28px; }
          p { max-width:800px; }
        </style>
      </head>
      <body>
        <h1>Terms of Service</h1>

        <p><strong>Last updated: March 2026</strong></p>

        <p>
        By accessing or using SurveyCash, you agree to comply with these Terms of Service.
        </p>

        <h3>Use of the Platform</h3>
        <p>
        SurveyCash allows users to earn rewards by completing surveys and partner offers.
        Users must provide accurate information and use the platform fairly and honestly.
        </p>

        <h3>Eligibility</h3>
        <p>
        Users must be at least 18 years old to use SurveyCash. Only one account per person
        is allowed. The use of VPNs, proxies, bots, or multiple accounts to manipulate
        rewards is strictly prohibited.
        </p>

        <h3>Rewards and Credits</h3>
        <p>
        Rewards are granted only after confirmation from our survey and offer partners.
        SurveyCash reserves the right to adjust or revoke rewards if partner validation
        fails or suspicious activity is detected.
        </p>

        <h3>Fraud and Abuse</h3>
        <p>
        Any attempt to manipulate surveys, offers, or the reward system may result in
        account suspension, termination, and loss of rewards. This includes the use of
        VPNs, bots, multiple accounts, or other fraudulent methods.
        </p>

        <h3>Third-Party Providers</h3>
        <p>
        SurveyCash works with third-party survey and offer providers. We are not responsible
        for survey availability, qualification decisions, offer availability, or technical
        issues originating from these partners.
        </p>

        <h3>Account Responsibility</h3>
        <p>
        Users are responsible for maintaining the security of their accounts and login
        credentials.
        </p>

        <h3>Changes to Terms</h3>
        <p>
        SurveyCash may update these Terms at any time. Continued use of the platform
        constitutes acceptance of the updated Terms.
        </p>

        <h3>Contact</h3>
        <p>
        contact@surveycash.website
        </p>
      </body>
    </html>
  `);
});


// ---------- Email verified landing (auto-login) ----------
app.get('/verified', (req, res) => {
  res.send(
    page(
      req,
      'Email verified — SurveyCash',
      '/',
      `
      <div style="max-width:720px;margin:40px auto;text-align:center;">
        <h1>Email verified ✅</h1>
        <p class="muted" id="status" style="opacity:.85;">Logging you in…</p>
        <p class="muted" id="hint" style="display:none;opacity:.85;">If nothing happens, go to the homepage and log in.</p>
        <button type="button" class="btn btn-signup" id="goHome" style="display:none;" onclick="location.href='/'">
          Go to Home
        </button>
      </div>

      <script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>
      <script>
        (async function () {
          const statusEl = document.getElementById('status');
          const hintEl = document.getElementById('hint');
          const btnEl = document.getElementById('goHome');

          try {
            const supabase = window.supabase.createClient(
              ${JSON.stringify(process.env.SUPABASE_URL || '')},
              ${JSON.stringify(process.env.SUPABASE_ANON_KEY || '')}
            );

            const url = window.location.href;

            if (url.includes('code=')) {
              await supabase.auth.exchangeCodeForSession(url);
            } else if (supabase.auth.getSessionFromUrl) {
              await supabase.auth.getSessionFromUrl({ storeSession: true });
            }

            const { data } = await supabase.auth.getSession();
            const access_token = data?.session?.access_token;
            if (!access_token) throw new Error('No session token after verify');

            const r = await fetch('/auth/finish', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              credentials: 'same-origin',
              body: JSON.stringify({ access_token })
            });

            const j = await r.json().catch(() => null);
            if (!r.ok || !j?.ok) throw new Error('Server finish failed');

           statusEl.textContent = 'Done! Redirecting…';
localStorage.setItem('surveycash:login', String(Date.now())); // 👈 HER
location.href = '/';
          } catch (e) {
            console.error(e);
            statusEl.textContent = 'Verified, but could not auto-log in.';
            hintEl.style.display = 'block';
            btnEl.style.display = 'inline-flex';
          }
        })();
      </script>
      `
    )
  );
});





// CPX survey list - SurveyCashWeb
const cpxSurveyListLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false
});

app.get('/api/cpx-surveys', cpxSurveyListLimiter, async (req, res) => {
  res.setHeader('Cache-Control', 'private, no-store');

  const user = getUserFromReq(req);

  if (!user || !user.id) {
    return res.status(401).json({
      error: 'login_required'
    });
  }

const forwardedIps = String(req.get('x-forwarded-for') || '')
  .split(',')
  .map(value => value.trim())
  .filter(Boolean);

let ip = String(
  forwardedIps.length >= 2
    ? forwardedIps[forwardedIps.length - 2]
    : req.ip || ''
).replace(/^::ffff:/, '');

  const privateIp =
    /^(127\.|10\.|192\.168\.|169\.254\.|0\.|::1$)/.test(ip) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip);

if (!ip || privateIp) {
  if (process.env.NODE_ENV !== 'production' && process.env.CPX_TEST_IP) {
    ip = process.env.CPX_TEST_IP;
  } else {
    return res.status(503).json({
      error: 'public_ip_required'
    });
  }
}

  const url = new URL(
    'https://live-api.cpx-research.com/api/get-surveys.php'
  );

  url.searchParams.set('app_id', CPX_APP_ID);
  url.searchParams.set('ext_user_id', String(user.id));
  url.searchParams.set('subid_1', '');
  url.searchParams.set('subid_2', '');
  url.searchParams.set('output_method', 'api');
  url.searchParams.set('ip_user', ip);
  url.searchParams.set(
    'user_agent',
    String(req.get('user-agent') || 'SurveyCash-Web')
  );
  url.searchParams.set('limit', '60');

  try {
    const upstream = await fetch(url.toString(), {
      headers: {
        accept: 'application/json'
      }
    });

    if (!upstream.ok) {
      return res.status(502).json({
        error: 'provider_unavailable'
      });
    }

    const payload = await upstream.json();

    if (payload?.status !== 'success') {
      return res.status(502).json({
        error: 'provider_unavailable'
      });
    }

    const surveys = (
      Array.isArray(payload.surveys) ? payload.surveys : []
    ).map(function (s) {
     // CPX payout is already the user's reward
// in the currency configured in CPX.
const rewardCents = Math.round(
  (Number(s.payout) || 0) * 100
);

      return {
        id: String(s.id || ''),
        minutes: s.loi !== null &&
         s.loi !== undefined &&
         String(s.loi).trim() !== '' &&
         Number.isFinite(Number(s.loi)) &&
         Number(s.loi) > 0
  ? Number(s.loi)
  : null,
        reward: rewardCents / 100,
        score: Number(s.quality_score ?? s.score) || 0,
        conversionRate: Number(s.conversion_rate) || 0,
        rating: Number(s.statistics_rating_avg) || 0,
        ratingCount: Number(s.statistics_rating_count) || 0,
        top: Number(s.top) === 1,
        href: String(s.href_new || s.href || '')
      };
    }).filter(function (s) {
      return s.id &&
        s.href.startsWith('https://') &&
        s.reward > 0;
    });

    return res.json({ surveys });

  } catch (error) {
    console.error('CPX survey list error:', error.message);

    return res.status(502).json({
      error: 'provider_unavailable'
    });
  }
});



app.get('/games', (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  const bodyHtml = `
    <style>
      .sc-games-placeholder {
        min-height: 65vh;
        display: flex;
        align-items: center;
        justify-content: center;
        flex-direction: column;
        text-align: center;
        padding: 40px 20px;
      }
      .sc-games-placeholder i {
        font-size: 42px;
        color: #fbbf24;
      }
      .sc-games-placeholder h1 {
        font-size: 26px;
        color: #fff;
        margin: 18px 0 8px;
      }
      .sc-games-placeholder p {
        color: #94a3b8;
      }
    </style>

    <div class="sc-games-placeholder">
      <i class="fa-solid fa-gamepad"></i>
      <h1>Games Coming Soon</h1>
      <p>We're working on bringing game rewards to SurveyCash.</p>
    </div>
  `;

  return res.send(
    page(req, 'Games — SurveyCash', '/games', bodyHtml)
  );
});


// CPX Message ID – vis CPX's officielle resultatbesked
app.get('/surveys/cpx-result-frame', (req, res) => {
  const user = getUserFromReq(req);

  if (!user || !user.id) {
    return res.status(401).send('Login required');
  }

  const messageId = String(req.query.message_id || '').trim();

  if (!/^[a-zA-Z0-9_-]{1,150}$/.test(messageId)) {
    return res.status(400).send('Invalid message ID');
  }

  const extUserId = String(user.id);

  const qs = new URLSearchParams({
    app_id: CPX_APP_ID,
    ext_user_id: extUserId,
    message_id: messageId
  });

  if (CPX_APP_SECURE_HASH) {
    qs.set(
      'secure_hash',
      md5(extUserId + '-' + CPX_APP_SECURE_HASH)
    );
  }

  if (user.username) {
    qs.set('username', String(user.username));
  }

  if (user.email) {
    qs.set('email', String(user.email));
  }

  res.setHeader('Cache-Control', 'no-store');

  return res.redirect(
    'https://offers.cpx-research.com/index.php?' + qs.toString()
  );
});


app.get('/surveys/cpx', (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  const user = getUserFromReq(req);
  if (!user) return res.redirect('/');

  const extUserId = String(user.id || user.email || '').trim();
  if (!extUserId) return res.redirect('/');

  const secureHash = CPX_APP_SECURE_HASH
    ? md5(`${extUserId}-${CPX_APP_SECURE_HASH}`)
    : '';

  const qs = new URLSearchParams({
    app_id: CPX_APP_ID,
    ext_user_id: extUserId,
  });

  if (secureHash) qs.set('secure_hash', secureHash);
  if (user.username) qs.set('username', String(user.username));
  if (user.email) qs.set('email', String(user.email));

  const iframeUrl = `https://offers.cpx-research.com/index.php?${qs.toString()}`;

  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self' https: data:;",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval' https:;",
      "style-src 'self' 'unsafe-inline' https:;",
      "img-src 'self' https: data:;",
      "connect-src 'self' https:;",
      "frame-src https://offers.cpx-research.com https:;",
    ].join(' ')
  );

  res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CPX Surveys</title>
  <style>
    :root{
      --header-h:56px;
      --bg:#0f172a;
      --panel:#0b1430;
      --line:rgba(255,255,255,.08);
      --text:#e5e7eb;
      --muted:#94a3b8;
      --accent:#fbbf24;
    }

    *{ box-sizing:border-box; }

    html, body{
      margin:0;
      padding:0;
      width:100%;
      height:100%;
      background:var(--bg);
      overflow:hidden;
      font-family:Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }

    .top{
      position:fixed;
      top:0;
      left:0;
      right:0;
      height:var(--header-h);
      display:flex;
      align-items:center;
      gap:12px;
      padding:0 14px;
      background:rgba(11,20,48,.96);
      border-bottom:1px solid var(--line);
      color:var(--text);
      z-index:20;
      backdrop-filter:blur(8px);
    }

    .back{
      color:var(--accent);
      text-decoration:none;
      font-weight:800;
      font-size:14px;
      display:inline-flex;
      align-items:center;
      gap:6px;
    }

    .title{
      font-weight:800;
      font-size:16px;
      color:var(--text);
    }

    .frame-wrap{
      position:fixed;
      top:var(--header-h);
      left:0;
      right:0;
      bottom:0;
      background:var(--bg);
    }

    iframe{
      position:absolute;
      inset:0;
      width:100%;
      height:100%;
      border:0;
      display:block;
      background:#fff;
    }
  </style>
</head>
<body>
  <div class="top">
    <a class="back" href="/">← Back</a>
    <div class="title">CPX Surveys</div>
  </div>

  <div class="frame-wrap">
    <iframe
      src="${iframeUrl}"
      allow="clipboard-read; clipboard-write; fullscreen"
    ></iframe>
  </div>
</body>
</html>`);
});


app.get('/surveys/ayet', (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  const user = getUserFromReq(req);
  if (!user?.id) return res.redirect('/');

  const extUserId = String(user.id).trim();
  const adSlotId = '26807';

  const qs = new URLSearchParams({
    adSlot: adSlotId,
    external_identifier: extUserId,
  });

  const iframeUrl = `https://surveys.ayet.io/surveys?${qs.toString()}`;

  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self' https: data:;",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval' https:;",
      "style-src 'self' 'unsafe-inline' https:;",
      "img-src 'self' https: data:;",
      "connect-src 'self' https:;",
      "frame-src https://surveys.ayet.io https:;",
    ].join(' ')
  );

  res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Polltastic Surveys</title>
  <style>
    :root{
      --header-h:56px;
      --bg:#0f172a;
      --panel:#0b1430;
      --line:rgba(255,255,255,.08);
      --text:#e5e7eb;
      --accent:#fbbf24;
    }

    *{ box-sizing:border-box; }

    html, body{
      margin:0;
      width:100%;
      height:100%;
      background:var(--bg);
      overflow:hidden;
      font-family:Inter, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }

    .top{
      position:fixed;
      top:0;
      left:0;
      right:0;
      height:var(--header-h);
      display:flex;
      align-items:center;
      gap:12px;
      padding:0 14px;
      background:rgba(11,20,48,.96);
      border-bottom:1px solid var(--line);
      color:var(--text);
      z-index:20;
      backdrop-filter:blur(8px);
    }

    .back{
      color:var(--accent);
      text-decoration:none;
      font-weight:800;
      font-size:14px;
    }

    .title{
      font-weight:800;
      font-size:16px;
      color:var(--text);
    }

    .frame-wrap{
      position:fixed;
      top:var(--header-h);
      left:0;
      right:0;
      bottom:0;
      background:var(--bg);
    }

    iframe{
      position:absolute;
      inset:0;
      width:100%;
      height:100%;
      border:0;
      display:block;
      background:#fff;
    }
  </style>
</head>
<body>
  <div class="top">
    <a class="back" href="/">← Back</a>
    <div class="title">Polltastic Surveys</div>
  </div>

  <div class="frame-wrap">
    <iframe
      src="${iframeUrl}"
      allow="clipboard-read; clipboard-write; fullscreen"
    ></iframe>
  </div>
</body>
</html>`);
});


app.get('/ayet/postback', async (req, res) => {
  try {
    const secret = String(req.query.secret || '');
    if (secret !== process.env.AYET_POSTBACK_SECRET) {
      return res.status(200).send('ok');
    }

    const userId = String(req.query.external_identifier || '').trim();
    const transactionId = String(req.query.transaction_id || '').trim();
    const payoutUsd = Number(String(req.query.payout_usd || '0').replace(',', '.')) || 0;
    const isChargeback = String(req.query.is_chargeback || '0') === '1';

    if (!userId || !transactionId) {
      return res.status(200).send('ok');
    }

    const profile = await findProfileByUserIdOrEmailSupabase(userId);
    if (!profile) {
      return res.status(200).send('ok');
    }

    const transId = `ayet:${transactionId}`;
    const totalCents = Math.round(Math.max(0, payoutUsd) * 100);
const cents = Math.floor(totalCents * 0.70);

    const currentBalance = Number(profile.balance_cents || 0);
    const currentTotal = Number(profile.total_earned_cents || 0);
    const currentSurveys = Number(profile.completed_surveys || 0);

    // =========================
    // ✅ NORMAL REWARD
    // =========================
    if (!isChargeback) {
      const { error: insertError } = await supabaseAdmin
        .from('cpx_transactions')
        .insert({
          user_id: profile.user_id,
          trans_id: transId,
          type: 'ayet',
          cents,
          status: 1,
        });

      // ignore duplicate
      if (insertError && insertError.code !== '23505') {
        console.error('ayet insert error:', insertError);
        return res.status(200).send('ok');
      }

      // kun hvis ikke duplicate
      if (!insertError && cents > 0) {
  const { error: upErr } = await supabaseAdmin
    .from('profiles')
    .update({
      balance_cents: currentBalance + cents,
      total_earned_cents: currentTotal + cents,
      completed_surveys: currentSurveys + 1,
    })
    .eq('user_id', profile.user_id);

  if (upErr) {
    console.error('ayeT credit update error:', upErr);
  } else {
    await createNotification(
      profile.user_id,
      'reward',
      'Survey reward',
      `You earned $${(cents / 100).toFixed(2)} from Polltastic Surveys.`
    );
  }
}

      return res.status(200).send('ok');
    }

    // =========================
    // 🔴 CHARGEBACK
    // =========================
    const { data: tx } = await supabaseAdmin
      .from('cpx_transactions')
      .select('id, cents, status')
      .eq('trans_id', transId)
      .maybeSingle();

    if (tx && Number(tx.status) === 1) {
      // markér som reversed
      await supabaseAdmin
        .from('cpx_transactions')
        .update({ status: 2 })
        .eq('id', tx.id);

      const revCents = Number(tx.cents || 0);

      if (revCents > 0) {
        await supabaseAdmin
          .from('profiles')
          .update({
            balance_cents: Math.max(0, currentBalance - revCents),
          })
          .eq('user_id', profile.user_id);
      }
    }

    return res.status(200).send('ok');

  } catch (e) {
    console.error('ayet postback error:', e);
    return res.status(200).send('ok');
  }
});

// --- CPX anti-duplicate log (trans_id + type) ---
async function findProfileByUserIdOrEmailSupabase(userIdOrEmail) {
  const key = String(userIdOrEmail || '').trim().toLowerCase();
  if (!key) return null;

  // 1) prøv som user_id (CPX ext_user_id)
  let { data, error } = await supabaseAdmin
    .from('profiles')
    .select('user_id, email, username, balance_cents, total_earned_cents, completed_surveys, completed_offers')
    .eq('user_id', key)
    .maybeSingle();

  if (!error && data) return data;

  // 2) fallback: prøv som email
  ({ data, error } = await supabaseAdmin
    .from('profiles')
    .select('user_id, email, username, balance_cents, total_earned_cents, completed_surveys, completed_offers')
    .eq('email', key)
    .maybeSingle());

  if (!error && data) return data;

  return null;
}


async function createNotification(userId, kind, title, body) {
  try {
    if (!userId || !title || !body) return;

    const { error } = await supabaseAdmin
      .from('notifications')
      .insert({
        user_id: userId,
        kind,
        title,
        body,
      });

    if (error) {
      console.error('createNotification error:', error);
    }
  } catch (err) {
    console.error('createNotification catch error:', err);
  }
}



app.get('/api/live-balance', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');

  const user = getUserFromReq(req);

  if (!user || !user.id) {
    return res.status(401).json({ error: 'login_required' });
  }

  try {
    const { data, error } = await supabaseAdmin
      .from('profiles')
      .select('balance_cents')
      .eq('user_id', user.id)
      .single();

    if (error || !data) {
      return res.status(500).json({ error: 'balance_unavailable' });
    }

    return res.json({
      balanceCents: Number(data.balance_cents || 0)
    });
  } catch (error) {
    console.error('Live balance error:', error);
    return res.status(500).json({ error: 'balance_unavailable' });
  }
});




app.get('/api/notifications', async (req, res) => {
  try {
    if (!isLoggedIn(req)) return res.json([]);

    const user = getUserFromReq(req);
    if (!user?.id) return res.json([]);

    const { data, error } = await supabaseAdmin
      .from('notifications')
      .select('id, kind, title, body, is_read, created_at')
      .eq('user_id', user.id)
      .order('created_at', { ascending: false })
      .limit(20);

    if (error) {
      console.error('notifications fetch error:', error);
      return res.json([]);
    }

    return res.json(data || []);
  } catch (err) {
    console.error('notifications route error:', err);
    return res.json([]);
  }
});

app.post('/api/notifications/read', async (req, res) => {
  try {
    if (!isLoggedIn(req)) return res.json({ ok: false });

    const user = getUserFromReq(req);
    if (!user?.id) return res.json({ ok: false });

    const { error } = await supabaseAdmin
      .from('notifications')
      .update({ is_read: true })
      .eq('user_id', user.id)
      .eq('is_read', false);

    if (error) {
      console.error('notifications read update error:', error);
      return res.json({ ok: false });
    }

    return res.json({ ok: true });
  } catch (err) {
    console.error('notifications read route error:', err);
    return res.json({ ok: false });
  }
});


app.post('/api/notifications/remove', async (req, res) => {
  try {
    if (!isLoggedIn(req)) return res.json({ ok: false });

    const user = getUserFromReq(req);
    if (!user?.id) return res.json({ ok: false });

    const id = Number(req.body?.id || 0);
    if (!id) return res.json({ ok: false });

    const { error } = await supabaseAdmin
      .from('notifications')
      .delete()
      .eq('id', id)
      .eq('user_id', user.id);

    if (error) {
      console.error('notifications remove error:', error);
      return res.json({ ok: false });
    }

    return res.json({ ok: true });
  } catch (err) {
    console.error('notifications remove route error:', err);
    return res.json({ ok: false });
  }
});



 // CPX Research – permanent postback
 // Nye belønninger og reversals behandles i Supabase.

app.get('/cpx/postback', async (req, res) => {
  try {
    const token = String(req.query.token || '');

    if (
      !process.env.CPX_POSTBACK_TOKEN ||
      token !== process.env.CPX_POSTBACK_TOKEN
    ) {
      return res.status(403).send('Forbidden');
    }

    const q = req.query || {};
    // CPX Web signs the transaction ID only. Keep the independent token check above.
    const postbackKey = process.env.CPX_APP_SECURITY_HASH?.trim() || CPX_APP_SECURE_HASH.trim();
    if (!postbackKey) {
      console.error('CPX postback verification is not configured');
      return res.status(503).send('Retry');
    }
    const transId = q.trans_id;
    if (typeof transId !== 'string' || !transId || transId !== transId.trim() ||
        typeof q.hash !== 'string' || !/^[a-fA-F0-9]{32}$/.test(q.hash)) {
      return res.status(403).send('Forbidden');
    }
    const expected = md5(transId + '-' + postbackKey);
    if (!crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(q.hash, 'hex'))) {
      return res.status(403).send('Forbidden');
    }

    const status = String(q.status || q.state || '').trim().toLowerCase();
    const userId = String(q.user_id || q.ext_user_id || '').trim();
    const type = String(q.type || 'complete').trim().toLowerCase();

    const isReversal =
      type === 'reversal' ||
      status === '2' ||
      status === 'reversed' ||
      status === 'chargeback' ||
      status === 'cancelled' ||
      status === 'canceled';

    const isCredit =
      !isReversal &&
      ['1', 'approved', 'completed', 'ok'].includes(status);

    if (
      !transId ||
      !userId ||
      !['complete', 'out', 'bonus', 'reversal'].includes(type) ||
      (!isCredit && !isReversal)
    ) {
      console.error('CPX invalid postback:', { transId, type, status });
      return res.status(503).send('Retry');
    }

    // CPX amount_local matcher brugerens belønning
    // i de kontrollerede postbacks.
    const localRaw = q.amount_local;
    const usdRaw = q.amount_usd;

    const hasLocal =
      localRaw !== undefined &&
      localRaw !== null &&
      String(localRaw).trim() !== '';

    const rawAmount = hasLocal ? localRaw : usdRaw;
    // CPX may send a signed amount on cancellation. Never turn a negative credit into a reward.
    const raw = typeof rawAmount === 'string' ? rawAmount.trim() : '';
    if (!/^-?[0-9]+(?:[.,][0-9]+)?$/.test(raw)) {
      return res.status(503).send('Retry');
    }
    const signedAmount = Number(raw.replace(',', '.'));
    const amount = isReversal ? Math.abs(signedAmount) : signedAmount;
    if (!Number.isFinite(amount) || amount <= 0) {
      return res.status(503).send('Retry');
    }

    // amount_local er allerede brugerbeløbet.
    // amount_usd er brutto og får derfor 70 %-faktor.
    const cents = hasLocal
      ? Math.round(amount * 100)
      : Math.round(amount * 100 * 0.70);

    if (!Number.isSafeInteger(cents) || cents <= 0 || cents > 2147483647) {
      return res.status(503).send('Retry');
    }

    const profile = await findProfileByUserIdOrEmailSupabase(userId);

    if (!profile) {
      console.error('CPX user not found:', { transId });
      return res.status(503).send('Retry');
    }

    const action = isReversal ? 'reverse' : 'credit';

    const { data: result, error } = await supabaseAdmin.rpc(
      'apply_cpx_postback_v2',
      {
        p_user_id: profile.user_id,
        p_trans_id: transId,
        p_type: type,
        p_cents: cents,
        p_action: action
      }
    );

    if (error) {
      console.error('CPX database error:', error);
      return res.status(503).send('Retry');
    }

    console.log('CPX postback:', { transId, type, action, result });

    if (result === 'credited') {
      try {
        await createNotification(
          profile.user_id,
          'reward',
          type === 'out' || type === 'bonus'
            ? 'Survey screened out bonus'
            : 'Survey completed',
          `You earned $${(cents / 100).toFixed(2)} from CPX.`
        );
      } catch (e) {
        console.error('CPX notification error:', e);
      }
    } else if (
      typeof result === 'string' &&
      result.startsWith('reversed:')
    ) {
      const reversedCents = Number(result.split(':')[1]);

      try {
        await createNotification(
          profile.user_id,
          'reward_reversal',
          'Survey reward reversed',
          `A CPX reward of $${(reversedCents / 100).toFixed(2)} was reversed.`
        );
      } catch (e) {
        console.error('CPX reversal notification error:', e);
      }
    } else if (result === 'review_required') {
      // Recorded by the RPC, with no second balance change. Acknowledge to stop retries.
      console.warn('CPX review required:', { transId, action });
    } else if (result !== 'already_processed') {
      console.error('CPX unresolved:', { transId, result });
      return res.status(503).send('Retry');
    }

    return res.status(200).send('ok');
  } catch (e) {
    console.error('CPX handler error:', e);
    return res.status(503).send('Retry');
  }
});



app.get('/cashout', async (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  const user = req.user;
  if (!user?.id) return res.redirect('/');

  const ok = req.query.ok === '1';
  const err = String(req.query.err || '');

  let profile;
  try {
    profile = await getProfileByUserId(user.id);
  } catch (e) {
    console.error('getProfileByUserId error:', e);
    return res.redirect('/');
  }

  const balanceCents = Number(profile.balance_cents || 0);
  const pendingCents = Number(profile.pending_cents || 0);

  let hasOpenWithdrawal = false;
  let openWithdrawalEmail = '';

  try {
    const { data, error } = await supabaseAdmin
      .from('withdrawals')
      .select('id,status,paypal_email')
      .eq('user_id', user.id)
      .in('status', ['pending', 'processing'])
      .order('id', { ascending: false })
      .limit(1);

    if (!error && Array.isArray(data) && data.length > 0) {
      hasOpenWithdrawal = true;
      openWithdrawalEmail = data[0].paypal_email || '';
    }
  } catch (e) {
    console.error('open withdrawal check (GET /cashout) failed:', e);
  }

  let msg = '';
  if (ok) {
    msg = `<div class="notice success">Cash out request received. We will process it manually.</div>`;
  } else if (err === 'open') {
    msg = `<div class="notice error">You already have a cashout in progress.</div>`;
  } else if (err) {
    msg = `<div class="notice error">Cash out failed.</div>`;
  } else if (hasOpenWithdrawal) {
    msg = `<div class="notice success">Cash out status: <b>PROCESSING</b>…</div>`;
  }

  const paypalImg = '/img/paypal.png';

  const amountCardsHtml = CASHOUT_ALLOWED_CENTS.map((cents) => {
    const usd = (cents / 100).toFixed(2);
    const can = !hasOpenWithdrawal && balanceCents >= cents;
    const needUsd = ((cents - balanceCents) / 100).toFixed(2);

    return `
      <button
        type="button"
        class="amount-card ${can ? '' : 'disabled'}"
        data-cents="${cents}"
        data-usd="${usd}"
        ${can ? '' : 'disabled'}
      >
        <div class="amt">$${usd}</div>

        <div class="brand">
          <img src="${paypalImg}" alt="PayPal" />
        </div>

        <div class="bar"><div class="fill" style="width:0%"></div></div>
        <div class="need">${can ? 'Available' : ('Need $' + needUsd)}</div>
      </button>
    `;
  }).join('');

  return res.send(
    layout({
      title: 'Cash Out — SurveyCash',
      active: '/cashout',
      loggedIn: user,
      bodyHtml: `
        <style>
          html, body{
            min-height:100%;
            margin:0;
            overflow-x:hidden;
            background:#111827;
          }

          body{
            margin:0;
          }

          main,
          .container,
          .page,
          .content{
            margin-left:0 !important;
            margin-right:0 !important;
            max-width:none !important;
          }

          main{
            position:relative;
            max-width:none !important;
            margin:0 !important;
            padding:0 !important;
            background:#111827;
          }

.cashout-page{
  position:relative;
  width:100%;
  box-sizing:border-box;
  background:#111827;

  min-height:calc(100vh - 64px);
  display:flex;
  flex-direction:column;
}

.cashout-area{
  background:#111827;
  padding:24px 0 0;
  flex:1;
}

          .cashout-wrap{
            width:1080px;
            max-width:1080px;
            margin:0 auto;
            padding:0 14px;
            box-sizing:border-box;
          }

          .cashout-head,
          .cashout-section{
            position:relative;
            z-index:2;
          }

          .cashout-head{
            display:flex;
            flex-direction:column;
            align-items:flex-start;
            gap:12px;
            margin-bottom:14px;
          }

          .cashout-head h1{
            font-size:52px;
            font-weight:900;
            margin:0;
            line-height:1;
            letter-spacing:.5px;
            color:#ffffff;
          }

          .cash-accent{
            color:#eab308;
          }

          .my-payments-btn{
            display:inline-flex;
            align-items:center;
            justify-content:center;
            padding:11px 24px;
            border-radius:8px;
            background:#eab308;
            color:#0b1220;
            font-weight:700;
            font-size:14px;
            letter-spacing:.2px;
            text-decoration:none;
            border:1px solid rgba(234,179,8,.6);
            transition:.15s ease;
            cursor:pointer;
          }

          .my-payments-btn:hover{
            background:#d4a006;
            transform:translateY(-1px);
          }

          .my-payments-btn:active{
            transform:translateY(0);
          }

          .cashout-topbar{
            display:flex;
            align-items:center;
            justify-content:flex-start;
            gap:18px;
            width:auto;
            margin-top:0;
            flex-wrap:wrap;
          }

          .cashout-balances{
            display:flex;
            align-items:center;
            gap:24px;
            color:#ffffff;
            font-weight:600;
            font-size:14px;
            opacity:.9;
            flex-wrap:wrap;
          }

          .payout-pending-box{
            position:absolute;
            right:0;
            top:8px;
            width:360px;
            padding:28px;
            border-radius:16px;
            background:rgba(34,197,94,.08);
            border:1px solid rgba(34,197,94,.45);
            color:#e5e7eb;
          }

          .payout-title{
            font-size:18px;
            font-weight:800;
            margin-bottom:10px;
          }

          .payout-text{
            font-size:14px;
            color:#cbd5e1;
            line-height:1.5;
          }

          .cashout-section{
            margin-top:4px;
          }

          .methods-grid{
            margin-top:10px;
            display:grid;
            grid-template-columns:repeat(3, 250px);
            justify-content:flex-start;
            gap:22px;
          }

          .method-card{
            width:250px;
            height:210px;
            cursor:pointer;
            border-radius:20px;
            padding:14px 16px 16px;
            background:#151c2e;
            border:1px solid rgba(255,255,255,.08);
            color:#fff;
            transition:.15s ease;
            display:flex;
            flex-direction:column;
            align-items:center;
            text-align:center;
          }

          .method-card:hover{
            transform:translateY(-3px);
            border-color:rgba(255,255,255,.18);
          }

          .method-card.paypal:hover{
            border-color:rgba(34,197,94,.85);
            box-shadow:0 14px 50px rgba(34,197,94,.16);
          }

          .method-card.placeholder{
            opacity:.6;
            cursor:not-allowed;
          }

          .method-card.placeholder:hover{
            transform:none;
            box-shadow:none;
          }

          .method-title{
            font-weight:800;
            font-size:14px;
            letter-spacing:.3px;
            margin:0 0 8px;
            margin-top:-4px;
            opacity:.9;
          }

          .paypal-dark{
            color:#003087;
          }

          .paypal-light{
            color:#009cde;
          }

          .method-subtext{
            font-size:12px;
            color:#ffffff;
            margin-top:4px;
            font-weight:700;
            opacity:0.9;
          }

          .method-logo-tile{
            background:transparent;
            border:0;
            padding:0;
            display:flex;
            align-items:center;
            justify-content:center;
            margin-top:2px;
            margin-bottom:4px;
          }

          .method-logo-tile img{
            width:240px;
            max-width:100%;
            height:auto;
          }

          .soon-wrap{
            width:100%;
            text-align:center;
          }

          .soon-top{
            font-weight:900;
            margin-bottom:10px;
            font-size:16px;
          }

          .soon-pill{
            display:inline-block;
            font-size:13px;
            padding:7px 16px;
            border-radius:999px;
            background:rgba(255,255,255,.06);
            border:1px solid rgba(255,255,255,.10);
            color:#cbd5e1;
          }

.cashout-bottom-fill{
  display:none;
}

.cashout-footer-content{
  position:relative;
  width:100%;
  height:auto;
  display:block;
  margin-top:30px;
  background:#151c2e;
  border-top:1px solid rgba(255,255,255,.04);
}

          .cashout-footer-inner{
            width:100%;
            max-width:1280px;
            padding:26px 36px 0;
            display:grid;
            grid-template-columns:1.7fr 1fr 1fr 1fr 1fr;
            gap:36px;
            box-sizing:border-box;
            pointer-events:auto;
          }

          .footer-brand{
            display:flex;
            flex-direction:column;
            align-items:flex-start;
          }

          .footer-logo{
            font-size:22px;
            font-weight:900;
            line-height:1;
            color:#fff;
            margin-bottom:18px;
          }

          .footer-logo .white{
            color:#ffffff;
          }

          .footer-logo .accent{
            color:#fbbf24;
          }

          .footer-brand-text{
            max-width:380px;
            color:rgba(255,255,255,.62);
            font-size:14px;
            line-height:1.55;
            margin-bottom:18px;
          }

          .footer-trust{
            display:flex;
            align-items:center;
          }

          .footer-trust-link{
            display:flex;
            align-items:center;
            gap:10px;
            color:#ffffff;
            text-decoration:none;
            font-size:12px;
            font-weight:700;
          }

          .footer-trust-img{
            height:42px;
            width:auto;
            display:block;
          }

          .footer-trust-link:hover{
            text-decoration:underline;
          }

          .footer-trust-link span{
            font-size:14px;
          }

          .footer-col-title{
            color:#fbbf24;
            font-size:16px;
            font-weight:900;
            margin:0 0 22px;
          }

          .footer-link{
            display:block;
            color:#ffffff;
            text-decoration:none;
            font-size:15px;
            font-weight:700;
            margin-bottom:22px;
            opacity:.95;
          }

          .footer-link:hover{
            opacity:1;
          }

          @media (min-width:1101px){
            .cashout-wrap{
              margin-left:24px;
              margin-right:0;
            }
          }

@media (min-width:761px){
  html, body{
    overflow-x:hidden;
    overflow-y:auto;
  }

  main{
    min-height:auto;
    height:auto;
    overflow:visible;
  }
}

          @media (max-width:1200px){
            .cashout-footer-inner{
              grid-template-columns:1.7fr 1fr 1fr 1fr;
              gap:28px;
            }

            .footer-col.social{
              display:none;
            }
          }

          @media (max-width:1100px){
            .cashout-wrap{
              width:100%;
              max-width:100%;
            }

            .methods-grid{
              grid-template-columns:repeat(2, 250px);
            }

            .cashout-footer-inner{
              grid-template-columns:1.5fr 1fr 1fr;
              gap:28px;
            }

            .footer-col.legal{
              display:none;
            }

            .payout-pending-box{
              right:14px;
            }
          }

          @media (max-width:760px){
            html, body, main, .cashout-page, .cashout-area{
              background:#111827;
            }

            html, body{
              min-height:0;
              height:auto;
              overflow-x:hidden !important;
              overflow-y:auto !important;
            }

            main{
              min-height:auto !important;
              height:auto !important;
              max-height:none !important;
              overflow:visible !important;
            }

            .cashout-area{
              padding:20px 0 0;
            }

            .cashout-wrap{
              width:100%;
              max-width:100%;
              padding:0 10px;
              box-sizing:border-box;
            }

            .cashout-page{
              min-height:auto !important;
              height:auto !important;
              overflow:visible !important;
              margin:0 !important;
              padding:0 !important;
            }

            .cashout-bottom-fill{
              display:none;
            }

            .cashout-footer-content{
              position:relative;
              left:auto;
              transform:none;
              bottom:auto;
              width:100%;
              height:auto;
              display:block;
              margin-top:18px;
              padding:16px 0 12px;
              background:#151c2e;
              border-top:1px solid rgba(255,255,255,.04);
            }

            .cashout-footer-inner{
              width:100%;
              max-width:100%;
              padding:0 14px 8px;
              display:grid;
              grid-template-columns:1fr 1fr 1fr;
              gap:18px;
              box-sizing:border-box;
              align-items:start;
            }

            .footer-brand{
              grid-column:1 / -1;
            }

            .footer-logo{
              font-size:18px;
              margin-bottom:10px;
            }

            .footer-brand-text{
              max-width:none;
              font-size:12px;
              line-height:1.45;
              margin-bottom:10px;
            }

            .footer-trust-link{
              gap:8px;
            }

            .footer-trust-link span{
              font-size:12px;
            }

            .footer-trust-img{
              height:24px;
            }

            .footer-col-title{
              font-size:14px;
              margin:0 0 10px;
            }

            .footer-link{
              font-size:13px;
              margin-bottom:10px;
            }

            .footer-col:nth-of-type(2){
              display:none;
            }

            .footer-col.legal,
            .footer-col.social{
              display:block;
            }

            .cashout-head h1{
              font-size:40px;
            }

            .cashout-topbar{
              gap:12px;
            }

            .my-payments-btn{
              padding:9px 18px;
              font-size:13px;
              border-radius:8px;
            }

            .cashout-balances{
              gap:14px;
              font-size:13px;
            }

            .payout-pending-box{
              position:relative;
              right:auto;
              top:auto;
              width:100%;
              max-width:none;
              margin:10px 0 16px;
              padding:18px;
            }

            .payout-title{
              font-size:16px;
            }

            .payout-text{
              font-size:13px;
            }

            .methods-grid{
              grid-template-columns:repeat(2, minmax(0, 1fr));
              gap:14px;
              width:100%;
            }

.method-card{
  width:86%;
  height:160px;
  padding:10px 12px 10px;
  border-radius:16px;
  margin:0 auto;
}

            .method-title{
              font-size:13px;
              margin-bottom:6px;
            }

            .method-logo-tile img{
              width:170px;
              max-width:100%;
            }

            .method-subtext{
              font-size:11px;
            }

            .soon-top{
              font-size:15px;
              margin-bottom:8px;
            }

            .soon-pill{
              font-size:11px;
              padding:6px 12px;
            }
          }

          @media (max-width:560px){
            .cashout-wrap{
              padding:0 10px;
            }

            .cashout-footer-inner{
              grid-template-columns:1fr 1fr 1fr;
              gap:14px;
              padding:0 12px 8px;
            }

            .footer-brand{
              grid-column:1 / -1;
            }

            .footer-logo{
              font-size:17px;
            }

            .footer-brand-text{
              font-size:11px;
              line-height:1.4;
            }

            .footer-col-title{
              font-size:13px;
            }

            .footer-link{
              font-size:12px;
              margin-bottom:8px;
            }

            .footer-trust-link span{
              font-size:11px;
            }

            .footer-trust-img{
              height:22px;
            }

            .footer-col:nth-of-type(2){
              display:none;
            }

            .footer-col.legal,
            .footer-col.social{
              display:block;
            }

            .cashout-head h1{
              font-size:34px;
            }

            .my-payments-btn{
              padding:8px 14px;
              font-size:12px;
            }

            .cashout-balances{
              gap:10px;
              font-size:12px;
            }

            .payout-pending-box{
              padding:14px;
            }

            .payout-title{
              font-size:14px;
            }

            .payout-text{
              font-size:12px;
            }

            .methods-grid{
              gap:10px;
            }

.method-card{
  width:86%;
  height:135px;
  padding:8px 10px 8px;
  border-radius:14px;
  margin:0 auto;
}

            .method-title{
              font-size:12px;
            }

            .method-logo-tile img{
              width:125px;
            }

            .method-subtext{
              font-size:10px;
            }

            .soon-top{
              font-size:13px;
            }

            .soon-pill{
              font-size:10px;
              padding:5px 10px;
            }
          }

          /* ===== Backdrops ===== */
          .co-backdrop{
            position:fixed;
            inset:0;
            background:rgba(0,0,0,.55);
            display:none;
            align-items:center;
            justify-content:center;
            padding:16px;
          }

          .co-backdrop.open{ display:flex; }

          #coBackdrop{ z-index:9999; }
          #confirmBackdrop{ z-index:10000; }

          .co-modal{
            width:min(640px, 100%);
            background:#0b1220;
            border:1px solid rgba(255,255,255,.08);
            border-radius:18px;
            padding:14px 14px 10px;
            box-shadow:0 40px 140px rgba(0,0,0,.65);
            position:relative;
          }

          .co-close{
            position:absolute;
            top:10px;
            right:10px;
            width:36px;
            height:36px;
            border-radius:999px;
            background:rgba(255,255,255,.06);
            border:1px solid rgba(255,255,255,.10);
            color:#fff;
            cursor:pointer;
          }

          .co-header{
            display:flex;
            gap:10px;
            align-items:center;
            padding:4px 4px 8px;
          }

          .co-title{
            font-weight:900;
            font-size:17px;
          }

          .co-divider{
            height:1px;
            background:rgba(255,255,255,.08);
            margin:8px 0;
          }

          .co-block-title{
            font-weight:800;
            margin:2px 0 8px;
          }

          .amount-grid{
            display:grid;
            grid-template-columns:repeat(3, minmax(0, 1fr));
            gap:10px;
          }

          @media (max-width:760px){
            .amount-grid{
              grid-template-columns:repeat(2,minmax(0,1fr));
            }
          }

          .amount-card{
            position:relative;
            text-align:left;
            cursor:pointer;
            border-radius:16px;
            padding:10px;
            background:rgba(255,255,255,.03);
            border:1px solid rgba(255,255,255,.08);
            color:#fff;
            transition:.15s ease;
            min-height:124px;
          }

          .amount-card:hover{ border-color:#22c55e; box-shadow:0 0 0 1px #22c55e; }
          .amount-card.active{ border-color:#22c55e; box-shadow:0 0 0 2px #22c55e; }

          .amount-card.active::after{
            content:"✓";
            position:absolute;
            top:8px;
            right:8px;
            width:22px;
            height:22px;
            border-radius:50%;
            background:#22c55e;
            color:#0b1220;
            font-weight:900;
            font-size:14px;
            display:flex;
            align-items:center;
            justify-content:center;
          }

          .amount-card.disabled{
            opacity:.45;
            cursor:not-allowed;
            transform:none !important;
          }

          .amount-card .amt{
            font-weight:900;
            font-size:15px;
          }

          .amount-card .brand{
            margin-top:6px;
            display:flex;
            align-items:center;
            justify-content:center;
            min-height:64px;
          }

          .amount-card .brand img{
            width:190px;
            max-width:100%;
            height:auto;
            display:block;
            opacity:.98;
          }

          .bar{
            margin-top:8px;
            height:6px;
            border-radius:999px;
            background:rgba(255,255,255,.08);
            overflow:hidden;
          }

          .fill{
            height:100%;
            border-radius:999px;
            background:#22c55e;
            width:0%;
          }

          .need{
            margin-top:6px;
            color:#b8c4d6;
            font-size:12px;
          }

          .co-actions{
            display:flex;
            flex-direction:column;
            align-items:center;
            gap:14px;
            margin-top:14px;
          }

          .withdraw-btn{
            height:48px;
            width:300px;
            max-width:100%;
            margin:0 auto;
            border-radius:15px;
            border:1px solid rgba(251,191,36,.35);
            background:#fbbf24;
            color:#0b1220;
            font-weight:900;
            font-size:14px;
            letter-spacing:.2px;
            cursor:pointer;
            transition:.2s ease;
          }

          .withdraw-btn:hover:not(:disabled){
            transform:translateY(-2px);
            box-shadow:none;
          }

          .withdraw-btn:disabled{
            opacity:.45;
            cursor:not-allowed;
            background:rgba(251,191,36,.18);
            color:#fbbf24;
          }

          @media (max-width:520px){
            .withdraw-btn{ width:100%; }
          }

@media (max-width:520px){
  .co-backdrop{
    padding:10px;
    align-items:flex-start;
    padding-top:72px;
    overflow-y:auto;
  }

  .co-modal{
    width:92%;
    max-width:92%;
    padding:12px 10px 10px;
    border-radius:16px;
  }

  .amount-grid{
    grid-template-columns:repeat(2, minmax(0, 1fr));
    gap:8px;
  }

  .amount-card{
    padding:8px;
    border-radius:14px;
    min-height:116px;
  }

  .amount-card .brand{
    min-height:56px;
  }

  .amount-card .brand img{
    width:135px;
  }
}

          .co-confirm{
            width:min(640px, 100%);
            background:#0b1220;
            border:1px solid rgba(255,255,255,.08);
            border-radius:18px;
            padding:14px 14px 10px;
            box-shadow:0 40px 140px rgba(0,0,0,.65);
            position:relative;
            max-height:calc(100vh - 60px);
            overflow:auto;
          }

          .co-field-label{
            font-weight:800;
            margin:8px 0 6px;
            color:#cbd5e1;
          }

          .co-input{
            width:100%;
            height:44px;
            border-radius:10px;
            border:1px solid rgba(255,255,255,.10);
            background:rgba(255,255,255,.03);
            color:#fff;
            padding:0 12px;
            outline:none;
          }

          .co-help{
            margin-top:10px;
            padding:10px 12px;
            border-radius:10px;
            background:rgba(59,130,246,.08);
            border:1px solid rgba(59,130,246,.22);
            color:#cfe6ff;
            font-size:13px;
          }

          .co-rows{
            margin-top:12px;
            border-top:1px solid rgba(255,255,255,.08);
            padding-top:12px;
            display:flex;
            flex-direction:column;
            gap:10px;
          }

          .co-row{
            display:flex;
            justify-content:space-between;
            align-items:center;
            color:#cbd5e1;
            font-size:14px;
          }

          .co-row strong{ color:#fff; }

          .co-receive{
            margin-top:12px;
            padding-top:12px;
            border-top:1px solid rgba(255,255,255,.08);
            display:flex;
            justify-content:space-between;
            align-items:center;
            font-size:18px;
            font-weight:900;
            color:#fff;
          }

          .co-checks{
            margin-top:14px;
            display:flex;
            flex-direction:column;
            gap:10px;
            color:#cbd5e1;
            font-size:14px;
          }

          .co-checks input{ transform:translateY(1px); }

          .co-confirm-actions{
            margin-top:16px;
            display:flex;
            flex-direction:column;
            gap:10px;
          }

          .btn-confirm{
            height:52px;
            border-radius:14px;
            border:1px solid rgba(251,191,36,.35);
            background:#fbbf24;
            color:#0b1220;
            font-weight:900;
            cursor:pointer;
          }

          .btn-confirm:disabled{
            opacity:.45;
            cursor:not-allowed;
            background:rgba(251,191,36,.18);
            color:#fbbf24;
          }


@media (max-width:520px){
.co-confirm{
  width:92%;
  max-width:92%;
    max-height:calc(100vh - 90px);
    padding:12px 10px 10px;
    border-radius:16px;
    overflow:auto;
  }

  .co-field-label{
    font-size:14px;
  }

.co-input{
  height:40px;
  font-size:16px;
}

  .co-help{
    font-size:12px;
    line-height:1.45;
    max-height:none;
    overflow:hidden;
    white-space:normal;
    word-break:normal;
    overflow-wrap:break-word;
  }

  .co-row{
    font-size:13px;
  }

  .co-receive{
    font-size:15px;
  }

  .co-checks{
    font-size:12px;
    line-height:1.35;
  }

  .btn-confirm{
    height:46px;
    font-size:13px;
  }
}


          .payments-backdrop{
            position:fixed;
            inset:0;
            background:rgba(0,0,0,.55);
            display:none;
            align-items:center;
            justify-content:center;
            padding:16px;
            z-index:10001;
          }

          .payments-backdrop.open{
            display:flex;
          }

          .payments-modal{
            width:min(760px, 100%);
            max-height:calc(100vh - 40px);
            overflow:auto;
            background:#0b1220;
            border:1px solid rgba(255,255,255,.08);
            border-radius:18px;
            padding:16px;
            box-shadow:0 40px 140px rgba(0,0,0,.65);
            position:relative;
          }

          .payments-close{
            position:absolute;
            top:10px;
            right:10px;
            width:36px;
            height:36px;
            border-radius:999px;
            background:rgba(255,255,255,.06);
            border:1px solid rgba(255,255,255,.10);
            color:#fff;
            cursor:pointer;
          }

          .payments-title{
            font-size:24px;
            font-weight:900;
            color:#fff;
            margin:0 0 4px;
          }

          .payments-subtitle{
            color:#94a3b8;
            font-size:14px;
            margin-bottom:14px;
          }

          .payments-tabs{
            display:flex;
            gap:10px;
            flex-wrap:wrap;
            margin-bottom:14px;
          }

          .payments-tab{
            border:1px solid rgba(255,255,255,.10);
            background:rgba(255,255,255,.04);
            color:#fff;
            border-radius:999px;
            padding:10px 14px;
            font-weight:800;
            cursor:pointer;
          }

          .payments-tab.active{
            background:#fbbf24;
            color:#0b1220;
            border-color:rgba(251,191,36,.45);
          }

          .payments-list{
            display:flex;
            flex-direction:column;
            gap:10px;
          }

          .payment-item{
            display:flex;
            justify-content:space-between;
            align-items:center;
            gap:14px;
            padding:14px;
            border-radius:14px;
            background:rgba(255,255,255,.03);
            border:1px solid rgba(255,255,255,.08);
          }

          .payment-left{
            min-width:0;
          }

          .payment-amount{
            color:#fff;
            font-size:18px;
            font-weight:900;
            margin-bottom:4px;
          }

          .payment-meta{
            color:#b8c4d6;
            font-size:13px;
            line-height:1.5;
          }

          .payment-status{
            min-width:100px;
            text-align:center;
            padding:8px 12px;
            border-radius:999px;
            font-size:12px;
            font-weight:900;
            text-transform:uppercase;
          }

          .payment-status.pending{
            background:rgba(251,191,36,.12);
            color:#fbbf24;
            border:1px solid rgba(251,191,36,.22);
          }

          .payment-status.paid{
            background:rgba(34,197,94,.12);
            color:#22c55e;
            border:1px solid rgba(34,197,94,.22);
          }

          .payment-status.failed{
            background:rgba(239,68,68,.12);
            color:#f87171;
            border:1px solid rgba(239,68,68,.22);
          }

          .payments-empty,
          .payments-loading,
          .payments-error{
            padding:16px;
            border-radius:14px;
            background:rgba(255,255,255,.03);
            border:1px solid rgba(255,255,255,.08);
            color:#cbd5e1;
          }


/* ===== Mobile fix for My Payments ===== */
@media (max-width:520px){

  .payments-backdrop{
    padding:10px;
    align-items:flex-start;
    padding-top:72px;
    overflow-y:auto;
  }

  .payments-modal{
    width:92%;
    max-width:92%;
    max-height:calc(100vh - 90px);
    padding:12px 10px 10px;
    border-radius:16px;
    overflow:auto;
  }

  .payments-title{
    font-size:22px;
    padding-right:40px;
  }

  .payments-subtitle{
    font-size:13px;
  }

  .payments-tabs{
    gap:8px;
  }

  .payments-tab{
    padding:8px 12px;
    font-size:13px;
  }

  .payment-item{
    display:block;
    padding:12px;
  }

  .payment-amount{
    font-size:20px;
  }

  .payment-meta{
    font-size:12px;
    word-break:break-word;
  }

  .payment-status{
    display:inline-block;
    margin-top:10px;
    padding:7px 12px;
    font-size:11px;
  }

}

        </style>

        <script>
          window.AVAILABLE_USD = ${formatUsdFromCents(balanceCents)};
          window.HAS_OPEN_WITHDRAWAL = ${hasOpenWithdrawal ? 'true' : 'false'};
        </script>

        <div class="cashout-page">
          <div class="cashout-area">
            <div class="cashout-wrap">

              <div class="cashout-head">
                <h1><span class="cash-accent">Cash</span>Out</h1>

                <div class="cashout-topbar">
                  <button type="button" id="openPaymentsBtn" class="my-payments-btn">My payments</button>

                  <div class="cashout-balances">
                    <span>Available: $${formatUsdFromCents(balanceCents)}</span>
                    <span>Pending: $${formatUsdFromCents(pendingCents)}</span>
                  </div>
                </div>
              </div>

              ${msg}

              ${hasOpenWithdrawal ? `
              <div class="payout-pending-box">
                <div class="payout-title">Payout pending</div>
                <div class="payout-text">
                  Rewards will be sent to <b>${escapeHtml(openWithdrawalEmail)}</b>
                </div>
              </div>
              ` : ``}

              <div class="cashout-section">
                <div class="methods-grid">

                  <button class="method-card paypal top ${hasOpenWithdrawal ? 'disabled' : ''}"
                          id="openPayPal"
                          type="button"
                          ${hasOpenWithdrawal ? 'disabled' : ''}>
                    <div class="method-title">
                      <span class="paypal-dark">Pay</span><span class="paypal-light">Pal</span>
                    </div>
                    <div class="method-logo-tile">
                      <img src="${paypalImg}" alt="PayPal" />
                    </div>

                    <div class="method-subtext">No fees</div>
                  </button>

                  <div class="method-card placeholder top">
                    <div class="method-title">More payout methods</div>
                    <div class="method-logo-tile">
                      <div class="soon-wrap">
                        <div class="soon-top">Soon</div>
                        <span class="soon-pill">Coming soon</span>
                      </div>
                    </div>
                  </div>

                  <div class="method-card placeholder">
                    <div class="method-title">More payout methods</div>
                    <div class="method-logo-tile">
                      <div class="soon-wrap">
                        <div class="soon-top">Soon</div>
                        <span class="soon-pill">Coming soon</span>
                      </div>
                    </div>
                  </div>

                  <div class="method-card placeholder">
                    <div class="method-title">More payout methods</div>
                    <div class="method-logo-tile">
                      <div class="soon-wrap">
                        <div class="soon-top">Soon</div>
                        <span class="soon-pill">Coming soon</span>
                      </div>
                    </div>
                  </div>

                  <div class="method-card placeholder">
                    <div class="method-title">More payout methods</div>
                    <div class="method-logo-tile">
                      <div class="soon-wrap">
                        <div class="soon-top">Soon</div>
                        <span class="soon-pill">Coming soon</span>
                      </div>
                    </div>
                  </div>

                  <div class="method-card placeholder">
                    <div class="method-title">More payout methods</div>
                    <div class="method-logo-tile">
                      <div class="soon-wrap">
                        <div class="soon-top">Soon</div>
                        <span class="soon-pill">Coming soon</span>
                      </div>
                    </div>
                  </div>

                </div>
              </div>

            </div>
          </div>

          <div class="cashout-bottom-fill"></div>

          <div class="cashout-footer-content">
            <div class="cashout-footer-inner">

              <div class="footer-brand">
                <div class="footer-logo"><span class="white">Survey</span><span class="accent">Cash</span></div>

                <div class="footer-brand-text">
                  SurveyCash is built to make earning simple. Complete surveys, explore offers and turn your time online into real rewards with quick payouts.
                </div>

                <div class="footer-trust">
                  <a href="https://www.trustpilot.com/review/surveycash.website" target="_blank" class="footer-trust-link">
                    <span>Rate us on Trustpilot</span>
                    <img src="/img/trustpilot-mission.png" class="footer-trust-img">
                  </a>
                </div>
              </div>

              <div class="footer-col">
                <div class="footer-col-title">SurveyCash</div>
                <a href="/surveys" class="footer-link">Surveys</a>
<a href="/games" class="footer-link">Games</a>
                <a href="/cashout" class="footer-link">Cash Out</a>
                <a href="/support" class="footer-link">Support</a>
              </div>

              <div class="footer-col">
                <div class="footer-col-title">Help</div>
                <a href="/support" class="footer-link">FAQ</a>
                <a href="/support" class="footer-link">Contact</a>
              </div>

              <div class="footer-col legal">
                <div class="footer-col-title">Info</div>
                <a href="/terms" class="footer-link">Terms</a>
                <a href="/privacy" class="footer-link">Privacy</a>
              </div>

              <div class="footer-col social">
                <div class="footer-col-title">Social</div>
                <a href="https://www.tiktok.com/@surveycashh?lang=da" target="_blank" rel="noopener noreferrer" class="footer-link">TikTok</a>
                <a href="https://x.com/SurveyCashh" target="_blank" rel="noopener noreferrer" class="footer-link">X</a>
              </div>

            </div>
          </div>

          <!-- ===== PayPal Amount Modal ===== -->
          <div class="co-backdrop" id="coBackdrop" aria-hidden="true">
            <div class="co-modal" role="dialog" aria-modal="true" aria-labelledby="coTitle">
              <button class="co-close" id="coClose" type="button" aria-label="Close">✕</button>

              <div class="co-header">
                <div>
                  <div class="co-title" id="coTitle">
                    <span class="paypal-dark">Pay</span><span class="paypal-light">Pal</span>
                  </div>
                </div>
              </div>

              <div class="co-divider"></div>

              <div class="co-block">
                <div class="co-block-title">Choose amount</div>
                <div class="amount-grid" id="amountGrid">
                  ${amountCardsHtml}
                </div>
              </div>

              <div class="co-divider"></div>

              <div class="co-actions">
                <button class="withdraw-btn" id="withdrawBtn" type="button" disabled>
                  Choose an amount
                </button>
              </div>
            </div>
          </div>

          <!-- ===== Confirm Modal ===== -->
          <div class="co-backdrop" id="confirmBackdrop" aria-hidden="true">
            <div class="co-confirm" role="dialog" aria-modal="true" aria-labelledby="confirmTitle">
              <button class="co-close" id="confirmClose" type="button" aria-label="Close">✕</button>

              <div class="co-header" style="padding:4px 4px 6px;">
                <div>
                  <div class="co-title" id="confirmTitle">
                    <span class="paypal-dark">Pay</span><span class="paypal-light">Pal</span>
                  </div>
                </div>
              </div>

              <div class="co-divider"></div>

              <div class="co-field-label">PayPal account*</div>

              <input class="co-input" id="paypalEmailInput" type="email"
                     value="" placeholder="Enter PayPal email" autocomplete="email" />

              <div class="co-field-label" style="margin-top:10px;">Confirm PayPal account*</div>

              <input class="co-input" id="paypalEmailConfirmInput" type="email"
                     value="" placeholder="Confirm PayPal email" autocomplete="email" />

              <div class="co-help">
                Your reward will be sent to this address. Make sure this email is linked to your PayPal account.
                <br><br>
                Payments are processed within <b>0-72 hours</b>.
              </div>

              <div class="co-rows">
                <div class="co-row">
                  <strong>Amount</strong>
                  <strong id="confirmAmount">$0.00</strong>
                </div>
              </div>

              <div class="co-receive">
                <span>You receive</span>
                <span id="confirmReceive">$0.00</span>
              </div>

              <div class="co-checks">
                <label><input type="checkbox" id="chk1"> I confirm this PayPal account can receive payments</label>
                <label><input type="checkbox" id="chk2"> I understand this order is non-refundable</label>
              </div>

              <form id="cashout-form" method="POST" action="/withdraw">
                <input type="hidden" name="amountCents" id="amountCents" value="" />
                <input type="hidden" name="paypalEmail" id="paypalEmailHidden" value="" />

                <div class="co-confirm-actions">
                  <button type="submit" class="btn-confirm" id="btnConfirm" disabled>Cash out</button>
                </div>
              </form>
            </div>
          </div>

          <div class="payments-backdrop" id="paymentsBackdrop" aria-hidden="true">
            <div class="payments-modal" role="dialog" aria-modal="true" aria-labelledby="paymentsTitle">
              <button class="payments-close" id="closePaymentsBtn" type="button" aria-label="Close">✕</button>

              <div class="payments-title" id="paymentsTitle">My payments</div>
              <div class="payments-subtitle">View your payout history</div>

              <div class="payments-tabs">
                <button type="button" class="payments-tab active" data-filter="all">All</button>
                <button type="button" class="payments-tab" data-filter="pending">Pending</button>
                <button type="button" class="payments-tab" data-filter="paid">Paid</button>
                <button type="button" class="payments-tab" data-filter="failed">Failed</button>
              </div>

              <div class="payments-list" id="paymentsList">
                <div class="payments-loading">Loading payments...</div>
              </div>
            </div>
          </div>

          <script>
          (function(){
            const availableUsd = Number(window.AVAILABLE_USD || 0);
            const hasOpen = !!window.HAS_OPEN_WITHDRAWAL;

            const openBtn = document.getElementById('openPayPal');
            const openPaymentsBtn = document.getElementById('openPaymentsBtn');
            const paymentsBackdrop = document.getElementById('paymentsBackdrop');
            const closePaymentsBtn = document.getElementById('closePaymentsBtn');
            const paymentsList = document.getElementById('paymentsList');
            const paymentsTabs = Array.from(document.querySelectorAll('.payments-tab'));

            let allPayments = [];
            let currentPaymentsFilter = 'all';

            const backdrop = document.getElementById('coBackdrop');
            const closeBtn = document.getElementById('coClose');
            const amountGrid = document.getElementById('amountGrid');
            const withdrawBtn = document.getElementById('withdrawBtn');

            const confirmBackdrop = document.getElementById('confirmBackdrop');
            const confirmClose = document.getElementById('confirmClose');
            const btnConfirm = document.getElementById('btnConfirm');

            const paypalEmailInput = document.getElementById('paypalEmailInput');
            const paypalEmailConfirmInput = document.getElementById('paypalEmailConfirmInput');
            const paypalEmailHidden = document.getElementById('paypalEmailHidden');
            const amountHidden = document.getElementById('amountCents');

            const confirmAmountEl = document.getElementById('confirmAmount');
            const confirmReceiveEl = document.getElementById('confirmReceive');
            const chk1 = document.getElementById('chk1');
            const chk2 = document.getElementById('chk2');

            let selectedCents = 0;
            const fmt = (n) => '$' + Number(n).toFixed(2);

            function openModal(){
              if(hasOpen) return;
              backdrop.classList.add('open');
              backdrop.setAttribute('aria-hidden','false');

              selectedCents = 0;
              withdrawBtn.disabled = true;
              withdrawBtn.textContent = 'Choose an amount';
              Array.from(amountGrid.querySelectorAll('.amount-card.active'))
                .forEach(x => x.classList.remove('active'));

              refreshBars();
              validateAmount();
            }

            function closeModal(){
              backdrop.classList.remove('open');
              backdrop.setAttribute('aria-hidden','true');
            }

            function openConfirm(){
              const amountUsd = selectedCents / 100;

              confirmAmountEl.textContent = fmt(amountUsd);
              confirmReceiveEl.textContent = fmt(amountUsd);

              amountHidden.value = String(selectedCents);

              paypalEmailInput.value = '';
              paypalEmailConfirmInput.value = '';
              paypalEmailHidden.value = '';

              chk1.checked = false;
              chk2.checked = false;
              btnConfirm.disabled = true;

              confirmBackdrop.classList.add('open');
              confirmBackdrop.setAttribute('aria-hidden','false');

              paypalEmailInput.focus();
            }

            function closeConfirm(){
              confirmBackdrop.classList.remove('open');
              confirmBackdrop.setAttribute('aria-hidden','true');
            }

            function refreshBars(){
              const cards = Array.from(amountGrid.querySelectorAll('.amount-card'));
              cards.forEach(card => {
                const cents = Number(card.getAttribute('data-cents') || 0);
                const usd = cents / 100;
                const pct = Math.max(0, Math.min(100, (availableUsd / usd) * 100));
                const fill = card.querySelector('.fill');
                if(fill) fill.style.width = pct + '%';
              });
            }

            function validateAmount(){
              if(selectedCents <= 0){
                withdrawBtn.disabled = true;
                withdrawBtn.textContent = 'Choose an amount';
                return;
              }

              const selectedUsd = selectedCents / 100;

              if(availableUsd < selectedUsd){
                withdrawBtn.disabled = true;
                withdrawBtn.textContent = 'Insufficient balance';
                return;
              }

              withdrawBtn.disabled = false;
              withdrawBtn.textContent = 'Cash out $' + selectedUsd.toFixed(2);
            }

            function emailValid(v){
              v = (v || '').trim();
              return /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(v);
            }

            function validateConfirm(){
              const e1 = (paypalEmailInput.value || '').trim();
              const e2 = (paypalEmailConfirmInput.value || '').trim();

              paypalEmailHidden.value = e1;

              const emailsMatch = e1 !== '' && e1 === e2;
              const ok = chk1.checked && chk2.checked && emailValid(e1) && emailValid(e2) && emailsMatch;

              btnConfirm.disabled = !ok;
            }

            function fmtDate(value){
              if(!value) return '-';
              const d = new Date(value);
              if (Number.isNaN(d.getTime())) return '-';
              return d.toLocaleString('en-GB');
            }

            function escapeClientHtml(str){
              return String(str || '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
            }

            function renderPayments(){
              let items = allPayments;

              if(currentPaymentsFilter !== 'all'){
                items = items.filter(p => String(p.status || '').toLowerCase() === currentPaymentsFilter);
              }

              if(!items.length){
                paymentsList.innerHTML = '<div class="payments-empty">No payments found.</div>';
                return;
              }

              paymentsList.innerHTML = items.map((p) => {
                const status = String(p.status || 'pending').toLowerCase();
                const amount = '$' + (Number(p.amount_cents || 0) / 100).toFixed(2);

                return ''
                  + '<div class="payment-item">'
                    + '<div class="payment-left">'
                      + '<div class="payment-amount">' + amount + '</div>'
                      + '<div class="payment-meta">'
                        + '<div>PayPal: ' + escapeClientHtml(p.paypal_email || '-') + '</div>'
                        + '<div>Created: ' + escapeClientHtml(fmtDate(p.created_at)) + '</div>'
                      + '</div>'
                    + '</div>'
                    + '<div class="payment-status ' + escapeClientHtml(status) + '">' + escapeClientHtml(status) + '</div>'
                  + '</div>';
              }).join('');
            }

            async function loadPayments(){
              paymentsList.innerHTML = '<div class="payments-loading">Loading payments...</div>';

              try {
                const res = await fetch('/api/payments', {
                  method: 'GET',
                  credentials: 'same-origin'
                });

                const data = await res.json();

                if(!res.ok || !data.ok){
                  paymentsList.innerHTML = '<div class="payments-error">Failed to load payments.</div>';
                  return;
                }

                allPayments = Array.isArray(data.payments) ? data.payments : [];
                renderPayments();
              } catch (err) {
                console.error('loadPayments error:', err);
                paymentsList.innerHTML = '<div class="payments-error">Failed to load payments.</div>';
              }
            }

            function openPaymentsModal(){
              paymentsBackdrop.classList.add('open');
              paymentsBackdrop.setAttribute('aria-hidden', 'false');
              loadPayments();
            }

            function closePaymentsModal(){
              paymentsBackdrop.classList.remove('open');
              paymentsBackdrop.setAttribute('aria-hidden', 'true');
            }

            if(openBtn) openBtn.addEventListener('click', openModal);
            if(closeBtn) closeBtn.addEventListener('click', closeModal);
            if(backdrop) backdrop.addEventListener('click', (e) => { if(e.target === backdrop) closeModal(); });

            if(confirmClose) confirmClose.addEventListener('click', closeConfirm);

            if(openPaymentsBtn) openPaymentsBtn.addEventListener('click', openPaymentsModal);
            if(closePaymentsBtn) closePaymentsBtn.addEventListener('click', closePaymentsModal);

            if(paymentsBackdrop){
              paymentsBackdrop.addEventListener('click', (e) => {
                if(e.target === paymentsBackdrop) closePaymentsModal();
              });
            }

            paymentsTabs.forEach((tab) => {
              tab.addEventListener('click', () => {
                paymentsTabs.forEach(x => x.classList.remove('active'));
                tab.classList.add('active');
                currentPaymentsFilter = String(tab.getAttribute('data-filter') || 'all').toLowerCase();
                renderPayments();
              });
            });

            window.addEventListener('keydown', (e) => {
              if(e.key === 'Escape'){
                if(confirmBackdrop.classList.contains('open')) closeConfirm();
                else if(backdrop.classList.contains('open')) closeModal();
                else if(paymentsBackdrop.classList.contains('open')) closePaymentsModal();
              }
            });

            if(amountGrid){
              amountGrid.addEventListener('click', (e) => {
                const card = e.target.closest('.amount-card');
                if(!card || card.disabled) return;

                Array.from(amountGrid.querySelectorAll('.amount-card.active'))
                  .forEach(x => x.classList.remove('active'));

                card.classList.add('active');
                selectedCents = Number(card.getAttribute('data-cents') || 0);
                validateAmount();
              });
            }

if(withdrawBtn){
  withdrawBtn.addEventListener('click', () => {
    if(withdrawBtn.disabled) return;
    closeModal();
    openConfirm();
  });
}

            if(chk1) chk1.addEventListener('change', validateConfirm);
            if(chk2) chk2.addEventListener('change', validateConfirm);
            if(paypalEmailInput) paypalEmailInput.addEventListener('input', validateConfirm);
            if(paypalEmailConfirmInput) paypalEmailConfirmInput.addEventListener('input', validateConfirm);

            refreshBars();
            validateAmount();
            validateConfirm();
          })();
          </script>
      `,
    })
  );
});


app.get('/api/payments', async (req, res) => {
  try {
    if (!isLoggedIn(req)) {
      return res.status(401).json({ ok: false, error: 'Not logged in' });
    }

    const user = req.user;
    if (!user?.id) {
      return res.status(401).json({ ok: false, error: 'User not found' });
    }

    const { data, error } = await supabaseAdmin
      .from('withdrawals')
      .select('id,status,paypal_email,amount_cents,created_at')
      .eq('user_id', user.id)
      .order('created_at', { ascending: false });

    if (error) {
      console.error('GET /api/payments error:', error);
      return res.status(500).json({ ok: false, error: 'Failed to load payments' });
    }

    return res.json({
      ok: true,
      payments: data || []
    });
  } catch (err) {
    console.error('GET /api/payments crash:', err);
    return res.status(500).json({ ok: false, error: 'Server error' });
  }
});



app.post('/withdraw', async (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  try {
    const user = req.user;
    if (!user?.id) return res.redirect('/');

    const amountCents = Number(req.body.amountCents || 0);
    const paypalEmail = String(req.body.paypalEmail || '')
      .trim()
      .toLowerCase();

    // Behold de eksisterende tilladte beløb.
    if (!CASHOUT_ALLOWED_SET.has(amountCents)) {
      return res.redirect('/cashout?err=amount');
    }

    // Behold den eksisterende PayPal-emailkontrol.
    if (!isValidEmail(paypalEmail)) {
      return res.redirect('/cashout?err=email');
    }

    // Supabase håndterer saldo og udbetaling samlet.
    const { data: result, error } = await supabaseAdmin.rpc(
      'create_web_withdrawal',
      {
        p_user_id: user.id,
        p_amount_cents: amountCents,
        p_paypal_email: paypalEmail,
      }
    );

    if (error) {
      console.error('create_web_withdrawal error:', error);
      return res.redirect('/cashout?err=server');
    }

    if (result === 'already_open') {
      return res.redirect('/cashout?err=open');
    }

    if (result === 'insufficient_balance') {
      return res.redirect('/cashout?err=balance');
    }

    if (result === 'invalid_amount') {
      return res.redirect('/cashout?err=amount');
    }

    if (result !== 'success') {
      console.error('Unexpected withdrawal result:', result);
      return res.redirect('/cashout?err=server');
    }

    return res.redirect('/cashout?ok=1');

  } catch (e) {
    console.error('manual withdraw error:', e);
    return res.redirect('/cashout?err=server');
  }
});



const ADMIN_EMAIL = 'surveycashweb@gmail.com';



// SurveyCash admin: Web + Android App withdrawals. App credentials are server-only.
function appWithdrawalClient() {
  const url = process.env.SUPABASE_APP_URL;
  const key = process.env.SUPABASE_APP_SERVICE_ROLE_KEY;
  return url && key ? createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } }) : null;
}
function withdrawalAdmin(req, res) {
  if (!isLoggedIn(req) || req.user.email !== ADMIN_EMAIL) {
    res.sendStatus(403);
    return false;
  }
  return true;
}
function safeAdminPost(req, res) {
  const origin = req.get('origin');
  const referer = req.get('referer');
  const expected = new URL(BASE_URL).origin;
  try {
    const submitted = origin || (referer && new URL(referer).origin);
    if (!submitted || submitted !== expected) {
      res.status(403).send('Invalid request origin');
      return false;
    }
  } catch (_) {
    res.status(403).send('Invalid request origin');
    return false;
  }
  return true;
}
function adminWithdrawalUrl(status, source) {
  return '/admin/withdrawals?status=' + encodeURIComponent(status) + '&source=' + encodeURIComponent(source);
}

app.get('/admin/withdrawals', async (req, res) => {
  if (!withdrawalAdmin(req, res)) return;
  const status = ['pending','paid','failed','all'].includes(req.query.status) ? req.query.status : 'pending';
  const source = ['all','web','app'].includes(req.query.source) ? req.query.source : 'all';
  const rows = [];
  const warnings = [];
  if (source !== 'app') {
    let q = supabaseAdmin.from('withdrawals').select('*').order('created_at', { ascending: false }).limit(1000);
    if (status === 'pending') q = q.in('status', ['pending','processing']);
    else if (status !== 'all') q = q.eq('status', status);
    const { data, error } = await q;
    if (error) {
      console.error('Web withdrawals load error:', error);
      return res.status(500).send('Could not load Web withdrawals. Please check server logs.');
    }
    rows.push(...(data || []).map(w => ({ ...w, source: 'web' })));
  }
  if (source !== 'web') {
    const client = appWithdrawalClient();
    if (!client) {
      warnings.push('App connection is not configured in Render.');
    } else {
      let q = client.from('app_withdrawals').select('*').order('created_at', { ascending: false }).limit(1000);
      if (status === 'pending') q = q.in('status', ['pending','processing']);
      else if (status !== 'all') q = q.eq('status', status);
      const { data, error } = await q;
      if (error) {
        console.error('App withdrawals load error:', error);
        warnings.push('App withdrawals could not be loaded. Check Render logs.');
      } else rows.push(...(data || []).map(w => ({ ...w, source: 'app' })));
    }
  }
  rows.sort((a,b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());
  const count = rows.length;
  const totalCents = rows.reduce((n,w) => n + Number(w.amount_cents || 0), 0);
  const webCount = rows.filter(w => w.source === 'web').length;
  const appCount = count - webCount;
  const renderRows = rows.map(w => {
    const action = '/admin/withdrawals/' + encodeURIComponent(w.source) + '/' + encodeURIComponent(w.id);
    const canProcess = w.status === 'pending' || w.status === 'processing';
    const email = escapeHtml(w.paypal_email || '—');
    const id = escapeHtml(String(w.id));
    const date = new Date(w.created_at);
    const formattedDate = Number.isFinite(date.getTime()) ? date.toLocaleString('en-GB', { timeZone: 'UTC', year:'numeric',month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit' }) + ' UTC' : escapeHtml(String(w.created_at || '—'));
    const state = String(w.status || '').toLowerCase();
    return `<tr data-search="${escapeHtml((String(w.paypal_email || '') + ' ' + String(w.id)).toLowerCase())}">
      <td><span class="source-tag ${w.source}">${w.source === 'web' ? 'Website' : 'Android App'}</span></td>
      <td><span class="id-text" title="${id}">${id}</span></td>
      <td><span class="email-text">${email}</span></td>
      <td class="amount">$${formatUsdFromCents(Number(w.amount_cents || 0))}</td>
      <td><span class="status-tag ${escapeHtml(state)}">${escapeHtml(state)}</span></td>
      <td class="date">${formattedDate}</td>
      <td class="actions">${canProcess ? `
        <form method="POST" action="${action}/paid" class="action-form" data-kind="paid" data-email="${email}" data-amount="$${formatUsdFromCents(Number(w.amount_cents || 0))}"><button type="submit" class="action-button paid-button">Mark paid</button></form>
        <form method="POST" action="${action}/failed" class="action-form" data-kind="failed" data-email="${email}" data-amount="$${formatUsdFromCents(Number(w.amount_cents || 0))}"><button type="submit" class="action-button failed-button">Mark failed</button></form>
      ` : '<span class="muted">Completed</span>'}</td>
    </tr>`;
  }).join('');
  const statusLink = (v, label) => `<a class="filter ${status===v?'active':''}" href="${adminWithdrawalUrl(v,source)}">${label}</a>`;
  const sourceLink = (v, label) => `<a class="filter ${source===v?'active':''}" href="${adminWithdrawalUrl(status,v)}">${label}</a>`;
  res.set('Cache-Control', 'no-store');
  res.set('X-Content-Type-Options', 'nosniff');
  res.send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Withdrawals · SurveyCash Admin</title>
<style>
:root{color-scheme:dark;font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}*{box-sizing:border-box}body{margin:0;background:#07101f;color:#e5e7eb;min-height:100vh}a{color:inherit;text-decoration:none}.topbar{background:#111827;border-bottom:1px solid #273244;padding:19px max(24px,calc((100vw - 1360px)/2));display:flex;justify-content:space-between;align-items:center;gap:15px}.brand{font-size:25px;font-weight:850;letter-spacing:-.8px;color:white}.brand b{color:#fbbf24}.admin-label{border:1px solid #3b4559;color:#aebbd0;border-radius:20px;padding:6px 11px;font-size:11px;letter-spacing:1px;font-weight:800}.container{max-width:1408px;padding:34px 24px 60px;margin:auto}.heading{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-bottom:25px}h1{margin:0 0 6px;font-size:30px;letter-spacing:-.7px}.sub{color:#94a3b8;font-size:14px}.refresh{background:#182437;border:1px solid #37445a;border-radius:10px;padding:10px 16px;font-size:13px;font-weight:750}.refresh:hover{background:#243249}.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:24px}.stat{background:#111c2d;border:1px solid #253148;border-radius:15px;padding:20px}.stat-label{color:#98a8c1;font-size:12px;font-weight:700;margin-bottom:9px}.stat-value{font-size:27px;font-weight:800;letter-spacing:-.5px;color:#fff}.stat-value.gold{color:#fbbf24}.panel{background:#111c2d;border:1px solid #253148;border-radius:17px;overflow:hidden}.toolbar{padding:20px;display:flex;align-items:center;gap:18px;justify-content:space-between;flex-wrap:wrap;border-bottom:1px solid #263247}.filter-block{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.filter-label{color:#8fa0b9;font-size:12px;font-weight:800;margin-right:4px;text-transform:uppercase;letter-spacing:.5px}.filter{font-size:13px;font-weight:750;padding:9px 14px;border-radius:9px;border:1px solid transparent;color:#9eacc1}.filter:hover{background:#202e44;color:white}.filter.active{background:#fbbf24;color:#101827}.tools{padding:17px 20px;display:flex;gap:16px;align-items:center;justify-content:space-between;flex-wrap:wrap}.search{background:#0b1525;border:1px solid #344258;border-radius:10px;padding:11px 13px;color:#fff;min-width:min(340px,100%);font-size:14px;outline:none}.search:focus{border-color:#fbbf24}.results-count{font-size:12px;color:#92a3bb}.table-scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:1000px}th{text-align:left;color:#94a3b8;text-transform:uppercase;letter-spacing:.6px;font-size:11px;font-weight:800;background:#0c1727;padding:15px 18px}td{padding:16px 18px;border-top:1px solid #243047;font-size:13px}tbody tr:hover{background:#162338}.source-tag,.status-tag{display:inline-block;padding:6px 10px;border-radius:8px;font-size:11px;font-weight:850;white-space:nowrap}.source-tag.web{background:#223654;color:#a9c9ff}.source-tag.app{background:#3a2f15;color:#fcd779}.status-tag{background:#283446;color:#c5d0e0;text-transform:capitalize}.status-tag.pending,.status-tag.processing{background:#3c311a;color:#ffd16b}.status-tag.paid{background:#173d32;color:#7fe4b5}.status-tag.failed{background:#47252b;color:#ff9fa9}.id-text{font-family:ui-monospace,Consolas,monospace;font-size:11px;max-width:170px;display:inline-block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:middle;color:#a6b6cc}.email-text{color:#f0f5fd;font-weight:650}.amount{font-weight:850;color:#fff;white-space:nowrap}.date{white-space:nowrap;color:#a7b6ca}.actions{white-space:nowrap}.action-form{display:inline-block;margin:2px 5px 2px 0}.action-button{cursor:pointer;border-radius:8px;padding:9px 12px;font-size:12px;font-weight:800;border:1px solid transparent}.paid-button{background:#fbbf24;color:#111827}.paid-button:hover{background:#f59e0b}.failed-button{background:#263246;color:#ffadb4;border-color:#62404a}.failed-button:hover{background:#382d3b}.action-button:disabled{opacity:.5;cursor:wait}.muted{color:#74849c}.warning{background:#382c17;border:1px solid #76571f;color:#ffd37b;border-radius:10px;padding:13px 16px;margin-bottom:18px;font-size:13px}.empty{text-align:center;padding:44px;color:#9caac1}.footnote{font-size:12px;color:#8292aa;margin-top:15px;line-height:1.5}@media(max-width:760px){.container{padding:22px 13px}.topbar{padding:15px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.stat{padding:15px}.stat-value{font-size:22px}.toolbar{gap:12px;padding:14px}.tools{padding:14px}.search{width:100%}h1{font-size:25px}}
</style></head><body>
<header class="topbar"><div class="brand">Survey<b>Cash</b></div><span class="admin-label">ADMIN PANEL</span></header>
<main class="container"><div class="heading"><div><h1>Withdrawals</h1><div class="sub">Manage manual PayPal payouts from the website and Android app.</div></div><a class="refresh" href="${adminWithdrawalUrl(status,source)}">↻ Refresh</a></div>
${warnings.map(w=>`<div class="warning">⚠ ${escapeHtml(w)}</div>`).join('')}
<section class="stats"><div class="stat"><div class="stat-label">Withdrawals shown</div><div class="stat-value">${count}</div></div><div class="stat"><div class="stat-label">Total amount shown</div><div class="stat-value gold">$${formatUsdFromCents(totalCents)}</div></div><div class="stat"><div class="stat-label">Website</div><div class="stat-value">${webCount}</div></div><div class="stat"><div class="stat-label">Android App</div><div class="stat-value">${appCount}</div></div></section>
<section class="panel"><div class="toolbar"><div class="filter-block"><span class="filter-label">Status</span>${statusLink('pending','Pending')}${statusLink('paid','Paid')}${statusLink('failed','Failed')}${statusLink('all','All')}</div><div class="filter-block"><span class="filter-label">Source</span>${sourceLink('all','All sources')}${sourceLink('web','Web')}${sourceLink('app','App')}</div></div>
<div class="tools"><input id="search" class="search" type="search" placeholder="Search PayPal email or withdrawal ID" aria-label="Search withdrawals"><span class="results-count" id="results-count">${count} result${count===1?'':'s'}</span></div>
<div class="table-scroll"><table><thead><tr><th>Source</th><th>Withdrawal ID</th><th>PayPal email</th><th>Amount</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead><tbody id="withdrawal-rows">${renderRows || '<tr class="no-records"><td colspan="7" class="empty">No withdrawals found for these filters.</td></tr>'}</tbody></table></div></section>
<div class="footnote">Amounts are in USD. “Mark paid” is for payments already sent through PayPal; this panel does not send money automatically. Summary reflects the selected filters (up to 1,000 latest records per source).</div></main>
<script>
(function(){
  var search=document.getElementById('search');var counter=document.getElementById('results-count');
  search.addEventListener('input',function(){var term=search.value.toLowerCase().trim();var shown=0;document.querySelectorAll('#withdrawal-rows tr[data-search]').forEach(function(row){var match=row.getAttribute('data-search').includes(term);row.hidden=!match;if(match)shown++;});counter.textContent=shown+' result'+(shown===1?'':'s');});
  document.querySelectorAll('.action-form').forEach(function(form){form.addEventListener('submit',function(e){var kind=form.getAttribute('data-kind');var email=form.getAttribute('data-email');var amount=form.getAttribute('data-amount');var msg=kind==='paid'?'Have you ALREADY sent '+amount+' to '+email+' via PayPal? This will mark the request paid but will NOT send money.':'Mark the '+amount+' withdrawal for '+email+' as failed? For app withdrawals this refunds the reserved balance.';if(!window.confirm(msg)){e.preventDefault();return;}form.querySelector('button').disabled=true;});});
})();
</script></body></html>`);
});

// Explicit source in the URL prevents cross-project ID collisions.
app.post('/admin/withdrawals/:source/:id/:decision', async (req, res) => {
  if (!withdrawalAdmin(req, res) || !safeAdminPost(req, res)) return;
  const { source, id, decision } = req.params;
  if (!['paid','failed'].includes(decision) || !['web','app'].includes(source)) return res.sendStatus(400);
  if (source === 'app') {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) return res.sendStatus(400);
    const client = appWithdrawalClient();
    if (!client) return res.status(503).send('App database not configured');
    const { data, error } = await client.rpc('admin_finish_app_withdrawal', { p_id: id, p_status: decision });
    if (error) {
      console.error('App withdrawal decision failed:', error);
      return res.status(500).send('Could not process App withdrawal. Check logs.');
    }
    if (data !== true) return res.status(409).send('Withdrawal already processed. Refresh admin page.');
    return res.redirect('/admin/withdrawals?status=pending&source=app');
  }
  // Existing Web payout behavior retained, but reject duplicate processing.
  const webId = Number(id);
  if (!Number.isSafeInteger(webId) || webId <= 0) return res.sendStatus(400);
  const { data: w, error: wErr } = await supabaseAdmin.from('withdrawals').select('*').eq('id', webId).single();
  if (wErr || !w) return res.sendStatus(404);
  if (!['pending','processing'].includes(w.status)) return res.status(409).send('Withdrawal already processed. Refresh admin page.');
  const { data: changed, error: changeErr } = await supabaseAdmin.from('withdrawals')
    .update({ status: decision, error_text: decision === 'failed' ? 'Manual payout failed' : null })
    .eq('id', webId).in('status', ['pending','processing']).select('id');
  if (changeErr) return res.status(500).send('Could not update Web withdrawal');
  if (!changed || changed.length !== 1) return res.status(409).send('Withdrawal already processed. Refresh admin page.');
  if (decision === 'paid') {
    const { data: prof, error: profErr } = await supabaseAdmin.from('profiles').select('pending_cents').eq('user_id', w.user_id).single();
    if (profErr) return res.status(500).send('Web withdrawal marked paid; pending balance update failed. Contact developer.');
    const { error: balanceErr } = await supabaseAdmin.from('profiles').update({ pending_cents: Math.max(0, Number(prof.pending_cents || 0) - Number(w.amount_cents || 0)) }).eq('user_id', w.user_id);
    if (balanceErr) return res.status(500).send('Web withdrawal marked paid; pending balance update failed. Contact developer.');
  } else {
    const { error: refundErr } = await supabaseAdmin.rpc('fail_cashout_return_funds', { p_withdrawal_id: webId });
    if (refundErr) {
      console.error('Web withdrawal refund error:', refundErr);
      return res.status(500).send('Web withdrawal marked failed; refund needs manual review. Contact developer.');
    }
  }
  return res.redirect('/admin/withdrawals?status=pending&source=web');
});












app.get('/support', (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  const bodyHtml = `
  <style>
    html, body{
      min-height:100%;
      margin:0;
      overflow-x:hidden;
      background:#111827;
    }

    main,
    .container,
    .page,
    .content{
      margin-left:0 !important;
      margin-right:0 !important;
      max-width:none !important;
    }

    main{
      position:relative;
      max-width:none !important;
      margin:0 !important;
      padding:0 !important;
      background:#111827;
    }

.support-page{
  position:relative;
  width:100%;
  box-sizing:border-box;
  background:#111827;

  min-height:calc(100vh - 64px);
  display:flex;
  flex-direction:column;
}

.support-area{
  background:#111827;
  padding:24px 0 0;
  flex:1;
}

.support-shell{
  position:relative;
  z-index:2;
  display:block;
  max-width:1000px;
  width:100%;
  margin:0 auto;
}

    .support-card{
      position:relative;
      border-radius:22px;
      border:1px solid rgba(255,255,255,.06);
      background:#111827;
      box-shadow:0 10px 35px rgba(0,0,0,.25);
      overflow:hidden;
    }

    .support-card::before{
      display:none;
    }

    .faq-card{
      padding:24px;
      display:flex;
      flex-direction:column;
      background:#151c2e;
    }

    .contact-card{
      padding:20px 20px 18px;
      display:flex;
      flex-direction:column;
      justify-content:space-between;
      background:#151c2e;
    }

    .support-kicker{
      display:inline-flex;
      align-items:center;
      gap:8px;
      font-size:12px;
      font-weight:800;
      letter-spacing:.12em;
      text-transform:uppercase;
      color:#fbbf24;
      margin-bottom:10px;
    }

    .support-title{
      margin:0;
      font-size:34px;
      line-height:1.02;
      font-weight:900;
      color:#ffffff;
      letter-spacing:-.02em;
    }

    .faq-grid{
      margin-top:16px;
      display:grid;
      grid-template-columns:repeat(2, 1fr);
      gap:10px;
      flex:1;
    }

    .faq-item{
      border-radius:12px;
      border:1px solid rgba(255,255,255,.06);
      background:#111827;
      padding:12px 14px;
      display:flex;
      align-items:flex-start;
      gap:10px;
    }

    .faq-item:hover{
      transform:translateY(-2px);
      border-color:rgba(255,255,255,.12);
      background:#1b2438;
    }

    .faq-q{
      margin:0 0 6px;
      font-size:16px;
      font-weight:900;
      color:#fbbf24;
      line-height:1.35;
    }

    .faq-a{
      color:#ffffff;
      font-size:15px;
      line-height:1.6;
    }

    .faq-icon{
      flex:0 0 24px;
      width:24px;
      height:24px;
      border-radius:999px;
      display:inline-flex;
      align-items:center;
      justify-content:center;
      background:rgba(251,191,36,.14);
      color:#fbbf24;
      font-size:13px;
      font-weight:900;
      margin-top:1px;
    }

    .contact-top{
      display:flex;
      flex-direction:column;
      gap:14px;
    }

    .contact-title{
      margin:0;
      font-size:31px;
      line-height:1.02;
      font-weight:900;
      color:#ffffff;
      letter-spacing:-.02em;
    }

    .ai-coming{
      text-align:center;
      font-size:28px;
      font-weight:800;
      color:#ffffff;
      padding:40px 0;
      letter-spacing:.5px;
    }

    .support-bottom-fill{
  display:none;
}

.support-footer-content{
  position:relative;
  width:100%;
  height:auto;
  display:block;
  margin-top:30px;
  background:#151c2e;
  border-top:1px solid rgba(255,255,255,.04);
}

    .support-footer-inner{
      width:100%;
      max-width:1280px;
      padding:26px 36px 0;
      display:grid;
      grid-template-columns:1.7fr 1fr 1fr 1fr 1fr;
      gap:36px;
      box-sizing:border-box;
      pointer-events:auto;
    }

    .footer-brand{
      display:flex;
      flex-direction:column;
      align-items:flex-start;
    }

    .footer-logo{
      font-size:22px;
      font-weight:900;
      line-height:1;
      color:#fff;
      margin-bottom:18px;
    }

    .footer-logo .white{
      color:#ffffff;
    }

    .footer-logo .accent{
      color:#fbbf24;
    }

    .footer-brand-text{
      max-width:380px;
      color:rgba(255,255,255,.62);
      font-size:14px;
      line-height:1.55;
      margin-bottom:18px;
    }

    .footer-trust{
      display:flex;
      align-items:center;
    }

    .footer-trust-link{
      display:flex;
      align-items:center;
      gap:10px;
      color:#ffffff;
      text-decoration:none;
      font-size:12px;
      font-weight:700;
    }

    .footer-trust-img{
      height:42px;
      width:auto;
      display:block;
    }

    .footer-trust-link:hover{
      text-decoration:underline;
    }

    .footer-trust-link span{
      font-size:14px;
    }

    .footer-col-title{
      color:#fbbf24;
      font-size:16px;
      font-weight:900;
      margin:0 0 22px;
    }

    .footer-link{
      display:block;
      color:#ffffff;
      text-decoration:none;
      font-size:15px;
      font-weight:700;
      margin-bottom:22px;
      opacity:.95;
    }

    .footer-link:hover{
      opacity:1;
    }

@media (min-width:761px){
  html, body{
    overflow-x:hidden;
    overflow-y:auto;
  }

  main{
    min-height:auto;
    height:auto;
    overflow:visible;
  }
}

    @media (max-width:1200px){
      .support-footer-inner{
        grid-template-columns:1.7fr 1fr 1fr 1fr;
        gap:28px;
      }

      .footer-col.social{
        display:none;
      }
    }

    @media (max-width:1100px){
      .support-shell{
        grid-template-columns:1.25fr .95fr;
      }

      .faq-grid{
        grid-template-columns:1fr;
      }

      .support-footer-inner{
        grid-template-columns:1.5fr 1fr 1fr;
        gap:28px;
      }

      .footer-col.legal{
        display:none;
      }
    }

@media (max-width:900px){

  .support-shell{
    grid-template-columns:1fr;
    gap:16px;
  }

  .faq-grid{
    grid-template-columns:1fr;
  }

  .faq-card,
  .contact-card{
    padding:20px 16px;
  }

  .support-title{
    font-size:32px;
  }

  .contact-title{
    font-size:30px;
  }

}

    @media (max-width:760px){
      html, body, main, .support-page, .support-area{
        background:#111827;
      }

      html, body{
        min-height:0;
        height:auto;
        overflow-x:hidden !important;
        overflow-y:auto !important;
      }

      main{
        min-height:auto !important;
        height:auto !important;
        max-height:none !important;
        overflow:visible !important;
      }

      .support-page{
        min-height:auto !important;
        height:auto !important;
        overflow:visible !important;
        margin:0 !important;
        padding:0 !important;
      }

      .support-area{
        padding:20px 14px 0;
      }

      .support-shell{
        grid-template-columns:1fr;
        height:auto;
        gap:16px;
      }

      .faq-card,
      .contact-card{
        padding:20px 16px;
      }

      .support-title{
        font-size:32px;
      }

      .contact-title{
        font-size:30px;
      }

      .faq-grid{
        grid-template-columns:1fr;
      }

      .faq-q{
        font-size:17px;
      }

      .faq-a{
        font-size:15.5px;
      }

      .ai-coming{
        font-size:25px;
        padding:30px 0 18px;
      }

      .support-bottom-fill{
        display:none;
      }

      .support-footer-content{
        position:relative;
        left:auto;
        transform:none;
        bottom:auto;
        width:100%;
        height:auto;
        display:block;
        margin-top:18px;
        padding:16px 0 12px;
        background:#151c2e;
        border-top:1px solid rgba(255,255,255,.04);
      }

      .support-footer-inner{
        width:100%;
        max-width:100%;
        padding:0 14px 8px;
        display:grid;
        grid-template-columns:1fr 1fr 1fr;
        gap:18px;
        box-sizing:border-box;
        align-items:start;
      }

      .footer-brand{
        grid-column:1 / -1;
      }

      .footer-logo{
        font-size:18px;
        margin-bottom:10px;
      }

      .footer-brand-text{
        max-width:none;
        font-size:12px;
        line-height:1.45;
        margin-bottom:10px;
      }

      .footer-trust-link{
        gap:8px;
      }

      .footer-trust-link span{
        font-size:12px;
      }

      .footer-trust-img{
        height:24px;
      }

      .footer-col-title{
        font-size:14px;
        margin:0 0 10px;
      }

      .footer-link{
        font-size:13px;
        margin-bottom:10px;
      }

      .footer-col:nth-of-type(2){
        display:none;
      }

      .footer-col.legal,
      .footer-col.social{
        display:block;
      }
    }

    @media (max-width:560px){
      .support-area{
        padding:20px 14px 0;
      }

      .support-footer-inner{
        grid-template-columns:1fr 1fr 1fr;
        gap:14px;
        padding:0 12px 8px;
      }

      .footer-brand{
        grid-column:1 / -1;
      }

      .footer-logo{
        font-size:17px;
      }

      .footer-brand-text{
        font-size:11px;
        line-height:1.4;
      }

      .footer-col-title{
        font-size:13px;
      }

      .footer-link{
        font-size:12px;
        margin-bottom:8px;
      }

      .footer-trust-link span{
        font-size:11px;
      }

      .footer-trust-img{
        height:22px;
      }

      .footer-col:nth-of-type(2){
        display:none;
      }

      .footer-col.legal,
      .footer-col.social{
        display:block;
      }
    }
  </style>

  <div class="support-page">
    <div class="support-area">
      <div class="support-shell">

        <div class="support-card faq-card">
          <div class="support-kicker">Help Center</div>
          <h1 class="support-title">Frequently asked questions</h1>

          <div class="faq-grid">

            <div class="faq-item">
              <span class="faq-icon">?</span>
              <div>
                <div class="faq-q">How do I earn money?</div>
                <div class="faq-a">You can earn by completing surveys, testing apps, playing games and finishing offers from our partners.</div>
              </div>
            </div>

            <div class="faq-item">
              <span class="faq-icon">?</span>
              <div>
                <div class="faq-q">How long do payments take?</div>
                <div class="faq-a">Payments are usually processed within 0-72 hours.</div>
              </div>
            </div>

            <div class="faq-item">
              <span class="faq-icon">?</span>
              <div>
                <div class="faq-q">Why did I not receive a reward for completing my task?</div>
                <div class="faq-a">Rewards may fail if the task was not completed correctly or was already completed before.</div>
              </div>
            </div>

            <div class="faq-item">
              <span class="faq-icon">?</span>
              <div>
                <div class="faq-q">Why was my cashout failed?</div>
                <div class="faq-a">A cashout can fail if the PayPal email is incorrect or cannot receive payments.</div>
              </div>
            </div>

            <div class="faq-item">
              <span class="faq-icon">?</span>
              <div>
                <div class="faq-q">What do I do if I completed a task correctly but didn’t get paid?</div>
                <div class="faq-a">Please contact the offerwall support where you completed the task so they can review the completion.</div>
              </div>
            </div>

            <div class="faq-item">
              <span class="faq-icon">?</span>
              <div>
                <div class="faq-q">Why do I get disqualified from surveys?</div>
                <div class="faq-a">Survey providers look for specific demographics. If you do not match the requirements for a survey, you may be screened out.</div>
              </div>
            </div>

          </div>
        </div>


      </div>
    </div>

    <div class="support-bottom-fill"></div>

    <div class="support-footer-content">
      <div class="support-footer-inner">

        <div class="footer-brand">
          <div class="footer-logo"><span class="white">Survey</span><span class="accent">Cash</span></div>

          <div class="footer-brand-text">
            SurveyCash is built to make earning simple. Complete surveys, explore offers and turn your time online into real rewards with quick payouts.
          </div>

          <div class="footer-trust">
            <a href="https://www.trustpilot.com/review/surveycash.website" target="_blank" class="footer-trust-link">
              <span>Rate us on Trustpilot</span>
              <img src="/img/trustpilot-mission.png" class="footer-trust-img">
            </a>
          </div>
        </div>

        <div class="footer-col">
          <div class="footer-col-title">SurveyCash</div>
          <a href="/surveys" class="footer-link">Surveys</a>
<a href="/games" class="footer-link">Games</a>
          <a href="/cashout" class="footer-link">Cash Out</a>
          <a href="/support" class="footer-link">Support</a>
        </div>

        <div class="footer-col">
          <div class="footer-col-title">Help</div>
          <a href="/support" class="footer-link">FAQ</a>
          <a href="/support" class="footer-link">Contact</a>
        </div>

        <div class="footer-col legal">
          <div class="footer-col-title">Info</div>
          <a href="/terms" class="footer-link">Terms</a>
          <a href="/privacy" class="footer-link">Privacy</a>
        </div>

        <div class="footer-col social">
          <div class="footer-col-title">Social</div>
          <a href="https://www.tiktok.com/@surveycashh?lang=da" target="_blank" rel="noopener noreferrer" class="footer-link">TikTok</a>
          <a href="https://x.com/SurveyCashh" target="_blank" rel="noopener noreferrer" class="footer-link">X</a>
        </div>

      </div>
    </div>
  </div>
  `;

  res.send(
    page(
      req,
      'Support — SurveyCash',
      '/support',
      bodyHtml
    )
  );
});

// ---------- Auth: finish login after email verification ----------
app.post('/auth/finish', async (req, res) => {
  try {
    const accessToken = String(req.body.access_token || '').trim();
    if (!accessToken) return res.status(400).json({ ok: false });

    const { data, error } = await supabaseAdmin.auth.getUser(accessToken);
    if (error || !data?.user?.id) {
      return res.status(401).json({ ok: false });
    }

if (!data.user.email_confirmed_at) {
  return res.status(403).json({ ok: false, error: 'email_not_verified' });
}

const userId = data.user.id;

// Lav din egen cookie-session
const { token, expiresAt } = await createSession(userId);

    res.cookie('session', token, {
      httpOnly: true,
      secure: IS_PROD,
      sameSite: 'Lax',
      expires: expiresAt,
      path: '/',
    });

    // ✅ HER: ryd pending email når user er verified/logged in
    res.clearCookie('pending_email', {
      httpOnly: true,
      secure: IS_PROD,
      sameSite: 'Lax',
      path: '/',
    });

    return res.json({ ok: true });
  } catch (e) {
    console.error('auth finish error:', e);
    return res.status(500).json({ ok: false });
  }
});



// ---------- Auth: resend verification email ----------
app.post('/auth/resend-verify', authLimiter, async (req, res) => {
  try {
    const pendingEmail = String(req.cookies.pending_email || '').trim().toLowerCase();

    if (!pendingEmail) {
      return res.status(400).json({ ok: false, error: 'missing_email' });
    }

    const { error } = await supabasePublic.auth.resend({
      type: 'signup',
      email: pendingEmail,
      options: {
        emailRedirectTo: 'https://surveycash.website/verified',
      },
    });

    if (error) {
      console.error('resend verify error:', error);
      return res.status(500).json({ ok: false });
    }

    return res.json({ ok: true });
  } catch (e) {
    console.error('resend fatal:', e);
    return res.status(500).json({ ok: false });
  }
});

// ---------- Auth: check if pending user verified email ----------
app.get('/auth/check-verified', async (req, res) => {
  try {
    const pendingUserId = String(req.cookies.pending_user_id || '').trim();

    if (!pendingUserId) {
      return res.json({ ok: true, verified: false });
    }

    const { data, error } =
      await supabaseAdmin.auth.admin.getUserById(pendingUserId);

    if (error || !data?.user) {
      return res.json({ ok: true, verified: false });
    }

    return res.json({
      ok: true,
      verified: !!data.user.email_confirmed_at,
    });
  } catch (e) {
    console.error('check verified error:', e);
    return res.status(500).json({ ok: false, verified: false });
  }
});

// --- Auth handlers (modal) — Signup with email verification ---
app.post('/signup', authLimiter, async (req, res) => {
  let createdUserId = null;

  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const usernameRaw = String(req.body.username || '').trim();
    const username = usernameRaw.toLowerCase();

    if (!isValidEmail(email) || password.length < 6 || !username) {
      return res.redirect('/?authError=invalid&mode=signup');
    }

    // 1️⃣ Pre-check username (vi gemmer lowercase)
    const { data: existing } = await supabaseAdmin
      .from('profiles')
      .select('user_id')
      .eq('username', username)
      .maybeSingle();

    if (existing) {
      return res.redirect('/?authError=username_taken&mode=signup');
    }

    // 2️⃣ Sign up via PUBLIC client → Supabase sender verify-mail
    const { data: signData, error: signErr } = await supabasePublic.auth.signUp({
      email,
      password,
      options: {
        emailRedirectTo: 'https://surveycash.website/verified',
      },
    });

    if (signErr) {
      const msg = String(signErr.message || '').toLowerCase();
      if (msg.includes('already') || msg.includes('registered')) {
        return res.redirect('/?authError=exists&mode=signup');
      }
      console.error('Signup signUp error:', signErr);
      return res.redirect('/?authError=unknown&mode=signup');
    }

    if (!signData?.user?.id) {
      return res.redirect('/?authError=unknown&mode=signup');
    }

    createdUserId = signData.user.id;

    // 3️⃣ Update profile username (trigger laver typisk row når auth user oprettes)
    const { error: upErr } = await supabaseAdmin
      .from('profiles')
      .update({ username })
      .eq('user_id', createdUserId);

    if (upErr) {
      if (upErr.code === '23505') {
        await supabaseAdmin.auth.admin.deleteUser(createdUserId);
        return res.redirect('/?authError=username_taken&mode=signup');
      }
      console.error('Signup profile update error:', upErr);
      await supabaseAdmin.auth.admin.deleteUser(createdUserId);
      return res.redirect('/?authError=unknown&mode=signup');
    }

    // 4️⃣ IKKE log ind – bed brugeren tjekke mail


res.cookie('pending_email', email, {
  httpOnly: true,
  secure: IS_PROD,
  sameSite: 'Lax',
  maxAge: 1000 * 60 * 60 * 24 * 7, // 7 dage
  path: '/',
});

res.cookie('pending_user_id', createdUserId, {
  httpOnly: true,
  secure: IS_PROD,
  sameSite: 'Lax',
  maxAge: 1000 * 60 * 60 * 24 * 7, // 7 dage
  path: '/',
});

    return res.redirect('/?authError=checkemail&mode=login');
  } catch (err) {
    console.error('Signup fatal:', err);

    try {
      if (createdUserId) {
        await supabaseAdmin.auth.admin.deleteUser(createdUserId);
      }
    } catch {}

    return res.redirect('/?authError=unknown&mode=signup');
  }
});


// --- Auth handlers (modal) — Supabase login ---
app.post('/login', loginLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!email || !email.includes('@') || password.length < 6) {
      return res.redirect('/?authError=invalid&mode=login');
    }

    const { data: profile, error: pErr } = await supabaseAdmin
      .from('profiles')
      .select('user_id')
      .eq('email', email)
      .maybeSingle();

    if (pErr) {
      console.error('Login profile lookup error:', pErr);
      return res.redirect('/?authError=unknown&mode=login');
    }

    if (!profile) {
      return res.redirect('/?authError=nouser&mode=login');
    }

    const { data: authData, error: signErr } =
      await supabasePublic.auth.signInWithPassword({
        email,
        password,
      });

    if (signErr) {
      const msg = String(signErr.message || '').toLowerCase();

      if (
        msg.includes('not confirmed') ||
        msg.includes('email not confirmed') ||
        msg.includes('confirm') ||
        msg.includes('verified')
      ) {
        return res.redirect('/?authError=checkemail&mode=login');
      }

      return res.redirect('/?authError=badpass&mode=login');
    }

    // ✅ STOP hvis email ikke er verificeret
    if (!authData?.user?.email_confirmed_at) {
      return res.redirect('/?authError=notconfirmed&mode=login');
    }

    // ✅ Login OK
    const { token, expiresAt } = await createSession(profile.user_id);

    res.cookie('session', token, {
      httpOnly: true,
      secure: IS_PROD,
      sameSite: 'Lax',
      expires: expiresAt,
      path: '/',
    });

    return res.redirect('/');
  } catch (err) {
    console.error('Login fejl:', err);
    return res.redirect('/?authError=unknown&mode=login');
  }
});

app.post('/auth/forgot-password', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();

    if (!email) {
      return res.status(400).json({ error: 'Enter your email.' });
    }

    const { data: profile, error: profileError } = await supabaseAdmin
      .from('profiles')
      .select('user_id, email')
      .ilike('email', email)
      .maybeSingle();

    if (profileError) {
      console.error('Forgot password profile lookup error:', profileError);
      return res.status(500).json({ error: 'Something went wrong. Please try again.' });
    }

    if (profile) {
      const { error: resetError } = await supabaseAdmin.auth.resetPasswordForEmail(email, {
        redirectTo: 'https://surveycash.website/reset-password',
      });

      if (resetError) {
        console.error('Supabase reset email error:', resetError);
        return res.status(500).json({ error: 'Could not send reset email right now.' });
      }
    }

    return res.json({
      ok: true,
      message: 'If an account exists for that email, a reset link has been sent.',
    });
  } catch (err) {
    console.error('Forgot password route error:', err);
    return res.status(500).json({ error: 'Something went wrong. Please try again.' });
  }
});


app.get('/reset-password', (req, res) => {
  return res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>Reset password - SurveyCash</title>
      <script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>
<style>
  *{box-sizing:border-box}

  body{
    margin:0;
    min-height:100vh;
    display:flex;
    align-items:center;
    justify-content:center;
    background:#111827;
    font-family:Arial,sans-serif;
    color:#e5e7eb;
    padding:20px;
  }

  .card{
    width:100%;
    max-width:420px;
    background:#1a1f2b;
    border:1px solid #1f2937;
    border-radius:24px;
    padding:32px 28px 28px;
    box-shadow:0 32px 90px rgba(0,0,0,.75);
  }

  h1{
    margin:0 0 12px;
    font-size:24px;
    font-weight:700;
    color:#ffffff;
  }

  p{
    margin:0 0 18px;
    color:#cbd5e1;
    font-size:14px;
    line-height:1.5;
  }

  form{
    display:flex;
    flex-direction:column;
    gap:0;
  }

  input{
    width:100%;
    padding:12px 14px;
    border-radius:10px;
    border:1px solid #2a3240;
    background:#131822;
    color:#e5e7eb;
    font-size:16px;
    margin-bottom:14px;
    outline:none;
  }

  input::placeholder{
    color:#6b7280;
  }

  input:focus{
    border-color:#4b5563;
    box-shadow:none;
    outline:none;
  }

  button{
    width:100%;
    padding:12px 14px;
    border-radius:10px;
    border:1px solid #d97706;
    background:#fbbf24;
    color:#111827;
    font-size:14px;
    font-weight:700;
    cursor:pointer;
    margin-top:6px;
  }

  button:hover{
    background:#f59e0b;
  }

  button:disabled{
    opacity:0.65;
    cursor:not-allowed;
  }

  #msg{
    margin-top:14px;
    min-height:20px;
    font-size:14px;
    line-height:1.4;
  }
</style>
    </head>
    <body>
      <div class="card">
        <h1>Set new password</h1>
        <p>Enter your new password below.</p>

        <form id="resetForm">
          <input id="password" type="password" placeholder="New password" minlength="6" required />
          <input id="password2" type="password" placeholder="Repeat new password" minlength="6" required />
          <button type="submit" id="submitBtn" disabled>Update password</button>
        </form>

        <div id="msg"></div>
      </div>

      <script>
const supabaseClient = window.supabase.createClient(
  "${process.env.SUPABASE_URL}",
  "${process.env.SUPABASE_ANON_KEY}"
);

  const form = document.getElementById('resetForm');
  const password = document.getElementById('password');
  const password2 = document.getElementById('password2');
  const msg = document.getElementById('msg');
  const submitBtn = document.getElementById('submitBtn');

let recoveryReady = false;

function showMessage(text, isError) {
  msg.textContent = text || '';
  msg.style.color = isError ? '#fca5a5' : '#86efac';
}

function validatePasswords(showErrors) {
  const pass1 = password.value.trim();
  const pass2 = password2.value.trim();

  if (pass1.length < 6 || pass2.length < 6) {
    if (showErrors) showMessage('Password must be at least 6 characters.', true);
    return false;
  }

  if (pass1 !== pass2) {
    if (showErrors) showMessage('Passwords do not match.', true);
    return false;
  }

  showMessage('', false);
  return true;
}

function updateSubmitState() {
  const pass1 = password.value.trim();
  const pass2 = password2.value.trim();

  const validPasswords =
    pass1.length >= 6 &&
    pass2.length >= 6 &&
    pass1 === pass2;

  const canSubmit = recoveryReady && validPasswords;

  submitBtn.disabled = !canSubmit;
  submitBtn.style.opacity = canSubmit ? '1' : '0.65';
  submitBtn.style.cursor = canSubmit ? 'pointer' : 'not-allowed';
}

function setReady(ready) {
  recoveryReady = ready;
  updateSubmitState();
}

setReady(false);
showMessage('Checking reset link...', false);

password.addEventListener('input', function () {
  validatePasswords(false);
  updateSubmitState();
});

password2.addEventListener('input', function () {
  validatePasswords(false);
  updateSubmitState();
});

  supabaseClient.auth.onAuthStateChange((event) => {
    if (event === 'PASSWORD_RECOVERY' || event === 'SIGNED_IN') {
      setReady(true);
      showMessage('Enter your new password.', false);
    }
  });

(async function initRecovery() {
  try {
    console.log('FULL URL:', window.location.href);
    console.log('SEARCH:', window.location.search);
    console.log('HASH:', window.location.hash);

    const url = new URL(window.location.href);
    const code = url.searchParams.get('code');

    if (code) {
      console.log('FOUND CODE:', code);

      const { error } = await supabaseClient.auth.exchangeCodeForSession(code);
      console.log('exchangeCodeForSession error:', error);

      if (error) {
        showMessage('Invalid or expired reset link.', true);
        setReady(false);
        return;
      }

      setReady(true);
      showMessage('Enter your new password.', false);
      return;
    }

    const hash = window.location.hash || '';
    const params = new URLSearchParams(hash.replace(/^#/, ''));
    const accessToken = params.get('access_token');
    const refreshToken = params.get('refresh_token');
    const type = params.get('type');

    if (type === 'recovery' && accessToken && refreshToken) {
      console.log('FOUND HASH RECOVERY TOKENS');

      const { error } = await supabaseClient.auth.setSession({
        access_token: accessToken,
        refresh_token: refreshToken
      });

      console.log('setSession error:', error);

      if (error) {
        showMessage('Invalid or expired reset link.', true);
        setReady(false);
        return;
      }

      setReady(true);
      showMessage('Enter your new password.', false);
      return;
    }

    const { data, error } = await supabaseClient.auth.getSession();
    console.log('getSession data:', data);
    console.log('getSession error:', error);

    if (data && data.session) {
      setReady(true);
      showMessage('Enter your new password.', false);
      return;
    }

    showMessage('Invalid or expired reset link.', true);
    setReady(false);
  } catch (err) {
    console.log('initRecovery error:', err);
    showMessage('Invalid or expired reset link.', true);
    setReady(false);
  }
})();

form.addEventListener('submit', async function (e) {
  e.preventDefault();
  console.log('SUBMIT CLICKED');

    if (!recoveryReady) {
      showMessage('Invalid or expired reset link.', true);
      return;
    }

    const pass1 = password.value.trim();
    const pass2 = password2.value.trim();

if (!validatePasswords(true)) {
  updateSubmitState();
  return;
}

    submitBtn.disabled = true;
    showMessage('Updating password...', false);

const { data, error } = await supabaseClient.auth.updateUser({
  password: pass1
});

console.log('updateUser data:', data);
console.log('updateUser error:', error);

if (error) {
  alert(error.message || 'Could not update password.');
  showMessage(error.message || 'Could not update password.', true);
  submitBtn.disabled = false;
  return;
}

    showMessage('Password updated successfully. You can now log in.', false);

    setTimeout(function () {
      window.location.href = '/';
    }, 1600);
  });
</script>
    </body>
    </html>
  `);
});

// ---------- Account: change username (Supabase + 7-day cooldown + unique) ----------
app.post('/account/change-username', async (req, res) => {
  const user = getUserFromReq(req);
  if (!user) return res.redirect('/');

  try {
    const raw = String(req.body.newUsername || '').trim();

    // simpelt tjek: 2–24 tegn
    if (raw.length < 2 || raw.length > 24) {
      return res.redirect('/account?unError=length');
    }

    const email = String(user.email || '').toLowerCase();
    if (!email) return res.redirect('/account?unError=unknown');

    // find profile (inkl. cooldown)
    const { data: profile, error: pErr } = await supabaseAdmin
      .from('profiles')
      .select('user_id, username_changed_at')
      .eq('email', email)
      .single();

    if (pErr || !profile) {
      console.error('profile fetch error:', pErr);
      return res.redirect('/account?unError=unknown');
    }

    // 7-dages cooldown
    const MS_PER_DAY = 24 * 60 * 60 * 1000;
    const SEVEN_DAYS_MS = 7 * MS_PER_DAY;
    const now = Date.now();

    if (
      profile.username_changed_at &&
      now - profile.username_changed_at < SEVEN_DAYS_MS
    ) {
      return res.redirect('/account?unError=cooldown');
    }

    // vi gemmer lowercase, og DB håndhæver unikhed (case-insensitive index)
    const username = raw.toLowerCase();

    const { error: upErr } = await supabaseAdmin
      .from('profiles')
      .update({
        username,
        username_changed_at: now,
      })
      .eq('user_id', profile.user_id);

    if (upErr) {
      // username taget (unique index)
      if (upErr.code === '23505') {
        return res.redirect('/account?unError=taken');
      }
      console.error('username update error:', upErr);
      return res.redirect('/account?unError=unknown');
    }

    return res.redirect('/account');
  } catch (err) {
    console.error('Username change error:', err);
    return res.redirect('/account?unError=unknown');
  }
});



// ---------- Account: change password (Supabase Auth + 7-day cooldown) ----------
app.post('/account/change-password', async (req, res) => {
  const user = getUserFromReq(req);
  if (!user) return res.redirect('/');

  try {
    const oldp  = String(req.body.oldPassword  || '');
    const newp  = String(req.body.newPassword  || '');
    const newp2 = String(req.body.newPassword2 || '');

    if (!oldp) return res.redirect('/account?pwError=missingold');
    if (newp.length < 6) return res.redirect('/account?pwError=short');
    if (newp !== newp2) return res.redirect('/account?pwError=mismatch');

    const email = String(user.email || '').toLowerCase();
    if (!email) return res.redirect('/account?pwError=unknown');

    // 1) Find profile + cooldown info
    const { data: profile, error: pErr } = await supabaseAdmin
      .from('profiles')
      .select('user_id, password_changed_at')
      .eq('email', email)
      .single();

    if (pErr || !profile) {
      console.error('profile fetch error:', pErr);
      return res.redirect('/account?pwError=unknown');
    }

    // 7-dages cooldown
    const MS_PER_DAY = 24 * 60 * 60 * 1000;
    const SEVEN_DAYS_MS = 7 * MS_PER_DAY;
    const now = Date.now();

    if (
      profile.password_changed_at &&
      now - profile.password_changed_at < SEVEN_DAYS_MS
    ) {
      return res.redirect('/account?pwError=cooldown');
    }

    // 2) Verificér gammelt password via sign-in
    const { createClient } = require('@supabase/supabase-js');
    const supabasePublic = createClient(
      process.env.SUPABASE_URL,
      process.env.SUPABASE_ANON_KEY
    );

    const { error: signErr } = await supabasePublic.auth.signInWithPassword({
      email,
      password: oldp,
    });

    if (signErr) {
      return res.redirect('/account?pwError=badpass');
    }

    // 3) Opdatér password i Supabase Auth
    const { error: upErr } = await supabaseAdmin.auth.admin.updateUserById(
      profile.user_id,
      { password: newp }
    );

    if (upErr) {
      console.error('update password error:', upErr);
      return res.redirect('/account?pwError=unknown');
    }

    // 4) Opdatér cooldown timestamp i profiles
    await supabaseAdmin
      .from('profiles')
      .update({ password_changed_at: now })
      .eq('user_id', profile.user_id);

    return res.redirect('/account');
  } catch (err) {
    console.error('Password change error:', err);
    return res.redirect('/account?pwError=unknown');
  }
});


// ---------- Cashout (POST) ----------
app.post('/cashout/paypal', async (req, res) => {
  if (!isLoggedIn(req)) return res.redirect('/');

  try {
    const user = req.user;
    if (!user?.id) return res.redirect('/');

   const amountCents = Number(req.body.amountCents || 0);
if (!CASHOUT_ALLOWED_SET.has(amountCents)) {
  return res.redirect('/cashout?err=amount');
}

    const paypalEmail = String(req.body.paypalEmail || '').trim().toLowerCase();
    if (!isValidEmail(paypalEmail)) {
      return res.redirect('/cashout?err=email');
    }

    // ✅ 0) STOP hvis der allerede er en åben cashout (pending/processing)
    const { data: openWs, error: openErr } = await supabaseAdmin
      .from('withdrawals')
      .select('id,status')
      .eq('user_id', user.id)
      .in('status', ['pending', 'processing'])
      .order('id', { ascending: false })
      .limit(1);

    if (openErr) {
      console.error('open withdrawal check error:', openErr);
      return res.redirect('/cashout?err=server');
    }

    if (Array.isArray(openWs) && openWs.length > 0) {
      // allerede en igang
      return res.redirect(`/cashout?err=open&w=${openWs[0].id}`);
    }

    // 1) Lav withdrawal + flyt balance -> pending (DB/RPC)
    const { error } = await supabaseAdmin.rpc('request_cashout', {
      p_user_id: user.id,
      p_amount_cents: amountCents,
      p_paypal_email: paypalEmail,
    });

    if (error) {
      console.error('cashout rpc error:', error);
      return res.redirect('/cashout?err=balance');
    }

    // 2) Find PRÆCIS den nyeste pending withdrawal for denne request
    const { data: newestW, error: newestErr } = await supabaseAdmin
      .from('withdrawals')
      .select('*')
      .eq('user_id', user.id)
      .eq('status', 'pending')
      .eq('amount_cents', amountCents)
      .eq('paypal_email', paypalEmail)
      .order('id', { ascending: false })
      .limit(1)
      .maybeSingle();

    if (newestErr || !newestW) {
      console.error('Could not find pending withdrawal after request:', newestErr);
      return res.redirect('/cashout?err=server');
    }

    // 3) Send PayPal payout nu (pending -> processing + batch id)
    try {
      const amountUsd = Number(newestW.amount_cents || 0) / 100;

      const payoutBatchId = await paypalCreatePayout({
        receiverEmail: newestW.paypal_email,
        amountUsd,
        withdrawalId: newestW.id,
      });

      await supabaseAdmin
        .from('withdrawals')
        .update({ paypal_batch_id: payoutBatchId, status: 'processing' })
        .eq('id', newestW.id);
    } catch (e) {
      console.error('paypal payout failed right after request:', e);

      await supabaseAdmin
        .from('withdrawals')
        .update({ status: 'failed', error_text: String(e.message || e) })
        .eq('id', newestW.id);

      await supabaseAdmin.rpc('fail_cashout_return_funds', {
        p_withdrawal_id: newestW.id,
      });

      return res.redirect('/cashout?err=server');
    }

    return res.redirect(`/cashout?w=${newestW.id}`);
  } catch (e) {
    console.error('cashout error:', e);
    return res.redirect('/cashout?err=server');
  }
});


app.post('/withdrawals/:id/check', async (req, res) => {
  if (!isLoggedIn(req)) return res.sendStatus(401);

  const id = Number(req.params.id);
  const userId = req.user.id;

  // 1) hent withdrawal
  const { data: w, error: wErr } = await supabaseAdmin
    .from('withdrawals')
    .select('*')
    .eq('id', id)
    .single();

  if (wErr || !w) return res.sendStatus(404);
  if (w.user_id !== userId) return res.sendStatus(403);

  // skal have batch_id for at kunne checke
  if (!w.paypal_batch_id) {
    return res.status(400).json({ ok: false, error: 'missing_paypal_batch_id' });
  }

  // hvis allerede færdig, gør intet
  if (w.status === 'paid' || w.status === 'failed') {
    return res.json({ ok: true, status: w.status, note: 'already_final' });
  }

  try {
    // 2) spørg PayPal
    const batch = await paypalGetPayoutBatch(w.paypal_batch_id);
    const nextStatus = mapPayPalBatchStatus(batch);

if (nextStatus === 'paid') {
  // 1) markér kun som paid hvis den ikke allerede er paid (idempotent)
  const { data: upd, error: updErr } = await supabaseAdmin
    .from('withdrawals')
    .update({ status: 'paid', error_text: null })
    .eq('id', w.id)
    .neq('status', 'paid')
    .select('id')
    .maybeSingle();

  if (updErr) {
    return res.status(500).json({ ok: false, error: String(updErr.message || updErr) });
  }

  // 2) træk kun pending ned hvis vi faktisk ændrede status til paid
  if (upd) {
    const { data: prof, error: pErr } = await supabaseAdmin
      .from('profiles')
      .select('pending_cents')
      .eq('user_id', w.user_id)
      .single();

    if (!pErr && prof) {
      const pendingNow = Number(prof.pending_cents || 0);
      const amount = Number(w.amount_cents || 0);

      await supabaseAdmin
        .from('profiles')
        .update({
          pending_cents: Math.max(0, pendingNow - amount),
        })
        .eq('user_id', w.user_id);
    }
  }

  return res.json({ ok: true, status: 'paid' });
}


    if (nextStatus === 'failed') {
      await supabaseAdmin
        .from('withdrawals')
        .update({ status: 'failed', error_text: 'PayPal payout failed/denied' })
        .eq('id', w.id);

      // refund pending -> balance
      await supabaseAdmin.rpc('fail_cashout_return_funds', {
        p_withdrawal_id: w.id,
      });

      return res.json({ ok: true, status: 'failed' });
    }

    // stadig processing
    await supabaseAdmin
      .from('withdrawals')
      .update({ status: 'processing' })
      .eq('id', w.id);

    return res.json({ ok: true, status: 'processing' });
  } catch (e) {
    console.error('check payout error:', e);
    return res.status(500).json({ ok: false, error: String(e.message || e) });
  }
});


// ---------- Health API ----------
app.get('/api/health', (req, res) => {
  res.json({ ok: true, app: 'SurveyCash Web', ts: Date.now(), loggedIn: isLoggedIn(req) });
});

app.get('/logout', async (req, res) => {
  const token = req.cookies.session;

  if (token) {
    await supabaseAdmin
      .from('sessions')
      .delete()
      .eq('token', token);
  }

  res.clearCookie('session', {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'Lax',
    path: '/',
  });

  // 🔔 fortæl ALLE faner at logout skete
  return res.send(`
    <script>
      localStorage.setItem('surveycash:logout', Date.now());
      location.href = '/';
    </script>
  `);
});


// ---------- Cleanup: delete unverified users after 24 hours ----------
async function deleteUnverifiedUsersOlderThan24Hours() {
  try {
    const { data, error } = await supabaseAdmin.auth.admin.listUsers({
      page: 1,
      perPage: 1000,
    });

    if (error) {
      console.error('Unverified cleanup listUsers error:', error);
      return;
    }

    const now = Date.now();
    const TWENTY_FOUR_HOURS = 24 * 60 * 60 * 1000;

    for (const user of data.users || []) {
      const isVerified = !!user.email_confirmed_at;
      const createdAt = new Date(user.created_at).getTime();

      if (!isVerified && now - createdAt > TWENTY_FOUR_HOURS) {
        console.log('Deleting unverified user after 24h:', user.email);

        // Slet evt. profile først, så username/email bliver fri igen
        await supabaseAdmin
          .from('profiles')
          .delete()
          .eq('user_id', user.id);

        // Slet auth userklar
        const { error: delErr } =
          await supabaseAdmin.auth.admin.deleteUser(user.id);

        if (delErr) {
          console.error('Delete unverified user error:', delErr);
        }
      }
    }
  } catch (err) {
    console.error('Unverified cleanup fatal error:', err);
  }
}

// Kør cleanup når server starter
deleteUnverifiedUsersOlderThan24Hours();

// Kør cleanup hver time
setInterval(deleteUnverifiedUsersOlderThan24Hours, 60 * 60 * 1000);


// ---------- Start ----------
app.listen(PORT, () => {
  console.log('SurveyCash (web) kører på ' + BASE_URL);
});
