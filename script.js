const passwordInput = document.getElementById('password');
const toggleVisibilityBtn = document.getElementById('toggle-visibility');
const meterFill = document.getElementById('meter-fill');
const strengthLabel = document.getElementById('strength-label');
const entropyEl = document.getElementById('entropy');
const guessesEl = document.getElementById('guesses');
const breachEl = document.getElementById('breach');
const findingsEl = document.getElementById('findings');

let breachCheckTimer;
let lastFeedback = null;
let lastValue = '';
let breachChip = null;

const strengthScale = ['Very weak', 'Weak', 'Okay', 'Strong', 'Excellent'];

passwordInput.addEventListener('input', handleInput);
toggleVisibilityBtn.addEventListener('click', toggleVisibility);

function toggleVisibility() {
  const nextType = passwordInput.type === 'password' ? 'text' : 'password';
  passwordInput.type = nextType;
  toggleVisibilityBtn.textContent = nextType === 'password' ? 'Show' : 'Hide';
}

function handleInput() {
  const value = passwordInput.value || '';
  const z = zxcvbn(value);
  const entropyBits = computeEntropyBits(value);

  lastValue = value;
  lastFeedback = z.feedback;
  breachChip = null;

  renderStrength(z.score, entropyBits);
  renderGuesses(z.guesses_log10);
  renderFindings(z.feedback, value);

  clearTimeout(breachCheckTimer);
  breachEl.textContent = value ? 'Checking…' : '—';
  if (value) {
    breachCheckTimer = setTimeout(() => checkBreach(value), 350);
  }
}

function computeEntropyBits(password) {
  if (!password) return 0;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9\s]/.test(password)) pool += 33; // printable symbols estimate
  if (/[\s]/.test(password)) pool += 1; // space counted once
  if (!pool) return 0;
  return Math.round(password.length * Math.log2(pool));
}

function renderStrength(score, entropyBits) {
  const percent = ((score + 1) / 5) * 100;
  meterFill.style.width = `${percent}%`;
  const color = score <= 1 ? '#ff5c8a' : score === 2 ? '#ffd166' : '#5cf2c7';
  meterFill.style.background = `linear-gradient(90deg, ${color}, ${color})`;
  strengthLabel.textContent = strengthScale[score] || '—';
  entropyEl.textContent = entropyBits ? `${entropyBits} bits` : '—';
}

function renderGuesses(log10) {
  if (!Number.isFinite(log10)) {
    guessesEl.textContent = '—';
    return;
  }
  const guesses = Math.pow(10, log10);
  guessesEl.textContent = formatNumber(guesses);
}

function renderFindings(feedback, value) {
  findingsEl.innerHTML = '';
  if (!value) return;

  const chips = [];

  const policyIssues = evaluatePolicy(value);
  policyIssues.forEach((issue) => chips.push(issue));

  if (feedback.warning) {
    chips.push({ text: feedback.warning, tone: 'warn' });
  }

  if (feedback.suggestions) {
    feedback.suggestions.forEach((s) => chips.push({ text: s, tone: 'bad' }));
  }

  if (breachChip) {
    chips.push(breachChip);
  }

  if (chips.length === 0) {
    chips.push({ text: 'Nice work. This password avoids common patterns.', tone: 'good' });
  }

  chips.forEach((chip) => {
    const el = document.createElement('div');
    el.className = `chip ${chip.tone}`;
    el.textContent = chip.text;
    findingsEl.appendChild(el);
  });
}

function evaluatePolicy(value) {
  const issues = [];
  if (value.length < 8) {
    issues.push({ text: 'Use at least 8 characters.', tone: 'bad' });
  }
  if (!/[a-z]/.test(value) || !/[A-Z]/.test(value)) {
    issues.push({ text: 'Include both lowercase and uppercase letters.', tone: 'bad' });
  }
  if (!/[^a-zA-Z0-9\s]/.test(value)) {
    issues.push({ text: 'Add a symbol (e.g., !, @, #).', tone: 'warn' });
  }
  return issues;
}

async function checkBreach(password) {
  try {
    const hash = await sha1Hex(password);
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5).toUpperCase();
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: {
        'Add-Padding': 'true',
        'User-Agent': 'PasswordStrengthAnalyzer'
      }
    });
    if (!res.ok) throw new Error(`HIBP error: ${res.status}`);
    const body = await res.text();
    const foundLine = body.split('\n').find((line) => line.startsWith(suffix));
    if (foundLine) {
      const count = foundLine.split(':')[1];
      breachEl.textContent = `Seen ${Number(count).toLocaleString()} times`; // 1-based clarity
      breachEl.style.color = '#ff5c8a';
      breachChip = { text: 'This password appears in breach data. Pick another.', tone: 'bad' };
    } else {
      breachEl.textContent = 'No breach match';
      breachEl.style.color = '#5cf2c7';
      breachChip = null;
    }
    if (password === lastValue) {
      renderFindings(lastFeedback || { suggestions: [], warning: '' }, lastValue);
    }
  } catch (err) {
    console.error(err);
    breachEl.textContent = 'Lookup unavailable';
    breachEl.style.color = '#ffd166';
  }
}

async function sha1Hex(input) {
  const encoder = new TextEncoder();
  const data = encoder.encode(input);
  const digest = await crypto.subtle.digest('SHA-1', data);
  const hashArray = Array.from(new Uint8Array(digest));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

function formatNumber(n) {
  if (n < 1e6) return Math.round(n).toLocaleString();
  const units = ['K', 'M', 'B', 'T'];
  const order = Math.min(Math.floor(Math.log10(n) / 3) - 1, units.length - 1);
  const scaled = n / Math.pow(10, (order + 1) * 3);
  return `${scaled.toFixed(1)}${units[order]}`;
}

// Initialize empty state
handleInput();
