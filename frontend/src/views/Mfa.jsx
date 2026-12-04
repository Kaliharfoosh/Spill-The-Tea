import { useState } from 'react';
import { api } from '../api.js';
import { CardTitle, Icon } from './Zine.jsx';

// TOTP MFA screens (WP 3.1). The server decides everything (backend/routes/mfa.js); these only ask.
// Any authenticator app works: Google Authenticator, Microsoft Authenticator, 1Password, Aegis...

// One 6-digit code box. inputMode numeric gives a number pad on phones; one-time-code lets the phone
// offer the code itself.
function CodeInput({ value, onChange }) {
  return (
    <label>
      6-digit code from your authenticator app
      <input
        value={value}
        onChange={(e) => onChange(e.target.value.replace(/\D/g, '').slice(0, 6))}
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9]{6}"
        required
        maxLength={6}
        placeholder="123456"
      />
    </label>
  );
}

const codeError = (e) =>
  e.status === 429 ? 'Too many wrong codes. Wait a few minutes and try again.' : 'That code is not right. Check the time on your phone and try the newest code.';

function RecoveryCodes({ codes, onSaved }) {
  return (
    <>
      <p>Store these codes somewhere safe. Each works once, and you can only view them here.</p>
      <ul className="codes">{codes.map((value) => <li key={value}><code>{value}</code></li>)}</ul>
      <button className="btn" onClick={onSaved}>I saved my codes</button>
    </>
  );
}

// Set MFA up: show the QR code, then confirm one code. `required` is for Verifier, Moderator and
// Admin, who can't use their extra powers until this is done.
export function MfaEnrol({ required = false, onDone, intro, children }) {
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [setup, setSetup] = useState(null); // { qr, secret } once started
  const [code, setCode] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function start() {
    setError(null);
    try {
      setSetup(await api('/mfa/enrol', { method: 'POST' }));
    } catch (e) {
      setError(e.message);
    }
  }

  async function confirm(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api('/mfa/enrol/confirm', { method: 'POST', body: { code } });
      setSetup(null);
      setRecoveryCodes(result.codes);
    } catch (e) {
      setError(codeError(e));
    } finally {
      setBusy(false);
      setCode('');
    }
  }

  if (recoveryCodes.length) {
    return (
      <section className="panel">
        <CardTitle icon="key" tone="orange">Save your recovery codes</CardTitle>
        <RecoveryCodes codes={recoveryCodes} onSaved={() => { setRecoveryCodes([]); onDone(); }} />
      </section>
    );
  }

  return (
    <section className="panel">
      <CardTitle icon="lock" tone="teal">Two-step sign-in</CardTitle>
      {intro ?? (required ? (
        <p className="notice-inline">Your role needs MFA. Set it up to use your moderation or admin tools.</p>
      ) : (
        <p className="hint">Optional for you: after this, signing in also needs a code from your phone.</p>
      ))}
      {!setup ? (
        <button className="btn primary" onClick={start}>Set up MFA</button>
      ) : (
        <form className="form" onSubmit={confirm}>
          <p>1. Scan this with your authenticator app.</p>
          <img className="qr" src={setup.qr} alt="QR code for your authenticator app" width="200" height="200" />
          <details>
            <summary className="hint">Can't scan? Type this key instead</summary>
            <code className="secret">{setup.secret}</code>
          </details>
          <p>2. Type the code it shows, to check it works.</p>
          <CodeInput value={code} onChange={setCode} />
          {error && <p className="error">{error}</p>}
          <button className="btn primary" disabled={busy || code.length !== 6}>Turn on MFA</button>
        </form>
      )}
      {error && !setup && <p className="error">{error}</p>}
      {children}
    </section>
  );
}

// After signing in (and "About you"), an account without MFA gets this screen (schema v10). It can be
// skipped for 3 sign-ins; then Skip is gone and MFA must be set up to go on. The server keeps the
// count and blocks everything else until one of the two happens (requireMfaSetup), so this screen is
// only the friendly face of that rule.
export function MfaSetupPrompt({ me, onDone, onLogout }) {
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const left = me.mfaSkipsLeft;

  async function skip() {
    setBusy(true);
    setError(null);
    try {
      await api('/mfa/skip', { method: 'POST' });
      onDone();
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  const intro = left > 0 ? (
    <p className="hint">
      Protect your account with a code from your phone. It takes a minute, and keeps your handle safe
      even if someone learns your Google password.
    </p>
  ) : (
    <p className="notice-inline">MFA is needed now: there are no skips left on this account. Set it up to continue.</p>
  );

  return (
    <main className="feed">
      <MfaEnrol required={me.mfaRequired} onDone={onDone} intro={intro}>
        <div className="skip-row">
          {left > 0 && (
            <button type="button" className="btn ghost" onClick={skip} disabled={busy}>Skip for now</button>
          )}
          <span className="hint">
            {left > 0
              ? `You can skip ${left} more time${left === 1 ? '' : 's'}. After that, MFA is required.`
              : 'No skips left.'}
            {me.mfaRequired && left > 0 && ' Your moderation or admin tools stay locked until MFA is on.'}
          </span>
          <button type="button" className="btn small ghost skip-signout" onClick={onLogout}>Sign out</button>
        </div>
        {error && <p className="error">{error}</p>}
      </MfaEnrol>
    </main>
  );
}

// The second step of signing in, once MFA is on.
export function MfaCode({ onDone, onLogout }) {
  const [recovery, setRecovery] = useState(false);
  const [code, setCode] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function verify(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api('/mfa/verify', { method: 'POST', body: { code } });
      onDone();
    } catch (e) {
      setError(recovery && e.status === 401 ? 'Use a different, unused recovery code.' : codeError(e));
      setCode('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="feed">
      <section className="panel">
        <CardTitle icon="lock" tone="teal">One more step</CardTitle>
        <p className="hint">{recovery ? "Enter an unused recovery code. This signs out your other devices." : "Open your authenticator app and type the code for Spill The Tea."}</p>
        <form className="form" onSubmit={verify}>
          {recovery ? (
            <label>
              Recovery code
              <input value={code} onChange={(e) => setCode(e.target.value.trim())} autoComplete="off" pattern="[a-fA-F0-9]{32}" required />
            </label>
          ) : <CodeInput value={code} onChange={setCode} />}
          {error && <p className="error">{error}</p>}
          <button className="btn primary" disabled={busy || code.length !== (recovery ? 32 : 6)}>Continue</button>
        </form>
        <div className="form-row">
          <button className="btn ghost" onClick={() => { setRecovery(!recovery); setCode(''); setError(null); }}>
            {recovery ? 'Use authenticator' : 'Use a recovery code'}
          </button>
          <button className="btn ghost" onClick={onLogout}>Log out</button>
        </div>
      </section>
    </main>
  );
}

// For the Account page.
export function MfaStatus({ me, onChanged }) {
  const [codes, setCodes] = useState([]);
  const [code, setCode] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function generate(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api('/mfa/recovery-codes', { method: 'POST', mfaCode: code });
      setCodes(result.codes);
    } catch (e) {
      setError(e.message);
    } finally {
      setCode('');
      setBusy(false);
    }
  }

  if (!me.mfaEnabled) return <MfaEnrol required={me.mfaRequired} onDone={onChanged} />;
  return (
    <section className="panel">
      <CardTitle icon="lock" tone="teal" sub="Keep your account safe and in your control.">Security</CardTitle>
      <div className="setting">
        <Icon name="lock" />
        <div className="setting-text">
          <strong>Two-step sign-in (MFA)</strong>
          <span className="hint">A code from your phone every time you sign in.</span>
        </div>
        <span className="badge-on">On</span>
      </div>
      {codes.length ? (
        <div className="setting"><div className="setting-text"><RecoveryCodes codes={codes} onSaved={() => setCodes([])} /></div></div>
      ) : (
        <details className="setting details-setting">
          <summary><Icon name="key" /> <strong>Recovery codes</strong></summary>
          <p className="hint">Backup codes for signing in if you lose your phone. Generating new ones cancels your old set.</p>
          <form className="form" onSubmit={generate}>
            <CodeInput value={code} onChange={setCode} />
            {error && <p className="error">{error}</p>}
            <button className="btn" disabled={busy || code.length !== 6}>Generate recovery codes</button>
          </form>
        </details>
      )}
    </section>
  );
}
