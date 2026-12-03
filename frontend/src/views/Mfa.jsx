import { useState } from 'react';
import { api } from '../api.js';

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
      <ul>{codes.map((value) => <li key={value}><code>{value}</code></li>)}</ul>
      <button className="btn" onClick={onSaved}>I saved my codes</button>
    </>
  );
}

// Set MFA up: show the QR code, then confirm one code. `required` is for Verifier, Moderator and
// Admin, who can't use their extra powers until this is done.
export function MfaEnrol({ required = false, onDone }) {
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
        <h2 className="section-title">Save your recovery codes</h2>
        <RecoveryCodes codes={recoveryCodes} onSaved={() => { setRecoveryCodes([]); onDone(); }} />
      </section>
    );
  }

  return (
    <section className="panel">
      <h2 className="section-title">Two-step sign-in (MFA)</h2>
      {required ? (
        <p className="notice-inline">Your role needs MFA. Set it up to use your moderation, verifier or admin tools.</p>
      ) : (
        <p className="hint">Optional for you: after this, signing in also needs a code from your phone.</p>
      )}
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
    </section>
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
      setError(codeError(e));
      setCode('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="feed">
      <section className="panel">
        <h2 className="section-title">One more step</h2>
        <p className="hint">Open your authenticator app and type the code for Spill The Tea.</p>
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
        <button className="btn ghost" onClick={() => { setRecovery(!recovery); setCode(''); setError(null); }}>
          {recovery ? 'Use authenticator' : 'Use a recovery code'}
        </button>
        <button className="btn ghost" onClick={onLogout}>Log out</button>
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
      <p className="ok">Two-step sign-in (MFA) is on.</p>
      {codes.length ? (
        <RecoveryCodes codes={codes} onSaved={() => setCodes([])} />
      ) : (
        <details>
          <summary>Recovery codes</summary>
          <p>Generate eight new codes. This invalidates your previous set.</p>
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
