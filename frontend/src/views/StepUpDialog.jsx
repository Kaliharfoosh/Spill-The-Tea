import { useEffect, useRef, useState } from 'react';
import { Icon } from './Zine.jsx';
import { lockStepUp, onStepUpChange, setStepUpOpener, stepUpEndsAt } from '../api.js';

// The step-up dialog: sensitive changes (role changes, disable, sign out, MFA reset, password change)
// need a code from the authenticator app. The server checks it (requireRecentMfa / requireFreshMfa
// in backend/routes/mfa.js); this window only collects it and shows the result.
// After a code, account actions need no new code for 5 minutes in this browser ("Verified" chip
// below), unless the person unticks "Don't ask again". Password changes always ask.
//
// It replaces window.prompt so the request runs from inside the dialog: a wrong or reused code shows
// an error right here and the person types the next one, without starting the action again.
// Uses the browser's <dialog> element: focus stays inside, Esc cancels, the page behind is inert.

const STEP_SECONDS = 30;
const GRACE_MINUTES = 5; // must match STEP_UP_GRACE_MINUTES in backend/session.js
// The checkbox choice is remembered in this browser only (no personal data).
const REMEMBER_KEY = 'stt-stepup-remember';
const readRemember = () => { try { return localStorage.getItem(REMEMBER_KEY) !== 'no'; } catch { return true; } };
const secondsLeft = () => STEP_SECONDS - (Math.floor(Date.now() / 1000) % STEP_SECONDS);

// Errors that mean "this code wasn't accepted, try another one": keep the dialog open.
// Anything else (404, wrong current password, ...) closes it and goes back to the page that asked.
const codeProblem = (e) =>
  e?.status === 429 ? 'Too many wrong codes. Wait a few minutes, then try again.'
    : e?.status === 403 ? 'That code was not accepted. Each code works once: wait for the next one on your phone.'
      : null;

export default function StepUpDialog() {
  const dialogRef = useRef(null);
  const inputRef = useRef(null);
  const [request, setRequest] = useState(null); // { title, detail, confirmLabel, danger, run, resolve, reject }
  const [code, setCode] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [left, setLeft] = useState(secondsLeft());
  const [remember, setRemember] = useState(readRemember);

  // Let apiWithFreshMfa() (api.js) open this dialog and wait for the result.
  useEffect(() => {
    setStepUpOpener((options) => new Promise((resolve, reject) => {
      setCode('');
      setError(null);
      setRequest({ ...options, resolve, reject });
    }));
    return () => setStepUpOpener(null);
  }, []);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (request && !dialog.open) {
      dialog.showModal();
      inputRef.current?.focus();
    } else if (!request && dialog.open) {
      dialog.close();
    }
  }, [request]);

  // After a refused code, focus the (re-enabled) box so the next code can be typed straight away.
  useEffect(() => {
    if (request && !busy && error) inputRef.current?.focus();
  }, [request, busy, error]);

  // The "next code in N s" countdown, only while the dialog is open.
  useEffect(() => {
    if (!request) return undefined;
    setLeft(secondsLeft());
    const timer = setInterval(() => setLeft(secondsLeft()), 500);
    return () => clearInterval(timer);
  }, [request]);

  function finish(settle, value) {
    const current = request;
    setRequest(null);
    setBusy(false);
    setCode('');
    settle === 'resolve' ? current.resolve(value) : current.reject(value);
  }

  async function submit(event) {
    event.preventDefault();
    if (!/^[0-9]{6}$/.test(code) || busy) return;
    setBusy(true);
    setError(null);
    try {
      const keep = !request.alwaysAsk && remember;
      try { localStorage.setItem(REMEMBER_KEY, remember ? 'yes' : 'no'); } catch { /* private mode */ }
      finish('resolve', await request.run(code, request.alwaysAsk ? undefined : keep));
    } catch (e) {
      const problem = codeProblem(e);
      if (!problem) return finish('reject', e);
      setError(problem);
      setCode('');
      setBusy(false); // the effect below puts the cursor back in the box once it is enabled again
    }
  }

  // Esc or Cancel: nothing was sent, nothing changes.
  function cancel(event) {
    event?.preventDefault();
    if (request && !busy) finish('resolve', false);
  }

  return (
    <dialog ref={dialogRef} className="stepup" onCancel={cancel} aria-labelledby="stepup-title">
      {request && (
        <form className="form" onSubmit={submit}>
          <div className="stepup-head">
            <span className={request.danger ? 'stepup-icon danger' : 'stepup-icon'}><Icon name="shield" size={22} /></span>
            <div>
              <h2 id="stepup-title">{request.title}</h2>
              <p className="hint">Confirm it's you with a fresh code from your authenticator app.</p>
            </div>
          </div>

          {request.detail && <p className="stepup-detail">{request.detail}</p>}

          <label>
            6-digit code
            <input
              ref={inputRef}
              className="stepup-code"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9]{6}"
              maxLength={6}
              placeholder="••••••"
              aria-describedby="stepup-timer"
              aria-invalid={error ? 'true' : undefined}
              disabled={busy}
              required
            />
          </label>

          <div className="stepup-timer" id="stepup-timer">
            <span className="stepup-bar" aria-hidden="true">
              <span style={{ width: `${(left / STEP_SECONDS) * 100}%` }} />
            </span>
            <span>New code in {left} s</span>
          </div>

          {!request.alwaysAsk && (
            <label className="check stepup-remember">
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} disabled={busy} />
              Don't ask again for {GRACE_MINUTES} minutes in this browser
            </label>
          )}

          {error && <p className="error" role="alert">{error}</p>}

          <div className="stepup-actions">
            <button type="button" className="btn ghost" onClick={cancel} disabled={busy}>Cancel</button>
            <button type="submit" className={request.danger ? 'btn primary danger' : 'btn primary'}
              disabled={busy || code.length !== 6}>
              {busy ? 'Checking…' : request.confirmLabel ?? 'Confirm'}
            </button>
          </div>
        </form>
      )}
    </dialog>
  );
}

// "Verified · 4:12 · Lock": shown in the top bar while account actions need no new code. Lock ends
// the window on the server at once (POST /api/mfa/lock), e.g. before stepping away from the laptop.
const mmss = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

export function VerifiedChip() {
  const [until, setUntil] = useState(stepUpEndsAt);
  const [now, setNow] = useState(Date.now());
  useEffect(() => onStepUpChange(setUntil), []);
  useEffect(() => {
    if (until <= Date.now()) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [until]);

  const left = Math.ceil((until - now) / 1000);
  if (left <= 0) return null;
  return (
    <span className="verified-chip" title="Account actions won't ask for a code until this runs out.">
      <Icon name="shield" size={16} />
      <span>Verified <span className="verified-time">{mmss(left)}</span></span>
      <button type="button" onClick={() => lockStepUp().catch(() => {})}>Lock</button>
    </span>
  );
}
