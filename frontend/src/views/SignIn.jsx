import { useState } from 'react';
import { api } from '../api.js';
import { Checks, Icon, Pic } from './Zine.jsx';

// Google's "G", as its sign-in branding asks for on a Google sign-in button (drawn inline, no request).
function GoogleG() {
  return (
    <svg className="google-g" viewBox="0 0 48 48" width="20" height="20" aria-hidden="true" focusable="false">
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
      <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
      <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
    </svg>
  );
}

// Two ways in (WP 2.1):
// - Students: "Sign in with Google". A plain link: the server starts the OpenID Connect flow and
//   Google sends the browser back to /api/auth/google/callback. We never see a Google password.
// - The Admin: username + password, then the TOTP code (WP 3.1, the MfaCode screen in App.jsx). Every failure shows the same message,
//   because the server gives the same answer for a wrong username and a wrong password.
export default function SignIn({ onSignedIn, failed }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function adminLogin(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api('/auth/admin/login', { method: 'POST', body: { username, password } });
      setPassword('');
      onSignedIn();
    } catch (e) {
      setError(e.status === 429 ? 'Too many tries. Wait a few minutes and try again.' : 'Wrong username or password.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel signin" aria-labelledby="signin-title">
      <div className="signin-intro">
        <Pic name="icon-megaphone" className="signin-pic" eager />
        <p className="signin-kicker">Students</p>
        <h2 id="signin-title">Sign in to join the conversation</h2>
        <p className="signin-lead">Read freely. Sign in to react, report and spill your own tea.</p>
        <Checks items={[
          'You post under a handle the app gives you, never your name.',
          'We only ask Google for your email, and we store it encrypted.',
          'No name, no photo, no contacts.',
        ]} />
      </div>
      <div className="signin-box">
        <h3>Sign in</h3>
        {failed && <p className="error" role="alert">Google sign-in didn't work. Please try again.</p>}
        <a className="btn-google" href="/api/auth/google"><GoogleG />Continue with Google</a>
        <p className="hint">You'll be sent to Google and straight back here.</p>
        <div className="signin-or"><span>or</span></div>
        <details className="staff-login">
          <summary><Icon name="key" size={18} />Staff sign-in (Admin)</summary>
          <form onSubmit={adminLogin} className="form">
            <label>
              Username
              <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required maxLength={32} />
            </label>
            <label>
              Password
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required maxLength={256} />
            </label>
            {error && <p className="error" role="alert">{error}</p>}
            <button className="btn primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
            <p className="hint">Staff accounts also need a code from an authenticator app (two-step sign-in).</p>
          </form>
        </details>
      </div>
    </section>
  );
}
