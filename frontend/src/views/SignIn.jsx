import { useState } from 'react';
import { api } from '../api.js';
import { CardTitle } from './Zine.jsx';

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
    <section className="panel">
      <CardTitle icon="megaphone" tone="orange">Join the conversation</CardTitle>
      <p className="hint">Sign in to react, report and spill your own tea.</p>
      {failed && <p className="error">Google sign-in didn't work. Please try again.</p>}
      <a className="btn primary" href="/api/auth/google">Sign in with Google</a>
      <p className="hint">We only ask Google for your email, and we store it encrypted. No name, no photo.</p>

      <details className="admin-login">
        <summary>Admin login</summary>
        <form onSubmit={adminLogin} className="form">
          <label>
            Username
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required maxLength={32} />
          </label>
          <label>
            Password
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required maxLength={256} />
          </label>
          {error && <p className="error">{error}</p>}
          <button className="btn" disabled={busy}>Log in</button>
        </form>
      </details>
    </section>
  );
}
