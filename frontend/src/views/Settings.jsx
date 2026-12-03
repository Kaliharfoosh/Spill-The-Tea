import { useState } from 'react';
import { api, apiWithFreshMfa } from '../api.js';
import { StatsFields, emptyStats } from './AboutYou.jsx';
import { MfaStatus } from './Mfa.jsx';

const ROLE_NAMES = {
  sipper: 'Sipper', spiller: 'Spiller', witness: 'Witness', verifier: 'Verifier', moderator: 'Moderator', admin: 'Admin',
};

// Students: join or leave the anonymised stats (withdrawing erases faculty, year and gender).
function StatsChoice({ me, onChanged }) {
  const [stats, setStats] = useState(emptyStats);
  const [joining, setJoining] = useState(false);
  const [error, setError] = useState(null);

  async function save(body) {
    setError(null);
    try {
      await api('/me/stats', { method: 'PUT', body });
      setJoining(false);
      onChanged();
    } catch {
      setError('That did not save. Please try again.');
    }
  }

  if (me.statsConsent) {
    return (
      <div className="form">
        <p>You are included in the anonymised campus stats.</p>
        <button className="btn" onClick={() => save({ statsConsent: false })}>Withdraw and erase my faculty, year and gender</button>
        {error && <p className="error">{error}</p>}
      </div>
    );
  }
  return joining ? (
    <form className="form" onSubmit={(e) => { e.preventDefault(); save({ statsConsent: true, ...stats }); }}>
      <StatsFields stats={stats} setStats={setStats} />
      {error && <p className="error">{error}</p>}
      <button className="btn primary">Join anonymised stats</button>
    </form>
  ) : (
    <div className="form">
      <p>You are not in the anonymised campus stats.</p>
      <button className="btn" onClick={() => setJoining(true)}>Include me…</button>
    </div>
  );
}

// Admin: change password. Afterwards every other session of this account is signed out.
function ChangePassword() {
  const [currentPassword, setCurrent] = useState('');
  const [newPassword, setNew] = useState('');
  const [message, setMessage] = useState(null);

  async function submit(event) {
    event.preventDefault();
    try {
      if (!(await apiWithFreshMfa('/auth/password', { method: 'POST', body: { currentPassword, newPassword } }))) return;
      setCurrent('');
      setNew('');
      setMessage({ ok: true, text: 'Password changed. Other sessions were signed out.' });
    } catch (e) {
      setMessage({ ok: false, text: e.status === 401 ? 'Current password is wrong.' : e.message });
    }
  }

  return (
    <form className="form" onSubmit={submit}>
      <label>
        Current password
        <input type="password" value={currentPassword} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
      </label>
      <label>
        New password (12–64 characters, spaces welcome)
        <input type="password" value={newPassword} onChange={(e) => setNew(e.target.value)} autoComplete="new-password" required minLength={12} maxLength={64} />
      </label>
      {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
      <button className="btn">Change password</button>
    </form>
  );
}

export default function Settings({ me, onChanged }) {
  async function logout() {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    onChanged();
  }

  return (
    <section className="panel">
      <h2 className="section-title">Account</h2>
      <p>
        Signed in as <strong>{me.handle}</strong> · {ROLE_NAMES[me.role] ?? me.role}
      </p>
      <p className="hint">
        Your cups show your assigned handle. Reactions and reports keep your handle private.
      </p>
      {me.role === 'sipper' && <p className="notice">Posting is unavailable for this account. You can still read, react, and report cups.</p>}
      {me.signIn === 'google' ? <StatsChoice me={me} onChanged={onChanged} /> : <ChangePassword />}
      <MfaStatus me={me} onChanged={onChanged} />
      <button className="btn ghost" onClick={logout}>Log out</button>
    </section>
  );
}
