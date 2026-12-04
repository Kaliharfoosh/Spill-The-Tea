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

export default function Settings({ me, onChanged, onLogout, theme, setTheme }) {
  const [copyMessage, setCopyMessage] = useState('');
  async function copyHandle() {
    try {
      await navigator.clipboard.writeText(me.handle);
      setCopyMessage('Handle copied.');
    } catch {
      setCopyMessage('Select the handle to copy it manually.');
    }
  }

  return <div className="account-grid">
    <section className="panel handle-card">
      <div className="card-heading"><h2 className="section-title">Your handle</h2><span className="badge">No real names</span></div>
      <div className="handle-row"><strong>{me.handle}</strong><button className="btn small" onClick={copyHandle}>Copy handle</button></div>
      <p>• {ROLE_NAMES[me.role] ?? me.role}</p>
      <span role="status" className="hint">{copyMessage}</span>
      {me.role === 'sipper' && <p className="hint">You can read, react and report cups. Posting is unavailable for this account.</p>}
    </section>
    <section className="panel"><h2 className="section-title">Privacy</h2>
      <ul><li>Your cups display your assigned handle.</li><li>Post text is encrypted at rest.</li><li>Reactions and reports keep your handle private.</li></ul>
    </section>
    <MfaStatus me={me} onChanged={onChanged} />
    {me.signIn === 'google' ? <section className="panel">
      <div className="card-heading"><h2 className="section-title">Campus stats participation</h2><span className="badge">{me.statsConsent ? 'On' : 'Off'}</span></div>
      <StatsChoice me={me} onChanged={onChanged} />
    </section> : <section className="panel"><h2 className="section-title">Password</h2><ChangePassword /></section>}
    <section className="panel appearance"><h2 className="section-title">Appearance</h2>
      <div className="cup-tools">{['light', 'dark'].map(mode =>
        <button key={mode} className="tab" aria-pressed={theme === mode} onClick={() => setTheme(mode)}>{mode === 'light' ? 'Light' : 'Dark'}</button>)}</div>
    </section>
    <button className="btn logout" onClick={onLogout}>Log out <span aria-hidden="true">↗</span></button>
  </div>;
}
