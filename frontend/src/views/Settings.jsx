import { useState } from 'react';
import { api, apiWithFreshMfa } from '../api.js';
import { StatsFields, emptyStats } from './AboutYou.jsx';
import { MfaStatus } from './Mfa.jsx';
import { HandleCard } from './Compose.jsx';
import { CardTitle, Checks, Icon } from './Zine.jsx';

const ROLE_NAMES = {
  sipper: 'Sipper', spiller: 'Spiller', moderator: 'Moderator', admin: 'Admin',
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
        <div className="setting">
          <Icon name="chart" />
          <div className="setting-text">
            <strong>Included in the anonymised campus stats</strong>
            <span className="hint">Only your faculty, year band and gender, in groups of at least 5 students.</span>
          </div>
          <span className="badge-on">On</span>
        </div>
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
      <div className="setting">
        <Icon name="chart" />
        <div className="setting-text">
          <strong>Not in the anonymised campus stats</strong>
          <span className="hint">Joining is optional, and you can leave at any time.</span>
        </div>
        <span className="badge-off">Off</span>
      </div>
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
      if (!(await apiWithFreshMfa('/auth/password', { method: 'POST', body: { currentPassword, newPassword } }, {
        title: 'Change your password?', detail: 'Every other session is signed out.', confirmLabel: 'Change password',
        alwaysAsk: true, // credential change: the server always wants a new code
      }))) return;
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

// Light or dark look for this browser (App.jsx keeps the choice).
function Appearance({ theme, setTheme }) {
  return (
    <section className="panel">
      <CardTitle icon="palette" tone="blue" sub="Kept in this browser only.">Appearance</CardTitle>
      <div className="segmented" role="group" aria-label="Theme">
        {[['light', 'Light', 'sun'], ['dark', 'Dark', 'moon']].map(([value, label, icon]) => (
          <button key={value} aria-pressed={theme === value} onClick={() => setTheme(value)}>
            <Icon name={icon} size={18} />{label}
          </button>
        ))}
      </div>
    </section>
  );
}

export default function Settings({ me, onChanged, theme, setTheme }) {
  async function logout() {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    onChanged();
  }

  return (
    <div className="cards-2">
      <div className="grid-main">
        <HandleCard handle={me.handle} role={ROLE_NAMES[me.role] ?? me.role} />
        {me.role === 'sipper' && (
          <section className="panel notice-card">
            <p className="notice-inline">Posting is unavailable for this account. You can still read, react, report and say you saw a cup.</p>
          </section>
        )}
        {me.signIn === 'google' ? (
          <section className="panel">
            <CardTitle icon="chart" tone="yellow" sub="Optional, anonymised, and you can leave any time.">Campus stats participation</CardTitle>
            <StatsChoice me={me} onChanged={onChanged} />
          </section>
        ) : (
          <section className="panel">
            <CardTitle icon="key" tone="yellow">Password</CardTitle>
            <ChangePassword />
          </section>
        )}
        <Appearance theme={theme} setTheme={setTheme} />
      </div>
      <div className="grid-main">
        <section className="panel">
          <CardTitle icon="shield" tone="teal" sub="What other people can and can’t see.">Privacy</CardTitle>
          <Checks items={[
            'Your cups show your handle, never your name or email.',
            'Your reactions, reports and “saw it” marks are never linked to you.',
            'Your email and student details are stored encrypted.',
          ]} />
        </section>
        <MfaStatus me={me} onChanged={onChanged} />
      </div>
      <section className="panel span-2 logout-card">
        <span className="logout-icon" aria-hidden="true"><Icon name="door" size={24} /></span>
        <div className="setting-text">
          <strong className="logout-title">Log out</strong>
          <span className="hint">Sign out of Spill The Tea on this device.</span>
        </div>
        <button className="btn" onClick={logout}>Log out</button>
      </section>
    </div>
  );
}
