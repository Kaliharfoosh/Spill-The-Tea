import { useCallback, useEffect, useState } from 'react';
import { Icon } from './Zine.jsx';
import { api, apiWithFreshMfa, askFreshMfaCode } from '../api.js';

// Admin console (WP 2.4): accounts and the audit log. Hiding this tab from other roles is only for
// convenience; every request is checked by requirePerm() on the server (backend/routes/admin.js).
// There is no email, Google id or birth year here, and no way to see who wrote a cup: the API sends
// none of it, because the Admin doesn't need it.

const ROLE_NAMES = {
  sipper: 'Sipper', spiller: 'Spiller', moderator: 'Moderator', admin: 'Admin',
};
// An Admin can move a student between these. Nobody can be made Admin in the app.
const STUDENT_ROLES = ['sipper', 'spiller', 'moderator'];

function UserRow({ user, me, onChange, setMessage }) {
  const editable = user.role !== 'admin' && !user.disabled;
  const isMe = user.handle === me?.handle;

  async function act(path, body, done, stepUp = false) {
    try {
      const options = { method: 'POST', body };
      if (stepUp) {
        if (!(await apiWithFreshMfa(path, options))) return;
      } else {
        await api(path, options);
      }
      setMessage({ ok: true, text: done });
      onChange();
    } catch (e) {
      setMessage({ ok: false, text: e.message });
    }
  }

  // Runbook tools (WP 5.2). Both sign the user out everywhere, so each asks first, then asks for a
  // fresh authenticator code (step-up, checked by the server).
  const resetMfa = () =>
    window.confirm(`Reset MFA for ${user.handle}? Their authenticator stops working, they are signed out, and they must scan a new QR code.`)
    && act(`/admin/users/${user.id}/mfa-reset`, undefined, `MFA reset for ${user.handle}. They are signed out.`, true);
  const revoke = () =>
    window.confirm(isMe ? 'Sign yourself out on every device, including this one?' : `Sign ${user.handle} out on every device?`)
    && (isMe
      ? apiWithFreshMfa(`/admin/users/${user.id}/revoke-sessions`, { method: 'POST' })
        .then((done) => done && window.location.reload())
        .catch((e) => setMessage({ ok: false, text: e.message }))
      : act(`/admin/users/${user.id}/revoke-sessions`, undefined, `${user.handle} is signed out everywhere.`, true));

  return (
    <tr className={user.disabled ? 'muted' : undefined}>
      <td>{user.handle}</td>
      <td>
        {editable ? (
          <select
            value={user.role}
            aria-label={`Role for ${user.handle}`}
            onChange={(e) => {
              const role = e.target.value;
              if (window.confirm(`Make ${user.handle} a ${ROLE_NAMES[role]}? They will be signed out.`)) {
                act(`/users/${user.id}/role`, { role }, `${user.handle} is now a ${ROLE_NAMES[role]}.`, true);
              }
            }}
          >
            {STUDENT_ROLES.map((role) => <option key={role} value={role}>{ROLE_NAMES[role]}</option>)}
          </select>
        ) : (
          ROLE_NAMES[user.role]
        )}
      </td>
      <td>{user.mfaEnabled ? 'On' : 'Off'}</td>
      <td>
        {user.disabled ? 'Disabled' : editable ? (
          <button
            className="btn small ghost"
            onClick={() => window.confirm(`Disable ${user.handle}? They are signed out and can't sign in again.`)
              && act(`/admin/users/${user.id}/disable`, undefined, `${user.handle} is disabled.`, true)}
          >
            Disable
          </button>
        ) : 'Active'}
      </td>
      <td className="row-tools">
        {user.mfaEnabled && user.role !== 'admin' && <button className="btn small ghost" onClick={resetMfa}>Reset MFA</button>}
        {!user.disabled && <button className="btn small ghost" onClick={revoke}>Sign out</button>}
      </td>
    </tr>
  );
}

function Users({ me, onChanged }) {
  const [users, setUsers] = useState(null);
  const [message, setMessage] = useState(null);
  const load = useCallback(() => {
    api('/admin/users').then(setUsers).catch((e) => setMessage({ ok: false, text: e.message }));
  }, []);
  // After an action: reload the list, and tell the audit log there is something new to show.
  const changed = useCallback(() => {
    load();
    onChanged?.();
  }, [load, onChanged]);
  useEffect(load, [load]);

  return (
    <section className="panel admin-section" id="admin-accounts">
      <SectionHead icon="users" title="Accounts" />
      <p className="hint">Changing a role or disabling an account signs that person out everywhere. Both are written to the audit log.</p>
      {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
      <div className="table-scroll">
        <table className="admin-table">
          <thead><tr><th>Handle</th><th>Role</th><th>MFA</th><th>Status</th><th>Incident tools</th></tr></thead>
          <tbody>
            {users?.map((user) => <UserRow key={user.id} user={user} me={me} onChange={changed} setMessage={setMessage} />)}
          </tbody>
        </table>
      </div>
    </section>
  );
}

// Runbook Scenario A (WP 5.2): sign out everyone with a role at once, e.g. after fixing a role whose
// permissions were wrong, so nobody keeps using powers they should never have had.
function RevokeRole({ me, onChanged }) {
  const [role, setRole] = useState('moderator');
  const [message, setMessage] = useState(null);

  async function submit(event) {
    event.preventDefault();
    if (!window.confirm(`Sign out every ${ROLE_NAMES[role]} on every device?${role === me?.role ? ' This includes you.' : ''}`)) return;
    try {
      const code = askFreshMfaCode();
      if (code === null) return;
      const { signedOut } = await api(`/admin/roles/${role}/revoke-sessions`, { method: 'POST', mfaCode: code });
      if (role === me?.role) return window.location.reload();
      setMessage({ ok: true, text: `${signedOut} ${ROLE_NAMES[role]} account(s) signed out.` });
      onChanged?.();
    } catch (e) {
      setMessage({ ok: false, text: e.message });
    }
  }

  return (
    <section className="panel admin-section" id="admin-revoke">
      <SectionHead icon="door" title="Sign out a whole role" />
      <p className="hint">For an incident: everyone with this role must sign in again. Written to the audit log.</p>
      <form className="form" onSubmit={submit}>
        <label>
          Role
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            {Object.entries(ROLE_NAMES).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
        <button className="btn">Sign everyone out</button>
      </form>
    </section>
  );
}

// Filters the API accepts (backend/audit.js): an exact action or a family of actions.
const FILTERS = [
  ['', 'Everything'],
  ['role.changed', 'Role changes'],
  ['user.disabled', 'Accounts disabled'],
  ['cup.serve', 'Cups served'],
  ['cup.drain', 'Cups drained'],
  ['cup.verdict', 'Verdicts'],
  ['reports.resolved', 'Reports resolved'],
  ['mfa.reset', 'MFA resets'],
  ['sessions.revoked', 'Sessions revoked'],
];

// The audit log is the one place where exact times are shown: it records what Admins, Moderators and
// Verifiers did, never who wrote or reported a cup.
const when = (at) => new Date(at).toLocaleString();

function AuditLog({ changes = 0 }) {
  const [filter, setFilter] = useState('');
  const [rows, setRows] = useState([]);
  const [more, setMore] = useState(false);
  const [error, setError] = useState(null);
  const PAGE = 50;

  const load = useCallback((action, before) => {
    const params = new URLSearchParams({ limit: String(PAGE) });
    if (action) params.set('action', action);
    if (before) params.set('before', String(before));
    api(`/admin/audit?${params}`)
      .then((page) => {
        setRows((old) => (before ? [...old, ...page] : page));
        setMore(page.length === PAGE);
        setError(null);
      })
      .catch((e) => setError(e.message));
  }, []);
  // Reloads when the filter changes, and after every action on this page (`changes`).
  useEffect(() => load(filter), [load, filter, changes]);

  return (
    <section className="panel admin-section" id="admin-audit">
      <SectionHead icon="clipboard" title="Audit log" />
      <div className="form">
        <label>
          Show
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            {FILTERS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <button type="button" className="btn small ghost" onClick={() => load(filter)}>Refresh</button>
      </div>
      {error && <p className="error">{error}</p>}
      {rows.length === 0 && !error && <p className="notice">Nothing recorded yet.</p>}
      {rows.length > 0 && (
        <div className="table-scroll">
          <table className="admin-table">
            <thead><tr><th>When</th><th>Who</th><th>Action</th><th>On</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>{when(r.at)}</td>
                  <td>{r.actor ?? '–'}</td>
                  <td><code>{r.action}</code></td>
                  <td>{r.targetHandle ? `${r.targetHandle} (${r.target})` : r.target}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {more && <button className="btn small ghost" onClick={() => load(filter, rows.at(-1).id)}>Older entries</button>}
    </section>
  );
}

// Inspection console (WP 3.4): rows as the database stores them. The server decides what is shown
// (backend/inspect.js): ciphertext is never decrypted, tags and hashes are shortened, and there are no
// password hashes or session times. This page only draws the tables.
const INSPECT_TABLES = [
  ['users', 'Users', 'users', 'Emails, student IDs, birth years and MFA secrets stay ciphertext; Google ids and emails only as hashes.'],
  ['posts', 'Cups (posts)', 'inbox', 'Cup text is ciphertext. The author is a tag plus the public handle, never a user id.'],
  ['reports', 'Reports', 'flag', 'Who reported is a tag, never a user id.'],
  ['sessions', 'Sessions', 'lock', 'Only a hash of each session token; no session times.'],
];

function Cell({ value }) {
  if (value === null || value === undefined) return <span className="hint">null</span>;
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  const text = String(value);
  return /^v1:|…/.test(text) ? <code>{text}</code> : text;
}

function RawTable({ rows }) {
  if (rows.length === 0) return <p className="notice">No rows.</p>;
  const cols = Object.keys(rows[0]);
  return (
    <div className="table-scroll">
      <table className="admin-table">
        <thead><tr>{cols.map((c) => <th key={c}>{c}</th>)}</tr></thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>{cols.map((c) => <td key={c}><Cell value={row[c]} /></td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Inspect() {
  const [view, setView] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(() => {
    api('/admin/inspect').then((v) => { setView(v); setError(null); }).catch((e) => setError(e.message));
  }, []);
  useEffect(load, [load]);

  return (
    <section className="admin-group" id="admin-inspect" aria-labelledby="inspect-title">
      <div className="group-head">
        <div>
          <h2 id="inspect-title">Inspect stored data</h2>
          <p className="hint">
            The newest rows exactly as the database stores them. Emails, student IDs, birth years, MFA secrets and
            cup text are AES-256-GCM ciphertext; nothing here is decrypted, not even for the Admin.
          </p>
        </div>
        <button className="btn small ghost" onClick={load}>Refresh</button>
      </div>
      {error && <p className="error">{error}</p>}
      {view && (
        <>
          <p className={`check-line ${view.check.notEncrypted === 0 ? 'ok' : 'error'}`}>
            <Icon name={view.check.notEncrypted === 0 ? 'check' : 'flag'} size={18} />
            {view.check.encryptedFields} encrypted fields checked, {view.check.notEncrypted} not in ciphertext form.
          </p>
          <nav className="section-nav sub" aria-label="Stored tables">
            {INSPECT_TABLES.map(([key, label]) => <a key={key} href={`#inspect-${key}`}>{label}</a>)}
          </nav>
          {INSPECT_TABLES.map(([key, label, icon, about]) => (
            <section key={key} className="panel admin-section" id={`inspect-${key}`}>
              <SectionHead icon={icon} title={label} level={3} count={view[key].length} />
              <p className="hint">{about}</p>
              <RawTable rows={view[key]} />
            </section>
          ))}
        </>
      )}
    </section>
  );
}

// The title row of an Admin section: icon, title and (for tables) how many rows are shown.
function SectionHead({ icon, title, level = 2, count }) {
  const H = level === 3 ? 'h3' : 'h2';
  return (
    <div className="section-head">
      <span className="section-icon"><Icon name={icon} size={20} /></span>
      <H>{title}</H>
      {count !== undefined && <span className="row-count">{count} {count === 1 ? 'row' : 'rows'}</span>}
    </div>
  );
}

export default function Admin({ can, me }) {
  const [changes, setChanges] = useState(0);
  const onChanged = useCallback(() => setChanges((n) => n + 1), []);
  const sections = [
    ['admin-accounts', 'Accounts', can('users:manage')],
    ['admin-revoke', 'Sign out a role', can('users:manage')],
    ['admin-audit', 'Audit log', can('audit:read')],
    ['admin-inspect', 'Inspect stored data', can('data:inspect')],
  ].filter(([, , ok]) => ok);
  return (
    <>
      <div className="page-title">
        <Icon name="users" size={30} />
        <h2>Admin</h2>
        <p className="hint">Accounts, incident tools, the audit log and raw data. Every action here is recorded.</p>
      </div>
      <nav className="section-nav" aria-label="Admin sections">
        {sections.map(([id, label]) => <a key={id} href={`#${id}`}>{label}</a>)}
      </nav>
      {can('users:manage') && <Users me={me} onChanged={onChanged} />}
      {can('users:manage') && <RevokeRole me={me} onChanged={onChanged} />}
      {can('audit:read') && <AuditLog changes={changes} />}
      {can('data:inspect') && <Inspect />}
    </>
  );
}
