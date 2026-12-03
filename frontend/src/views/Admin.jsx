import { useCallback, useEffect, useState } from 'react';
import { api, apiWithFreshMfa } from '../api.js';

// Admin console (WP 2.4): accounts and the audit log. Hiding this tab from other roles is only for
// convenience; every request is checked by requirePerm() on the server (backend/routes/admin.js).
// There is no email, Google id or birth year here, and no way to see who wrote a cup: the API sends
// none of it, because the Admin doesn't need it.

const ROLE_NAMES = {
  sipper: 'Sipper', spiller: 'Spiller', witness: 'Witness', verifier: 'Verifier', moderator: 'Moderator', admin: 'Admin',
};
// An Admin can move a student between these. Nobody can be made Admin in the app.
const STUDENT_ROLES = ['sipper', 'spiller', 'witness', 'verifier', 'moderator'];

function UserRow({ user, onChange, setMessage }) {
  const editable = user.role !== 'admin' && !user.disabled;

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
      <td>
        {user.mfaEnabled ? 'On' : 'Off'}
        {editable && user.mfaEnabled && (
          <button className="btn small ghost" onClick={() => window.confirm(`Reset MFA for ${user.handle}? This signs them out and revokes their recovery codes.`)
            && act(`/admin/users/${user.id}/reset-mfa`, undefined, `MFA reset for ${user.handle}.`, true)}>
            Reset MFA
          </button>
        )}
      </td>
      <td>
        {user.disabled ? 'Disabled' : editable ? (
          <button
            className="btn small ghost"
            onClick={() => window.confirm(`Disable ${user.handle}? They are signed out and can't sign in again.`)
              && act(`/admin/users/${user.id}/disable`, undefined, `${user.handle} is disabled.`)}
          >
            Disable
          </button>
        ) : 'Active'}
      </td>
    </tr>
  );
}

function Users() {
  const [users, setUsers] = useState(null);
  const [message, setMessage] = useState(null);
  const load = useCallback(() => {
    api('/admin/users').then(setUsers).catch((e) => setMessage({ ok: false, text: e.message }));
  }, []);
  useEffect(load, [load]);

  return (
    <section className="panel">
      <h2 className="section-title">Accounts</h2>
      <p className="hint">Changing a role or disabling an account signs that person out everywhere. Both are written to the audit log.</p>
      {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
      <div className="table-scroll">
        <table className="admin-table">
          <thead><tr><th>Handle</th><th>Role</th><th>MFA</th><th>Status</th></tr></thead>
          <tbody>
            {users?.map((user) => <UserRow key={user.id} user={user} onChange={load} setMessage={setMessage} />)}
          </tbody>
        </table>
      </div>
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
];

// The audit log is the one place where exact times are shown: it records what Admins, Moderators and
// Verifiers did, never who wrote or reported a cup.
const when = (at) => new Date(at).toLocaleString();

function AuditLog() {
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
  useEffect(() => load(filter), [load, filter]);

  return (
    <section className="panel">
      <h2 className="section-title">Audit log</h2>
      <div className="form">
        <label>
          Show
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            {FILTERS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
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

export default function Admin({ can }) {
  return (
    <>
      <h2 className="section-title">Admin</h2>
      {can('users:manage') && <Users />}
      {can('audit:read') && <AuditLog />}
    </>
  );
}
