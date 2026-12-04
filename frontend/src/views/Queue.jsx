import { useCallback, useEffect, useState } from 'react';
import { api, apiWithFreshMfa } from '../api.js';
import SuspendPosting from './SuspendPosting.jsx';
import { Icon } from './Zine.jsx';

// Moderator: published cups with open reports and the same pseudonym shown on the feed.
function QueuedCup({ cup, onChange }) {
  const [error, setError] = useState(null);
  const act = async (path) => {
    try {
      await api(path, { method: 'POST' });
      onChange();
    } catch (e) {
      setError(e.message);
    }
  };

  return (
    <article className="cup">
      <header className="cup-head">
        <span className="anon">{cup.authorHandle ?? 'Anonymous spiller'}</span>
        <span className="hint">{cup.openReports} open {cup.openReports === 1 ? 'report' : 'reports'}</span>
        <span className="dot">·</span>
        <span className="when">{cup.when}</span>
      </header>
      <p className="cup-body">{cup.content}</p>
      <div className="cup-tools">
        <button className="btn small" onClick={() => act(`/cups/${cup.id}/drain`)}>Drain</button>
        {cup.authorHandle && <SuspendPosting handle={cup.authorHandle} />}
        {cup.openReports > 0 && (
          <button className="btn small ghost" onClick={() => act(`/cups/${cup.id}/reports/resolve`)}>Keep it, resolve reports</button>
        )}
      </div>
      {error && <p className="error">{error}</p>}
    </article>
  );
}

// Change posting access by account handle, separate from anonymous reports.
function ChangeRole({ path, role, title, button }) {
  const [handle, setHandle] = useState('');
  const [message, setMessage] = useState(null);

  async function submit(event) {
    event.preventDefault();
    try {
      if (!(await apiWithFreshMfa(path, { method: 'POST', body: { handle } }))) return;
      setMessage({ ok: true, text: `${handle} is now a ${role}.` });
      setHandle('');
    } catch (e) {
      setMessage({ ok: false, text: e.status === 404 ? 'No active account with that handle.' : e.message });
    }
  }

  return (
    <section className="panel">
      <h2 className="section-title">{title}</h2>
      <form className="form" onSubmit={submit}>
        <label>
          Handle
          <input value={handle} onChange={(e) => setHandle(e.target.value)} required maxLength={32} placeholder="tea_1a2b3c4d5e" />
        </label>
        {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
        <button className="btn">{button}</button>
      </form>
    </section>
  );
}

export default function Queue() {
  const [cups, setCups] = useState(null);
  const load = useCallback(() => {
    api('/queue').then(setCups).catch(() => setCups([]));
  }, []);
  useEffect(load, [load]);

  return (
    <>
      <div className="page-title">
        <Icon name="inbox" size={30} />
        <h2>Reports</h2>
        <p className="hint">Published cups with open reports. Reporters are never shown: only how many reports a cup has.</p>
      </div>
      {!cups && <p className="notice">Loading…</p>}
      {cups?.length === 0 && <section className="panel"><p className="notice">No open reports. All quiet.</p></section>}
      {cups?.map((cup) => <QueuedCup key={cup.id} cup={cup} onChange={load} />)}
      <h3 className="section-title subhead">Posting access</h3>
      <div className="cards-3">
        <ChangeRole path="/users/revoke-posting" role="Sipper" title="Suspend posting" button="Suspend access" />
        <ChangeRole path="/users/grant-posting" role="Spiller" title="Restore posting" button="Restore access" />
        <ChangeRole path="/users/promote-witness" role="Witness" title="Promote to Witness" button="Promote" />
      </div>
    </>
  );
}
