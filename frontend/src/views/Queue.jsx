import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';

// Moderator: brewing cups to serve or drain, and served cups with open reports. The queue shows the
// text only: there is no author to show, because the database doesn't know one.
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
        <span className="anon">{cup.status === 'brewing' ? 'Brewing' : `Served · ${cup.openReports} open report(s)`}</span>
        <span className="dot">·</span>
        <span className="when">{cup.when}</span>
      </header>
      <p className="cup-body">{cup.content}</p>
      <div className="cup-tools">
        {cup.status === 'brewing' && <button className="btn small primary" onClick={() => act(`/cups/${cup.id}/serve`)}>Serve</button>}
        <button className="btn small" onClick={() => act(`/cups/${cup.id}/drain`)}>Drain</button>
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
      await api(path, { method: 'POST', body: { handle } });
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
      <h2 className="section-title">Moderation queue</h2>
      {cups?.length === 0 && <p className="notice">Nothing brewing and no open reports.</p>}
      {cups?.map((cup) => <QueuedCup key={cup.id} cup={cup} onChange={load} />)}
      <ChangeRole path="/users/revoke-posting" role="Sipper" title="Suspend posting access" button="Suspend access" />
      <ChangeRole path="/users/grant-posting" role="Spiller" title="Restore posting access" button="Restore access" />
      <ChangeRole path="/users/promote-witness" role="Witness" title="Promote a Sipper to Witness" button="Promote" />
    </>
  );
}
