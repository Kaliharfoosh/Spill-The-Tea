import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';

const MAX = 1000; // CUP_MAX_LENGTH in backend/schemas.js
const STATUS = { brewing: 'Brewing: waiting for a Moderator', served: 'Served', drained: 'Drained (hidden)' };

// One of the Spiller's own cups. Editable only while brewing: once served, new text would go live
// without a Moderator seeing it, so the API refuses (and we don't offer it).
function MyCup({ cup, onChange }) {
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(cup.content);
  const [error, setError] = useState(null);

  async function save() {
    try {
      await api(`/cups/${cup.id}`, { method: 'PUT', body: { content: text } });
      setEditing(false);
      onChange();
    } catch (e) {
      setError(e.message);
    }
  }

  async function remove() {
    if (!window.confirm('Delete this cup for good?')) return;
    try {
      await api(`/cups/${cup.id}`, { method: 'DELETE' });
      onChange();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <article className="cup">
      <header className="cup-head">
        <span className="anon">{STATUS[cup.status]}</span>
        <span className="dot">·</span>
        <span className="when">{cup.when}</span>
      </header>
      {editing ? (
        <div className="form">
          <textarea value={text} onChange={(e) => setText(e.target.value)} maxLength={MAX} />
          <div className="cup-tools">
            <button className="btn small primary" onClick={save}>Save</button>
            <button className="btn small ghost" onClick={() => setEditing(false)}>Cancel</button>
          </div>
        </div>
      ) : (
        <p className="cup-body">{cup.content}</p>
      )}
      <div className="cup-tools">
        {cup.status === 'brewing' && !editing && <button className="btn small" onClick={() => setEditing(true)}>Edit</button>}
        <button className="btn small ghost" onClick={remove}>Delete</button>
      </div>
      {error && <p className="error">{error}</p>}
    </article>
  );
}

// Spiller: write a cup (it starts brewing) and manage their own cups. "My cups" works without the
// server storing who wrote what: it recomputes the user's HMAC tag for each cup and compares.
export default function Compose() {
  const [content, setContent] = useState('');
  const [mine, setMine] = useState(null);
  const [message, setMessage] = useState(null);

  const load = useCallback(() => {
    api('/cups/mine').then(setMine).catch(() => setMine([]));
  }, []);
  useEffect(load, [load]);

  async function submit(event) {
    event.preventDefault();
    setMessage(null);
    try {
      await api('/cups', { method: 'POST', body: { content } });
      setContent('');
      setMessage({ ok: true, text: 'Your cup is brewing. A Moderator will serve it soon.' });
      load();
    } catch (e) {
      setMessage({ ok: false, text: e.message });
    }
  }

  return (
    <>
      <section className="panel">
        <h2 className="section-title">Spill some tea</h2>
        <form className="form" onSubmit={submit}>
          <textarea value={content} onChange={(e) => setContent(e.target.value)} maxLength={MAX} required
            placeholder="What's brewing on campus?" />
          <p className="hint">{content.length}/{MAX} · Posted anonymously. Nobody, not even the Admin, can see it was you.</p>
          {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
          <button className="btn primary">Spill it</button>
        </form>
      </section>
      <h2 className="section-title">My cups</h2>
      {mine?.length === 0 && <p className="notice">You haven't spilled anything yet.</p>}
      {mine?.map((cup) => <MyCup key={cup.id} cup={cup} onChange={load} />)}
    </>
  );
}
