import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';

const MAX = 1000; // CUP_MAX_LENGTH in backend/schemas.js
const STATUS = { brewing: 'Unpublished draft', served: 'Published', drained: 'Drained (hidden)' };

// Old unpublished drafts can still be edited. Published text stays fixed for report review.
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

export function MyCups() {
  const [mine, setMine] = useState(null);

  const load = useCallback(() => {
    api('/cups/mine').then(setMine).catch(() => setMine([]));
  }, []);
  useEffect(load, [load]);

  return (
    <>
      <h2 className="section-title">My cups</h2>
      {mine?.length === 0 && <p className="notice">You haven't spilled anything yet.</p>}
      {mine?.map((cup) => <MyCup key={cup.id} cup={cup} onChange={load} />)}
    </>
  );
}

export default function Compose({ handle, onPosted }) {
  const [content, setContent] = useState('');
  const [message, setMessage] = useState(null);
  const [posting, setPosting] = useState(false);

  async function submit(event) {
    event.preventDefault();
    if (posting) return;
    setPosting(true);
    setMessage(null);
    try {
      await api('/cups', { method: 'POST', body: { content } });
      setContent('');
      setMessage({ ok: true, text: 'Your cup is live on the feed.' });
      onPosted();
    } catch (e) {
      setMessage({ ok: false, text: e.message });
    } finally {
      setPosting(false);
    }
  }

  return (
    <>
      <section className="panel">
        <div className="card-heading"><h2 className="section-title">Spill some tea</h2><span className="badge">No real names</span></div>
        <form className="form" onSubmit={submit}>
          <textarea value={content} onChange={(e) => setContent(e.target.value)} maxLength={MAX} required
            aria-label="Your campus tea" placeholder="The campus needs to know..." />

          {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
          <div className="compose-foot"><span className="hint">{content.length}/{MAX} · Posting as {handle}</span><button className="btn primary" disabled={posting}>{posting ? 'Posting…' : 'Spill it →'}</button></div>
        </form>
      </section>
    </>
  );
}
