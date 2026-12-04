import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { CardTitle, Checks, EditorialNote, Icon, PaperLabel, Pic, StatCutout } from './Zine.jsx';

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
    <article className={`cup cup-${cup.status}`}>
      <header className="cup-head">
        <span className={`status status-${cup.status}`}>{STATUS[cup.status]}</span>
        <span className="dot">·</span>
        <span className="when">{cup.when}</span>
      </header>
      {editing ? (
        <div className="form">
          <textarea dir="auto" value={text} onChange={(e) => setText(e.target.value)} maxLength={MAX} />
          <div className="cup-tools">
            <button className="btn small primary" onClick={save}>Save</button>
            <button className="btn small ghost" onClick={() => setEditing(false)}>Cancel</button>
          </div>
        </div>
      ) : (
        <p className="cup-body" dir="auto">{cup.content}</p>
      )}
      <div className="cup-tools">
        {cup.status === 'brewing' && !editing && <button className="btn small" onClick={() => setEditing(true)}>Edit</button>}
        <button className="btn small ghost" onClick={remove}>Delete</button>
      </div>
      {error && <p className="error">{error}</p>}
    </article>
  );
}

// Your handle, with a copy button (copies to this device's clipboard only).
export function HandleCard({ handle, role }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(handle);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }
  return (
    <section className="panel handle-card">
      <CardTitle icon="mask" tone="yellow" tape="No real names" sub="Your identity on Spill The Tea.">Your handle</CardTitle>
      <div className="handle-box">
        <div>
          <div className="handle-name">{handle}</div>
          {role && <span className="role-dot">{role}</span>}
        </div>
        <button className="icon-btn" onClick={copy} title="Copy your handle" aria-label="Copy your handle">
          <Icon name={copied ? 'check' : 'copy'} />
        </button>
      </div>
      <p className="hint spaced">
        The app gave you this name. Your cups show it; your reactions, reports and “saw it” marks never do.
      </p>
    </section>
  );
}

function PostingTips() {
  return (
    <EditorialNote kicker="Editor’s note" title="Posting tips" tone="kraft">
      <Checks items={[
        'Keep it campus-related.',
        'Be specific, but never identifying.',
        'Spill what people are actually talking about.',
        'Published cups can’t be edited, only deleted.',
      ]} />
    </EditorialNote>
  );
}

export function MyCups({ handle, onWrite }) {
  const [mine, setMine] = useState(null);

  const load = useCallback(() => {
    api('/cups/mine').then(setMine).catch(() => setMine([]));
  }, []);
  useEffect(load, [load]);

  // Counted from the list above: nothing extra is fetched or stored.
  const count = (status) => mine?.filter((c) => c.status === status).length ?? 0;

  return (
    <>
      <div className="stats-row">
        <StatCutout tone="yellow" icon="megaphone" value={mine?.length ?? '–'} label="total spills" />
        <StatCutout tone="teal" icon="cup" value={mine ? count('served') : '–'} label="published" />
        <StatCutout tone="blue" icon="eye" value={mine ? count('drained') : '–'} label="hidden by moderators" />
      </div>
      <div className="grid">
        <main className="grid-main">
          <PaperLabel note={mine?.length ? 'newest first' : null}>My cups</PaperLabel>
          {!mine && <p className="notice">Brewing…</p>}
          {mine?.length === 0 && (
            <section className="panel empty-state">
              <Pic name="icon-cup" className="empty-pic" eager />
              <h3>Your cup is empty.</h3>
              <p className="hint">You haven’t spilled anything yet. Everything you post shows up here, with its status.</p>
              {onWrite && <button className="btn primary" onClick={onWrite}>Spill on the Feed <Icon name="arrow" size={18} /></button>}
            </section>
          )}
          <div className="cups">
            {mine?.map((cup) => <MyCup key={cup.id} cup={cup} onChange={load} />)}
          </div>
        </main>
        <aside className="grid-side">
          <HandleCard handle={handle} />
          <PostingTips />
          <Pic name="phrase-receipts" className="side-sticker" />
        </aside>
      </div>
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
    <section className="panel composer">
      <CardTitle icon="megaphone" tone="orange" tape="No real names">Spill some tea</CardTitle>
      <form className="form" onSubmit={submit}>
        <label className="sr-only" htmlFor="compose">Your cup</label>
        <textarea id="compose" dir="auto" value={content} onChange={(e) => setContent(e.target.value)} maxLength={MAX} required
          placeholder="The campus needs to know…" />
        {message && <p className={message.ok ? 'ok' : 'error'}>{message.text}</p>}
        <div className="compose-meta">
          <p className="hint">{content.length}/{MAX} · Posting as <strong>{handle}</strong></p>
          <button className="btn primary" disabled={posting}>
            {posting ? 'Posting…' : 'Spill it'}
            <Icon name="arrow" size={18} />
          </button>
        </div>
      </form>
    </section>
  );
}
