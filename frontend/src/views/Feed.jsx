import { useState } from 'react';
import { api } from '../api.js';
import SuspendPosting from './SuspendPosting.jsx';

export const REACTIONS = [
  { kind: 'hot', emoji: '☕', label: 'Hot tea' },
  { kind: 'cold', emoji: '🧊', label: 'Cold / fake' },
  { kind: 'more', emoji: '🫖', label: 'Spill more' },
];

export const VERDICTS = {
  steeped: { text: 'Steeped', icon: '✓', title: 'Confirmed by a Verifier' },
  weak: { text: 'Weak brew', icon: '?', title: 'Marked unverified by a Verifier' },
};

// One served cup. Buttons appear only for roles that have the permission (from /api/me), purely so
// people don't click things that would fail: the API checks every one of them (WP 2.2).
function Cup({ post, can, onChange }) {
  const [note, setNote] = useState(null);
  const verdict = post.verdict && VERDICTS[post.verdict];

  async function act(path, body, successMessage) {
    setNote(null);
    try {
      await api(path, { method: 'POST', body });
      setNote(successMessage ?? null);
      onChange();
    } catch (e) {
      setNote(e.message);
    }
  }

  async function report() {
    await act(`/cups/${post.id}/report`, undefined, 'Reported. A Moderator will take a look.');
  }

  return (
    <article className="cup">
      <header className="cup-head">
        <span className="anon">{post.authorHandle ?? 'Anonymous spiller'}</span>
        <span className="dot">·</span>
        <span className="when">{post.when}</span>
        {verdict && (
          <span className={`stamp stamp-${post.verdict}`} title={verdict.title}>
            {verdict.icon} {verdict.text}
          </span>
        )}
      </header>
      <p className="cup-body">{post.content}</p>
      <footer className="reactions">
        {REACTIONS.map((r) => (
          <button
            key={r.kind}
            className={post.myReaction === r.kind ? 'react mine' : 'react'}
            title={r.label}
            disabled={!can('cups:react')}
            aria-pressed={post.myReaction === r.kind}
            onClick={() => act(`/cups/${post.id}/reactions`, { kind: r.kind })}
          >
            <span aria-hidden="true">{r.emoji}</span>
            <span className="count">{post.reactions?.[r.kind] ?? 0}</span>
            <span className="sr-only">{r.label}</span>
          </button>
        ))}
        {/* "I saw this": anyone logged in can say the event really happened (not on their own cup). */}
        <button
          className={post.iWitnessed ? 'react saw mine' : 'react saw'}
          title={post.iWitnessed ? 'You said you saw this. Tap to take it back.' : 'I saw this happen'}
          disabled={!can('cups:react')}
          aria-pressed={post.iWitnessed}
          onClick={() => act(`/cups/${post.id}/witness`, undefined, post.iWitnessed ? null : 'Thanks: you said you saw this. Nobody can see who.')}
        >
          <span aria-hidden="true">👁</span>
          <span className="count">{post.witnesses ?? 0}</span>
          <span className="saw-label">saw it</span>
        </button>
        {post.witnessed > 0 && (
          <span className="witnessed" title="Reactions from people with the Witness role">
            🛡 {post.witnessed} trusted
          </span>
        )}
        {can('cups:report') && <button className="link" onClick={report}>Report</button>}
      </footer>
      {can('cups:verdict') && (
        <div className="cup-tools">
          <span className="hint">Verdict:</span>
          <button className="btn small" onClick={() => act(`/cups/${post.id}/verdict`, { verdict: 'steeped' })}>✓ Steeped</button>
          <button className="btn small" onClick={() => act(`/cups/${post.id}/verdict`, { verdict: 'weak' })}>? Weak</button>
        </div>
      )}
      {can('cups:moderate') && (
        <div className="cup-tools">
          <button className="btn small ghost" onClick={() => act(`/cups/${post.id}/drain`)}>Drain (hide from the feed)</button>
          {can('users:revoke-posting') && post.authorHandle && <SuspendPosting handle={post.authorHandle} />}
        </div>
      )}
      {note && <p className="hint">{note}</p>}
    </article>
  );
}

export default function Feed({ posts, error, can, onChange }) {
  return (
    <>
      <h2 className="section-title">Freshly served</h2>
      {error && <p className="notice">Couldn't pour the tea: {error}</p>}
      {!posts && !error && <p className="notice">Brewing…</p>}
      {posts?.length === 0 && <p className="notice">The pot is empty. No tea yet.</p>}
      {posts?.map((p) => <Cup key={p.id} post={p} can={can} onChange={onChange} />)}
    </>
  );
}
