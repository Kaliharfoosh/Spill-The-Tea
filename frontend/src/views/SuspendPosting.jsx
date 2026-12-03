import { useState } from 'react';
import { apiWithFreshMfa } from '../api.js';

export default function SuspendPosting({ handle }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);

  async function suspend() {
    if (!window.confirm(`Suspend posting for ${handle}?`)) return;
    setBusy(true);
    try {
      if (!(await apiWithFreshMfa('/users/revoke-posting', { method: 'POST', body: { handle } }))) return;
      setResult({ text: `${handle} is now a Sipper.`, ok: true });
    } catch (err) {
      setResult({ text: err.message, ok: false });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button type="button" className="btn small ghost" disabled={busy || result?.ok} onClick={suspend}>
        Suspend {handle}
      </button>
      {result && <p role="status" className={result.ok ? 'hint' : 'error'}>{result.text}</p>}
    </>
  );
}
