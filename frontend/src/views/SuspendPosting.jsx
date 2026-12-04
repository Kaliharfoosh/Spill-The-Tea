import { useState } from 'react';
import { apiWithFreshMfa } from '../api.js';

export default function SuspendPosting({ handle }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);

  async function suspend() {
    setBusy(true);
    try {
      if (!(await apiWithFreshMfa('/users/revoke-posting', { method: 'POST', body: { handle } }, {
        title: `Suspend posting for ${handle}?`, detail: 'They become a Sipper: they can still read, react and report.', confirmLabel: 'Suspend', danger: true,
      }))) return;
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
