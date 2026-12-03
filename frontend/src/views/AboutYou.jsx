import { useState } from 'react';
import { api } from '../api.js';

// Choices for the opt-in stats fields. Must match FACULTIES, STUDY_YEARS and GENDERS in
// backend/schemas.js; the server refuses anything else.
const FACULTIES = [
  ['engineering', 'Engineering'],
  ['computer-science', 'Informatics & Computer Science'],
  ['business', 'Business'],
  ['economics-political-science', 'Economics & Political Science'],
  ['mass-communication', 'Mass Communication'],
  ['pharmacy', 'Pharmacy'],
  ['dentistry', 'Dentistry'],
  ['nursing', 'Nursing'],
  ['arts-humanities', 'Arts & Humanities'],
  ['law', 'Law'],
  ['other', 'Other'],
];
const STUDY_YEARS = [['foundation', 'Foundation'], ['y1', 'Year 1'], ['y2', 'Year 2'], ['y3', 'Year 3'], ['y4', 'Year 4'], ['y5', 'Year 5']];
const GENDERS = [['female', 'Female'], ['male', 'Male'], ['prefer-not-to-say', 'Prefer not to say']];

function Select({ label, options, value, onChange }) {
  return (
    <label>
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value)} required>
        <option value="" disabled>Choose…</option>
        {options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}
      </select>
    </label>
  );
}

// Faculty, year and gender: shown only after the student ticks the consent box.
export function StatsFields({ stats, setStats }) {
  const set = (field) => (value) => setStats({ ...stats, [field]: value });
  return (
    <>
      <Select label="Faculty" options={FACULTIES} value={stats.faculty} onChange={set('faculty')} />
      <Select label="Year" options={STUDY_YEARS} value={stats.studyYear} onChange={set('studyYear')} />
      <Select label="Gender" options={GENDERS} value={stats.gender} onChange={set('gender')} />
    </>
  );
}

export const emptyStats = { faculty: '', studyYear: '', gender: '' };

// First sign-in (WP 2.1, Law 151/2020). Birth year is required only for the 18+ rule. The stats box
// starts UNTICKED, and the three extra questions appear only if the student ticks it.
export default function AboutYou({ onDone }) {
  const [birthYear, setBirthYear] = useState('');
  const [consent, setConsent] = useState(false);
  const [stats, setStats] = useState(emptyStats);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = { birthYear: Number(birthYear), statsConsent: consent, ...(consent ? stats : {}) };
      await api('/me/profile', { method: 'POST', body });
      onDone();
    } catch (e) {
      // Under 18: the server deletes the new account and says why; going back to the signed-out view.
      if (e.status === 403) {
        setError(e.message);
        setTimeout(onDone, 4000);
      } else {
        setError('Please check your answers.');
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel">
      <h2 className="section-title">About you</h2>
      <form onSubmit={submit} className="form">
        <label>
          Year of birth
          <input type="number" inputMode="numeric" min="1900" max={new Date().getFullYear()} value={birthYear}
            onChange={(e) => setBirthYear(e.target.value)} required />
        </label>
        <p className="hint">Spill The Tea is for students aged 18 or over. We keep only the year, encrypted.</p>

        <label className="check">
          <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} />
          Include me in anonymised campus stats
        </label>
        <p className="hint">
          Optional. If you tick this we also ask your faculty, year and gender. They are stored encrypted and only
          published in groups of at least 5 students. You can withdraw any time in Account, which erases them.
        </p>
        {consent && <StatsFields stats={stats} setStats={setStats} />}

        {error && <p className="error">{error}</p>}
        <button className="btn primary" disabled={busy}>Continue</button>
      </form>
    </section>
  );
}
