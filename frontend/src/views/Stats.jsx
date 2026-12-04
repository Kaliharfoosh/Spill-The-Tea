import { useEffect, useState } from 'react';
import { api } from '../api.js';
import { Checks, EditorialNote, Icon, PaperLabel, Pic, StatCutout } from './Zine.jsx';

// Campus stats (WP 4.2). Draws what GET /api/stats sends: generalised groups (age band, faculty,
// year band, gender) of at least k students, and how many of them have each role. The anonymising
// happened before the data reached the app (analytics/k_anonymity.py, scripts/load-stats.js).
// Every chart below is a sum over those groups: nothing is estimated and nothing extra is fetched.

const ROLE_NAMES = { sipper: 'Sipper', spiller: 'Spiller', witness: 'Witness', verifier: 'Verifier', moderator: 'Moderator' };
const ROLE_ORDER = Object.keys(ROLE_NAMES);
const label = (text) => text.split(/[- ]/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join(' ');
const GENDER_NAMES = { female: 'Female', male: 'Male', 'prefer-not-to-say': 'Not said' };
const TONES = ['orange', 'yellow', 'teal', 'blue', 'pink'];

// Students per value of one column, biggest first (bands keep their natural order).
function totals(groups, key, order) {
  const sums = new Map();
  for (const g of groups) sums.set(g[key], (sums.get(g[key]) ?? 0) + g.students);
  const rows = [...sums.entries()];
  return order ? rows.sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0])) : rows.sort((a, b) => b[1] - a[1]);
}

function Bars({ title, note, rows, names = {}, total, raw = false }) {
  const max = Math.max(...rows.map(([, n]) => n), 1);
  return (
    <section className="panel chart">
      <div className="chart-head">
        <h3>{title}</h3>
        {note && <span className="hand-note">{note}</span>}
      </div>
      <ul className="bars">
        {rows.map(([key, n], i) => (
          <li key={key}>
            <span className="bar-name">{names[key] ?? (raw ? key : label(String(key)))}</span>
            <span className="bar-track">
              <span className={`bar bar-${TONES[i % TONES.length]}`} style={{ width: `${(n / max) * 100}%` }} />
            </span>
            <span className="bar-value">{n}{total ? <small> · {Math.round((n / total) * 100)}%</small> : null}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function Stats() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    api('/stats').then(setData).catch((e) => setError(e.message));
  }, []);

  const groups = data?.groups ?? [];
  const k = data?.k ?? 5;
  const roleRows = ROLE_ORDER.map((r) => [r, groups.reduce((n, g) => n + (g.roles[r] ?? 0), 0)]).filter(([, n]) => n > 0);

  return (
    <>
      <div className="stats-row">
        <StatCutout tone="yellow" icon="users" value={data ? data.students : '–'} label="students counted" />
        <StatCutout tone="teal" icon="chart" value={data ? groups.length : '–'} label="published groups" />
        <StatCutout tone="pink" icon="shield" value={k} label="minimum group size (k)" />
      </div>
      <div className="grid">
        <main className="grid-main">
          <PaperLabel note="opt-in only">The numbers</PaperLabel>
          {error && <p className="error">{error}</p>}
          {!data && !error && <p className="notice">Brewing…</p>}
          {data && groups.length === 0 && (
            <section className="panel empty-state">
              <Icon name="chart" size={40} />
              <h3>No stats published yet.</h3>
              <p className="hint">They appear once the anonymised file has been loaded (scripts/load-stats.js).</p>
            </section>
          )}
          {groups.length > 0 && (
            <>
              <div className="charts">
                <Bars title="By faculty" note="small faculties → Other" rows={totals(groups, 'faculty')} total={data.students} />
                <Bars title="By role" rows={roleRows} names={ROLE_NAMES} total={data.students} />
                <Bars title="By age" note="ranges, not ages" rows={totals(groups, 'age', ['18-20', '21-23', '24+'])} total={data.students} raw />
                <Bars title="By year of study" rows={totals(groups, 'year', ['Y1-2', 'Y3-4', 'Y5+'])} total={data.students} raw />
                <Bars title="By gender" rows={totals(groups, 'gender')} names={GENDER_NAMES} total={data.students} />
              </div>
              <details className="panel groups">
                <summary><strong>Every published group</strong><span className="hint">{groups.length} rows, each at least {k} students</span></summary>
                <div className="table-scroll">
                  <table className="admin-table">
                    <thead>
                      <tr>
                        <th>Age</th><th>Faculty</th><th>Year</th><th>Gender</th><th>Students</th>
                        {ROLE_ORDER.map((r) => <th key={r}>{ROLE_NAMES[r]}</th>)}
                      </tr>
                    </thead>
                    <tbody>
                      {groups.map((g) => (
                        <tr key={`${g.age}|${g.faculty}|${g.year}|${g.gender}`}>
                          <td>{g.age}</td><td>{label(g.faculty)}</td><td>{g.year}</td><td>{GENDER_NAMES[g.gender] ?? g.gender}</td>
                          <td>{g.students}</td>
                          {ROLE_ORDER.map((r) => <td key={r}>{g.roles[r] ?? 0}</td>)}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            </>
          )}
        </main>
        <aside className="grid-side">
          <Pic name="phrase-campus" className="side-sticker side-sticker-top" />
          <EditorialNote kicker="How we keep it anonymous" title="No row is one person">
            <Checks items={[
              'Only students who opted in are counted.',
              'Ages and years are ranges, never exact.',
              'Small faculties are grouped as Other.',
              `Every group has at least ${k} students (k-anonymity).`,
              'No names, emails or handles ever reach this page.',
            ]} />
          </EditorialNote>
        </aside>
      </div>
    </>
  );
}
