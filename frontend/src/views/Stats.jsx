import { useEffect, useState } from 'react';
import { api } from '../api.js';

// Campus stats (WP 4.2). Draws what GET /api/stats sends: generalised groups (age band, faculty,
// year band, gender) of at least k students, and how many of them have each role. The anonymising
// happened before the data reached the app (analytics/k_anonymity.py, scripts/load-stats.js).

const ROLE_NAMES = { sipper: 'Sipper', spiller: 'Spiller', witness: 'Witness', verifier: 'Verifier', moderator: 'Moderator' };
const ROLE_ORDER = Object.keys(ROLE_NAMES);
const label = (text) => text.split(/[- ]/).filter(Boolean).map((w) => w[0].toUpperCase() + w.slice(1)).join(' ');
const GENDER_NAMES = { female: 'Female', male: 'Male', 'prefer-not-to-say': 'Not said' };

export default function Stats() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    api('/stats').then(setData).catch((e) => setError(e.message));
  }, []);

  return (
    <section className="panel">
      <h2 className="section-title">Campus stats</h2>
      <p className="hint">
        Only students who opted in are counted. Ages and years are shown as ranges, small faculties are grouped
        as Other, and every group has at least {data?.k ?? 5} students (k-anonymity), so no row is one person.
      </p>
      {error && <p className="error">{error}</p>}
      {data && data.groups.length === 0 && <p className="notice">No stats published yet.</p>}
      {data && data.groups.length > 0 && (
        <>
          <p className="ok">{data.students} students in {data.groups.length} groups.</p>
          <div className="table-scroll">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>Age</th><th>Faculty</th><th>Year</th><th>Gender</th><th>Students</th>
                  {ROLE_ORDER.map((r) => <th key={r}>{ROLE_NAMES[r]}</th>)}
                </tr>
              </thead>
              <tbody>
                {data.groups.map((g) => (
                  <tr key={`${g.age}|${g.faculty}|${g.year}|${g.gender}`}>
                    <td>{g.age}</td><td>{label(g.faculty)}</td><td>{g.year}</td><td>{GENDER_NAMES[g.gender] ?? g.gender}</td>
                    <td>{g.students}</td>
                    {ROLE_ORDER.map((r) => <td key={r}>{g.roles[r] ?? 0}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
