export function CupMark() {
  return <svg viewBox="0 0 48 48" width="42" height="42" aria-hidden="true">
    <rect width="48" height="48" rx="13" fill="#a64123"/>
    <g fill="none" stroke="#fff1d8" strokeWidth="2.4" strokeLinecap="round">
      <path d="M10 21h23l-2 8q-2 7-10 7t-10-8z" fill="#fff1d8"/>
      <path d="M34 22q10-1 5 6l-6 2M10 38h23M17 16q-4-3 0-7m7 8q-4-4 1-9"/>
    </g>
  </svg>;
}

export function CampusBackdrop() {
  return <div className="campus-backdrop" aria-hidden="true">
    <svg className="campus-sketch" viewBox="0 0 1400 800" preserveAspectRatio="none">
      <defs>
        <pattern id="masonry" width="38" height="20" patternUnits="userSpaceOnUse"><path d="M0 0h38M0 10h38M9 0v10m19 0v10" fill="none" stroke="currentColor" opacity=".35"/></pattern>
        <g id="arch"><path d="M0 0v-26a9 13 0 0118 0V0zM9-38V0m-9-23h18"/></g>
        <g id="hall" fill="url(#masonry)" stroke="currentColor" strokeWidth="2">
          <path d="M0 420h205v180H0zM-9 420l40-44h143l40 44zM58 375v-99h66v99zM51 276l39-47 42 47zM90 230v-22"/>
          <circle cx="91" cy="304" r="15"/><path d="M91 293v11l8 5"/>
          {[16,52,88,124,160].map(x=><use key={x} href="#arch" x={x} y="480"/>)}
          <path d="M-5 498h215M-5 503h215"/>
        </g>
        <path id="maple" d="m0 0-16-8 5-3-10-11 12 3 1-8 7 10 4-18 5 16 7-6-1 12 11-4-8 11 4 2-19 5-4 9z"/>
      </defs>
      <use href="#hall" x="-40" y="210"/><use href="#hall" transform="translate(1410 126) scale(-1.05 1.15)"/>
      <g fill="var(--rust)"><use href="#maple" transform="translate(64 155) rotate(-25)"/><use href="#maple" transform="translate(1352 398) rotate(30)"/></g>
      <g fill="var(--ochre)"><use href="#maple" transform="translate(113 410) rotate(28) scale(.7)"/><use href="#maple" transform="translate(1292 126) rotate(80)"/></g>
      <g stroke="currentColor" strokeWidth="3" fill="none" strokeLinejoin="round"><path d="m40 313 12-19-2 14 10-3-17 24 4-18zM1330 527q-18-24-9-28 7-3 12 8 10-12 15-5 3 7-18 25z"/></g>
      <g transform="translate(30 683) rotate(-10)" stroke="currentColor" fill="var(--latte)"><rect width="95" height="70"/><path d="M9 17h75m-75 6h73M9 31h28v26H9zm34 1h39m-39 8h39m-39 9h39m-39 8h30"/></g>
    </svg>
  </div>;
}

function TeaIllustration() {
  return <svg className="hero-art" viewBox="0 0 280 185" aria-hidden="true">
    <defs><pattern id="screen-dots" width="6" height="6" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.3" fill="#9d653d"/></pattern></defs>
    <ellipse cx="150" cy="114" rx="99" ry="57" fill="url(#screen-dots)" transform="rotate(-12 150 114)"/>
    <g stroke="#392820" strokeWidth="3" strokeLinejoin="round" transform="rotate(10 152 99)">
      <path d="m104 51 12 107q30 14 64-2l10-104" fill="#ffedc8"/>
      <path d="m109 79 4 53q34 13 70-2l5-53q-39 13-79 2z" fill="#c35d36"/>
      <path d="m99 47 4-11q42-12 88 0l4 12 4 3-1 8q-52 13-100-1l-2-9z" fill="#503932"/>
      <path d="M106 45q41 9 83-1" fill="none" stroke="#ddbc8b"/>
      <ellipse cx="149" cy="105" rx="19" ry="20" fill="#fce6ba"/>
      <path d="M138 104h17q-1 12-9 11t-8-11zm17 2q9-3 4 4l-5 1m-13-11q-4-4 0-7m7 7q-3-3 1-7" fill="none" strokeWidth="2.2"/>
    </g>
    <g fill="none" stroke="var(--graffiti)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round">
      <path d="M67 126q-37 17-42 0-3-12 12-13 13 0 10 15-3 19-29 16m1-6-4 7 9 4M207 54l12-10m-12 1 4-10m4 24 12-3"/>
      <path d="m65 59 4-12 4 12 12 4-12 3-4 12-4-12-12-3z"/>
    </g>
    <path d="m211 133-13-8 7-1-6-11 11 6 4-17 5 13 8-5-3 12 12-1-12 11-10 1-9 10z" fill="var(--rust)"/>
  </svg>;
}

export function Hero({ account = false }) {
  return <section className="tea-hero">
    <div><h2>{account ? 'Your identity,' : 'Everyone’s talking.'}<br/><em>{account ? 'minus your name.' : 'Nobody’s named.'}</em></h2>
    <p>{account ? 'Manage your handle, privacy and sign-in preferences.' : 'Campus stories, confessions and rumours, one cup at a time.'}</p></div>
    <TeaIllustration/>
  </section>;
}

export function Rules() {
  return <aside className="panel rules">
    <div className="card-heading"><h2 className="section-title">Community rules</h2><span className="badge">Campus only</span></div>
    <ul>{['Keep it campus-related', 'No doxxing or personal info about anyone', 'Be respectful: snarky is fine, harmful isn’t', 'Report anything that crosses the line'].map(rule=><li key={rule}>{rule}</li>)}</ul>
  </aside>;
}
