// The shared building blocks of the "campus zine" look: torn paper, stickers, marker scribbles,
// handwritten notes and the collage around the page. Pure decoration: torn paper is a picture used
// as a CSS border-image, so all text stays real HTML; every decoration is hidden from screen readers.

// ---------- icons (24x24 line icons, drawn here so no icon library or font is needed) ----------

const PATHS = {
  sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></>,
  moon: <path d="M20.5 14.5A8.5 8.5 0 1 1 9.5 3.5a7 7 0 0 0 11 11z" />,
  flag: <><path d="M5 21V4" /><path d="M5 4h11l-2 4 2 4H5" /></>,
  copy: <><rect x="9" y="9" width="11" height="11" rx="2" /><path d="M5 15V6a2 2 0 0 1 2-2h8" /></>,
  lock: <><rect x="5" y="11" width="14" height="10" rx="2" /><path d="M8 11V8a4 4 0 0 1 8 0v3" /></>,
  key: <><circle cx="8" cy="15" r="4" /><path d="M11 12l9-9M16 7l3 3M14 9l2 2" /></>,
  chart: <path d="M5 20V12M12 20V6M19 20v-9" />,
  door: <><path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4" /><path d="M10 16l4-4-4-4M14 12H4" /></>,
  megaphone: <><path d="M3 10v4h3l8 5V5L6 10H3z" /><path d="M17 9a4 4 0 0 1 0 6M6 14l1 5h3l-1-4" /></>,
  mask: <><path d="M2 9.5C2 7.5 4.5 6 7.5 6c2.6 0 3.4 1.5 4.5 1.5S13.9 6 16.5 6C19.5 6 22 7.5 22 9.5c0 3-2 6-5 6-2.6 0-3.6-2.5-5-2.5s-2.4 2.5-5 2.5c-3 0-5-3-5-6z" /><circle cx="7.5" cy="10.5" r="1.6" /><circle cx="16.5" cy="10.5" r="1.6" /></>,
  shield: <><path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6l8-3z" /><path d="M9 12l2 2 4-4" /></>,
  bolt: <path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z" />,
  clipboard: <><rect x="5" y="4" width="14" height="17" rx="2" /><path d="M9 4V3h6v1M9 11h6M9 15h6" /></>,
  bulb: <><path d="M9 18h6M10 21h4" /><path d="M12 3a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2V16h5v-.1c0-.8.4-1.5 1-2A6 6 0 0 0 12 3z" /></>,
  palette: <><path d="M12 3a9 9 0 1 0 0 18c1.1 0 1.6-.9 1.2-1.8-.5-1-.1-2.2 1.2-2.2H17a4 4 0 0 0 4-4c0-5.5-4-10-9-10z" /><circle cx="7.5" cy="11" r="1" /><circle cx="10" cy="7" r="1" /><circle cx="15" cy="7.5" r="1" /></>,
  check: <path d="M5 12.5l4.5 4.5L19 7" />,
  arrow: <path d="M5 12h14M13 6l6 6-6 6" />,
  inbox: <><path d="M3 13l3-8h12l3 8v6H3v-6z" /><path d="M3 13h5l1 3h6l1-3h5" /></>,
  users: <><circle cx="9" cy="8" r="3.5" /><path d="M2.5 20c.6-3.6 3.3-5.5 6.5-5.5s5.9 1.9 6.5 5.5" /><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 14.5c2 .6 3.3 2.4 3.6 5.5" /></>,
};

export function Icon({ name, size = 20 }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {PATHS[name]}
    </svg>
  );
}

// ---------- pictures and stickers ----------

// A decorative picture from /art (served by this site). Always alt="" and hidden from screen readers.
export function Pic({ name, className = '', width, eager = false }) {
  return (
    <img className={`pic ${className}`} src={`/art/${name}.webp`} alt="" aria-hidden="true" width={width}
      loading={eager ? 'eager' : 'lazy'} decoding="async" draggable="false" />
  );
}

// Sticker pictures we have (from the asset board); anything else is a drawing on a torn paper square.
const PICS = { megaphone: 'icon-megaphone', mask: 'icon-mask', cup: 'icon-cup', eye: 'icon-eye', pin: 'icon-pin' };

export function Sticker({ icon, tone = 'yellow', size = 'md' }) {
  if (PICS[icon]) return <span className={`sticker-pic sticker-${size}`} aria-hidden="true"><Pic name={PICS[icon]} eager /></span>;
  return (
    <span className={`sticker paper-${tone} sticker-${size}`} aria-hidden="true">
      <Art name={icon} size={size === 'lg' ? 40 : 32} />
    </span>
  );
}

// Marker scribbles: an underline, a double stroke, a circle.
export function Scribble({ kind = 'under', className = '' }) {
  const p = { className: `scribble scribble-${kind} ${className}`, 'aria-hidden': 'true', focusable: 'false', fill: 'none', stroke: 'currentColor', strokeLinecap: 'round', strokeLinejoin: 'round' };
  if (kind === 'double') {
    return (
      <svg viewBox="0 0 200 26" {...p}>
        <path d="M4 10c30-6 60-7 96-5s62 0 96-6" strokeWidth="5" />
        <path d="M40 21c26-5 52-6 80-4s38 0 56-4" strokeWidth="4" />
      </svg>
    );
  }
  if (kind === 'circle') {
    return <svg viewBox="0 0 200 70" {...p}><path d="M30 12C70 2 160 4 186 24c18 16-10 36-70 40C50 68 8 58 10 38 12 20 50 10 110 8" strokeWidth="3.5" /></svg>;
  }
  return <svg viewBox="0 0 120 14" {...p}><path d="M3 9c18-6 36-6 56-3s38 2 58-4" strokeWidth="4" /></svg>;
}
export const Squiggle = Scribble;

// A section label printed on a torn strip of paper (The Feed, My cups...).
export function PaperLabel({ tone = 'cream', children, note }) {
  return (
    <div className="label-row">
      <h2 className={`paper-label paper-${tone}`}>{children}</h2>
      {note && <span className="hand-note">{note}</span>}
    </div>
  );
}

// A card title: sticker + italic headline + marker stroke, with an optional tape label and line.
export function CardTitle({ icon, tone, children, tape, sub }) {
  return (
    <div className="card-title">
      {icon && <Sticker icon={icon} tone={tone} />}
      <div className="card-title-text">
        <h2>{children}<Scribble className="title-scribble" /></h2>
        {sub && <p className="card-sub">{sub}</p>}
      </div>
      {tape && <span className="tape-label paper-yellow">{tape}</span>}
    </div>
  );
}

// A number printed on a coloured paper cut-out, sitting inside a dark card.
export function StatCutout({ tone = 'yellow', icon, value, label }) {
  return (
    <div className="stat-card">
      <div className={`cutout paper-${tone}`}>
        {icon && <Sticker icon={icon} size="lg" />}
        <span className="cutout-text">
          <span className="cutout-num">{value}</span>
          <span className="cutout-label">{label}</span>
        </span>
      </div>
    </div>
  );
}

// A note pinned to the page: torn cream paper with tape, a handwritten kicker and a title.
export function EditorialNote({ kicker, title, tone = 'cream', children }) {
  return (
    <section className={`note note-${tone}`}>
      <Pic name="tape-beige" className="note-tape" eager />
      {kicker && <p className="note-kicker">{kicker}</p>}
      <h2 className="note-title">{title}<Scribble kind="double" className="note-scribble" /></h2>
      {children}
    </section>
  );
}

// A checklist (community rules, posting tips, privacy promises).
export function Checks({ items }) {
  return (
    <ul className="checks">
      {items.map((item) => <li key={item}><Icon name="check" size={18} />{item}</li>)}
    </ul>
  );
}

// ---------- page headline ----------

// lines: [{ text, tone: 'head' | 'accent' }], sub: a line under it, subStrip: put that line on paper.
export function Hero({ lines, sub, subStrip = false, notes }) {
  return (
    <header className="hero">
      <div className="hero-head">
        <Doodle kind="crown" className="hero-crown" />
        <h1 className="headline">
          {lines.map((line, i) => (
            <span key={line.text} className={`strip strip-${line.tone} strip-${i % 2 ? 'b' : 'a'}`}>{line.text}</span>
          ))}
          {sub && subStrip && <span className="strip strip-sub">{sub}</span>}
        </h1>
        <Doodle kind="burst" className="hero-burst" />
        <Scribble kind="double" className="hero-scribble" />
      </div>
      {sub && !subStrip && <p className="hero-sub">{sub}</p>}
      {notes && (
        <p className="hero-notes" aria-hidden="true">
          {notes.map((n) => <span key={n}>{n}</span>)}
          <Doodle kind="arrow" className="hero-arrow" />
        </p>
      )}
    </header>
  );
}

// ---------- doodles ----------

export function Doodle({ kind, className = '' }) {
  const common = { className: `doodle doodle-${kind} ${className}`, 'aria-hidden': 'true', focusable: 'false', fill: 'none', stroke: 'currentColor', strokeLinecap: 'round', strokeLinejoin: 'round' };
  switch (kind) {
    case 'crown':
      return <svg viewBox="0 0 64 44" strokeWidth="3.5" {...common}><path d="M6 36L4 10l15 13L32 4l13 19 15-13-2 26z" /></svg>;
    case 'burst':
      return <svg viewBox="0 0 60 60" strokeWidth="5" {...common}><path d="M10 44l16-12M16 56l20-6M6 28l18-4" /></svg>;
    case 'arrow':
      return <svg viewBox="0 0 70 50" strokeWidth="3" {...common}><path d="M4 46C14 30 28 18 60 8" /><path d="M46 6l15 2-6 13" /></svg>;
    case 'bolt':
      return <svg viewBox="0 0 40 70" strokeWidth="3" {...common}><path d="M26 3L6 40h14L12 67l22-40H20L26 3z" /></svg>;
    case 'star':
      return <svg viewBox="0 0 40 40" strokeWidth="3" {...common}><path d="M20 3l4.8 11 12 .9-9.2 7.8 3 11.7L20 28l-10.6 6.4 3-11.7L3.2 14.9l12-.9z" /></svg>;
    case 'lines':
      return <svg viewBox="0 0 50 40" strokeWidth="4" {...common}><path d="M8 34L4 12M22 32l2-26M34 34L46 14" /></svg>;
    case 'curl':
      return <svg viewBox="0 0 80 40" strokeWidth="3" {...common}><path d="M4 30c10 6 22 6 30-2s4-18-4-14 0 18 14 18c10 0 20-6 30-14" /><path d="M66 12l9 5-8 7" /></svg>;
    case 'heart':
      return <svg viewBox="0 0 40 36" strokeWidth="3" {...common}><path d="M20 33C8 24 3 17 4 11c1-6 9-9 16-1 7-8 15-5 16 1 1 6-4 13-16 22z" /></svg>;
    case 'sparkle':
      return <svg viewBox="0 0 40 40" strokeWidth="3" {...common}><path d="M20 4c1 9 4 13 16 16-12 3-15 7-16 16-1-9-4-13-16-16 12-3 15-7 16-16z" /></svg>;
    default:
      return null;
  }
}

// ---------- the collage around the page ----------

// Layered behind the content on wide screens: newspaper scraps, the campus building, paper bits,
// tape, halftone dots, trees, doodles and handwritten words. Phones get only the paper texture.
export function Decor({ notes }) {
  return (
    <div className="decor" aria-hidden="true">
      <span className="halftone halftone-tl" />
      <span className="halftone halftone-br" />
      <span className="trees trees-bl" />
      <span className="trees trees-tr" />
      <Pic name="scrap-crumple" className="bit bit-crumple" />
      <Pic name="news-coffee" className="news news-tl" />
      <Pic name="tape-stripes" className="bit tape-tl" />
      <Pic name="scrap-grid" className="bit bit-grid" />
      <Pic name="news-couple" className="news news-bl" />
      <Pic name="scrap-times" className="bit bit-times" />
      <Pic name="campus" className="campus-top" eager />
      <Pic name="news-study" className="news news-r" />
      <Pic name="tape-pink" className="bit tape-r" />
      <Pic name="phrase-campus" className="bit phrase-right" />
      <Doodle kind="bolt" className="decor-bolt" />
      <Doodle kind="star" className="decor-star" />
      <Doodle kind="heart" className="decor-heart" />
      <Doodle kind="sparkle" className="decor-sparkle" />
      {notes && (
        <p className="side-notes">
          {notes.map((n) => <span key={n}>{n}</span>)}
          <Scribble kind="double" className="side-scribble" />
        </p>
      )}
    </div>
  );
}

// ---------- illustrated sticker art (filled, outlined, like the mockups) ----------
// Drawn on a 48x48 grid with a dark outline. Colours are fixed so they read the same in both themes
// (they always sit on a coloured paper sticker).

const O = '#1c1512'; // outline
const ART = {
  megaphone: <>
    <path d="M7 19h7l16-9v26l-16-8H7z" fill="#f0703f" />
    <path d="M30 10c4 2 6 7.5 6 13s-2 11-6 13z" fill="#efe4d2" />
    <path d="M10 28l3 11h6l-3-11" fill="#efe4d2" />
    <path d="M7 19h7l16-9v26l-16-8H7zM30 10c4 2 6 7.5 6 13s-2 11-6 13M10 28l3 11h6l-3-11M14 19v9" fill="none" />
    <path d="M40 15l4-3M41 23h5M40 31l4 3" fill="none" />
  </>,
  mask: <>
    <path d="M4 20c0-4 4-7 10-7 5 0 7 3 10 3s5-3 10-3c6 0 10 3 10 7 0 6-4 12-10 12-5 0-7-5-10-5s-5 5-10 5C8 32 4 26 4 20z" fill={O} />
    <ellipse cx="14" cy="21" rx="4" ry="3" fill="#efe4d2" stroke="none" /><ellipse cx="34" cy="21" rx="4" ry="3" fill="#efe4d2" stroke="none" />
  </>,
  chart: <>
    <rect x="7" y="26" width="8" height="15" rx="1.5" fill="#f0703f" />
    <rect x="20" y="16" width="8" height="25" rx="1.5" fill="#efe4d2" />
    <rect x="33" y="7" width="8" height="34" rx="1.5" fill={O} />
  </>,
  lock: <>
    <path d="M15 21v-6a9 9 0 0 1 18 0v6" fill="none" strokeWidth="4" />
    <rect x="9" y="21" width="30" height="21" rx="4" fill={O} />
    <circle cx="24" cy="30" r="3" fill="#efe4d2" stroke="none" /><path d="M24 32v4" stroke="#efe4d2" strokeWidth="3" />
  </>,
  shield: <>
    <path d="M24 5l16 6v11c0 10-7 17-16 21C15 39 8 32 8 22V11z" fill={O} />
    <path d="M17 24l5 5 9-10" fill="none" stroke="#6cc5b0" strokeWidth="4" />
  </>,
  bolt: <path d="M27 3L9 27h12l-4 18 22-27H26z" fill="#f5c451" />,
  key: <>
    <circle cx="16" cy="30" r="10" fill="#f5c451" /><circle cx="16" cy="30" r="3.5" fill="#f0703f" />
    <path d="M23 23l17-17M33 13l5 5M28 18l4 4" fill="none" strokeWidth="4" />
  </>,
  palette: <>
    <path d="M24 5C13 5 5 13 5 23s8 19 19 19c2.5 0 3.5-2 2.5-4-1-2.3.2-4.5 3-4.5H35c5 0 8-3.5 8-8C43 13 34.5 5 24 5z" fill="#efe4d2" />
    <circle cx="14" cy="22" r="3.2" fill="#f0703f" /><circle cx="19" cy="13" r="3.2" fill="#f5c451" />
    <circle cx="29" cy="12" r="3.2" fill="#5aa2f2" /><circle cx="36" cy="20" r="3.2" fill="#f2a0c8" />
  </>,
  clipboard: <>
    <rect x="9" y="8" width="30" height="36" rx="3" fill="#efe4d2" />
    <rect x="17" y="4" width="14" height="8" rx="2" fill={O} />
    <path d="M15 21l2 2 4-4M15 31l2 2 4-4M25 21h9M25 31h9" fill="none" />
  </>,
  bulb: <>
    <path d="M24 4a13 13 0 0 0-8 23c1.6 1.4 2 2.6 2 4.5V33h12v-1.5c0-1.9.4-3.1 2-4.5A13 13 0 0 0 24 4z" fill="#f5c451" />
    <rect x="18" y="33" width="12" height="9" rx="2" fill="#efe4d2" />
    <path d="M18 37.5h12M21 15c1-2 3-3 5-3" fill="none" />
  </>,
  inbox: <>
    <path d="M5 26l6-17h26l6 17v13H5z" fill="#efe4d2" />
    <path d="M5 26h11l2 5h12l2-5h11v13H5z" fill="#f0703f" />
  </>,
  users: <>
    <circle cx="31" cy="15" r="6" fill="#efe4d2" /><path d="M21 38c0-7 4-12 10-12s10 5 10 12z" fill="#efe4d2" />
    <circle cx="18" cy="17" r="7" fill="#f0703f" /><path d="M5 41c0-8 5-13 13-13s13 5 13 13z" fill="#f0703f" />
  </>,
  cup: <>
    <path d="M8 18h26v12a11 11 0 0 1-11 11h-4A11 11 0 0 1 8 30z" fill="#efe4d2" />
    <path d="M34 21h3a5 5 0 0 1 0 10h-4" fill="none" strokeWidth="3.5" />
    <path d="M15 7c-2 3 2 4 0 7M22 5c-2 3 2 4 0 8M29 7c-2 3 2 4 0 7" fill="none" />
  </>,
  eyeoff: <>
    <path d="M3 24s8-12 21-12 21 12 21 12-8 12-21 12S3 24 3 24z" fill="#efe4d2" />
    <circle cx="24" cy="24" r="6" fill={O} />
    <path d="M8 40L40 8" fill="none" strokeWidth="4" stroke="#f0703f" />
  </>,
  flame: <path d="M24 4c2 8 12 12 12 24a12 12 0 0 1-24 0c0-6 3-9 5-12 1 4 3 5 4 5 0-6 1-11 3-17z" fill="#f0703f" />,
};

export function Art({ name, size = 34 }) {
  return (
    <svg className="art" width={size} height={size} viewBox="0 0 48 48" stroke={O} strokeWidth="2.5"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {ART[name] ?? ART.cup}
    </svg>
  );
}
