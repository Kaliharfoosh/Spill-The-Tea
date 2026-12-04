import { useCallback, useEffect, useState } from 'react';
import { api, setStepUpSeconds } from './api.js';
import SignIn from './views/SignIn.jsx';
import AboutYou from './views/AboutYou.jsx';
import Settings from './views/Settings.jsx';
import Feed, { CommunityRules, FeedPulse } from './views/Feed.jsx';
import Compose, { MyCups } from './views/Compose.jsx';
import Queue from './views/Queue.jsx';
import Admin from './views/Admin.jsx';
import Stats from './views/Stats.jsx';
import { MfaCode, MfaEnrol, MfaSetupPrompt } from './views/Mfa.jsx';
import StepUpDialog, { VerifiedChip } from './views/StepUpDialog.jsx';
import { Decor, Hero, Icon, Pic } from './views/Zine.jsx';

// Who is signed in: undefined while loading, null when signed out, else the /api/me answer.
// The role in it only decides which screens to SHOW; the API checks every action itself.
function useMe() {
  const [me, setMe] = useState(undefined);
  const reload = useCallback(() => {
    api('/me')
      .then((data) => {
        setStepUpSeconds(data?.stepUpSecondsLeft ?? 0); // the "Verified" window the server reports
        setMe(data);
      })
      .catch(() => setMe(null));
  }, []);
  useEffect(reload, [reload]);
  return [me, reload];
}

// Light or dark. 'system' follows the device. The choice is kept in this browser only (localStorage):
// a convenience, never sent anywhere. Storage can be blocked, so every access is wrapped.
const THEME_KEY = 'stt-theme';
function readTheme() {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    return saved === 'light' || saved === 'dark' ? saved : 'system';
  } catch {
    return 'system';
  }
}
function useTheme() {
  const [theme, setTheme] = useState(readTheme);
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'system') root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', theme);
    try {
      if (theme === 'system') localStorage.removeItem(THEME_KEY);
      else localStorage.setItem(THEME_KEY, theme);
    } catch {
      // storage blocked: the choice lasts until the page is closed
    }
  }, [theme]);
  // What is showing right now, for the toggle's icon.
  const showing = theme === 'system'
    ? (window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
    : theme;
  return [showing, setTheme];
}

// Staff roles get plain screens (Account included): their pages hold sensitive controls.
const STAFF = ['moderator', 'admin'];

// The headline and side notes of each zine page (Feed, My cups, Campus stats, Account).
const HEROES = {
  feed: {
    lines: [{ text: 'Everyone’s talking.', tone: 'head' }, { text: 'Nobody’s named.', tone: 'accent' }],
    notes: ['Campus', 'tea', 'gossip', 'rants', 'updates', '…'],
  },
  write: {
    lines: [{ text: 'Your receipts.', tone: 'head' }],
    sub: 'All the tea you’ve spilled on campus.',
    subStrip: true,
    notes: ['✓ your spills', '✓ the reactions', '✓ the status'],
  },
  stats: {
    lines: [{ text: 'Campus pulse.', tone: 'head' }],
    sub: 'Who’s on Spill The Tea, in groups big enough that no row is one person.',
    subStrip: true,
    notes: ['Opt-in', 'grouped', 'k-anonymous'],
  },
  account: {
    lines: [{ text: 'Your anonymous', tone: 'head' }, { text: 'identity.', tone: 'accent' }],
    sub: 'Manage your handle, privacy, security and how the app looks.',
    notes: ['Your handle', 'privacy', 'security', 'preferences'],
  },
};
const SIDE_NOTES = ['Student', 'rumors', 'real talk', 'campus tea'];

export default function App() {
  const [me, reloadMe] = useMe();
  const [theme, setTheme] = useTheme();
  const [view, setView] = useState('feed');
  const [posts, setPosts] = useState(null);
  const [error, setError] = useState(null);
  // The Google callback sends failures back as /?signin=failed; show it once, then tidy the address.
  const [signInFailed] = useState(() => new URLSearchParams(window.location.search).get('signin') === 'failed');

  useEffect(() => {
    if (signInFailed) window.history.replaceState(null, '', '/');
  }, [signInFailed]);

  const loadPosts = useCallback(() => {
    api('/posts')
      .then(setPosts)
      .catch((e) => setError(e.message));
  }, []);
  useEffect(() => {
    if (view === 'feed') loadPosts(); // fresh tea every time the feed is opened
  }, [loadPosts, me, view]);

  // For showing or hiding buttons only. The server decides what is really allowed (requirePerm).
  const can = (perm) => Boolean(me?.permissions?.includes(perm));
  const tabs = [
    ['feed', 'Feed', true],
    ['write', 'My cups', can('cups:create')],
    ['queue', 'Reports', can('queue:read')],
    ['stats', 'Campus stats', can('stats:read')],
    ['admin', 'Admin', can('users:manage') || can('audit:read') || can('data:inspect')],
    ['account', 'Account', true],
  ].filter(([, , show]) => show);

  const onAccountChange = () => {
    setView('feed');
    reloadMe();
  };

  const logout = async () => {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    onAccountChange();
  };

  // MFA (WP 3.1): Moderator and Admin are asked to set it up until they do.
  const mfaSetupNeeded = me && !me.needsProfile && !me.mfaPending && me.mfaRequired && !me.mfaEnabled;
  const signedInFully = me && !me.needsProfile && !me.mfaPending && !me.mfaSetupPrompt;

  // Which screen. Moderator and Admin tools, sign-in steps and MFA get a clean layout; the student
  // pages get the zine headline, sidebar and edge decorations.
  let screen;
  let zine = false;
  if (me?.needsProfile) {
    screen = <div className="plain"><AboutYou onDone={reloadMe} /></div>;
  } else if (me?.mfaPending) {
    screen = <div className="plain"><MfaCode onDone={reloadMe} onLogout={logout} /></div>;
  } else if (me?.mfaSetupPrompt) {
    // No MFA yet: set it up or skip for this sign-in (3 skips per account, counted by the server).
    screen = <div className="plain"><MfaSetupPrompt me={me} onDone={reloadMe} onLogout={logout} /></div>;
  } else if (view === 'queue' && can('queue:read')) {
    screen = <main className="plain feed"><Queue /></main>;
  } else if (view === 'admin' && (can('users:manage') || can('audit:read') || can('data:inspect'))) {
    screen = <main className="plain feed"><Admin can={can} me={me} /></main>;
  } else if (view === 'account' && me && STAFF.includes(me.role)) {
    // Moderators and the Admin get a plain Account page: no headline or collage around their controls.
    screen = (
      <main className="plain wide">
        <div className="page-title">
          <Icon name="key" size={30} />
          <h2>Account</h2>
          <p className="hint">Your handle, privacy, sign-in security and how the app looks.</p>
        </div>
        <Settings me={me} onChanged={onAccountChange} theme={theme} setTheme={setTheme} />
      </main>
    );
  } else if (view === 'account' && me) {
    zine = true;
    screen = (
      <>
        <Hero {...HEROES.account} />
        <Settings me={me} onChanged={onAccountChange} theme={theme} setTheme={setTheme} />
      </>
    );
  } else if (view === 'write' && can('cups:create')) {
    zine = true;
    screen = (
      <>
        <Hero {...HEROES.write} />
        <MyCups handle={me.handle} onWrite={() => setView('feed')} />
      </>
    );
  } else if (view === 'stats' && can('stats:read')) {
    zine = true;
    screen = (
      <>
        <Hero {...HEROES.stats} />
        <Stats />
      </>
    );
  } else {
    zine = true;
    screen = (
      <>
        <Hero {...HEROES.feed} />
        {me === null && <SignIn onSignedIn={reloadMe} failed={signInFailed} />}
        <div className="grid">
          <main className="grid-main">
            {mfaSetupNeeded && <MfaEnrol required onDone={reloadMe} />}
            {can('cups:create') && <Compose handle={me.handle} onPosted={loadPosts} />}
            <Feed posts={posts} error={error} can={can} onChange={loadPosts} />
          </main>
          <aside className="grid-side">
            <FeedPulse posts={posts} />
            <CommunityRules />
            <Pic name="phrase-wilder" className="side-sticker" />
          </aside>
        </div>
      </>
    );
  }

  return (
    <div className={zine ? 'page with-decor' : 'page'}>
      {zine && <Decor notes={SIDE_NOTES} />}
      <header className="masthead">
        <div className="brand">
          <Pic name="icon-cup" className="pot" eager />
          <div>
            <h1>Spill The Tea</h1>
            <p className="tagline">Campus gossip, no names attached</p>
          </div>
        </div>
        {signedInFully && (
          <nav className="tabs" aria-label="Sections">
            {tabs.map(([id, label]) => (
              <button key={id} className={view === id ? 'tab active' : 'tab'} aria-current={view === id ? 'page' : undefined}
                onClick={() => setView(id)}>{label}</button>
            ))}
          </nav>
        )}
        <div className="bar-tools">
          {signedInFully && <VerifiedChip />}
          <button className="icon-btn" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}>
            <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
          </button>
        </div>
      </header>

      {screen}
      <StepUpDialog />

      <footer className="foot">
        BUE · Data Privacy 26CSCN26H · a privacy-hardened mini-application
      </footer>
    </div>
  );
}
