import { useCallback, useEffect, useState } from 'react';
import { api } from './api.js';
import { CampusBackdrop, CupMark, Hero, Rules } from './Campus.jsx';
import SignIn from './views/SignIn.jsx';
import AboutYou from './views/AboutYou.jsx';
import Settings from './views/Settings.jsx';
import Feed from './views/Feed.jsx';
import Compose, { MyCups } from './views/Compose.jsx';
import Queue from './views/Queue.jsx';
import Admin from './views/Admin.jsx';
import Stats from './views/Stats.jsx';
import { MfaCode, MfaEnrol } from './views/Mfa.jsx';

// Who is signed in: undefined while loading, null when signed out, else the /api/me answer.
// The role in it only decides which screens to SHOW; the API checks every action itself.
function useMe() {
  const [me, setMe] = useState(undefined);
  const reload = useCallback(() => {
    api('/me')
      .then(setMe)
      .catch(() => setMe(null));
  }, []);
  useEffect(reload, [reload]);
  return [me, reload];
}

export default function App() {
  const [theme, setTheme] = useState(() => {
    try {
      const saved = localStorage.getItem('tea-theme');
      if (saved === 'dark' || saved === 'light') return saved;
    } catch { /* Storage can be disabled. */ }
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('tea-theme', theme); } catch { /* Keep the in-memory preference. */ }
  }, [theme]);
  const [me, reloadMe] = useMe();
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

  // MFA (WP 3.1): Verifier, Moderator and Admin are asked to set it up until they do.
  const mfaSetupNeeded = me && !me.needsProfile && !me.mfaPending && me.mfaRequired && !me.mfaEnabled;

  return (
    <div className="page">
      <CampusBackdrop />
      <header className="masthead">
        <div className="brand">
          <CupMark />
          <div>
            <h1>Spill The Tea</h1>
            <p className="tagline">The Campus Tea Corner</p>
          </div>
        </div>
        {me && !me.needsProfile && !me.mfaPending && (
          <nav className="tabs" aria-label="Main navigation">
            {tabs.map(([id, label]) => (
              <button key={id} aria-current={view === id ? "page" : undefined} className={view === id ? 'tab active' : 'tab'} onClick={() => setView(id)}>{label}</button>
            ))}
          </nav>
        )}
        <button className="theme-switch" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}>
          <span aria-hidden="true">{theme === 'dark' ? '☾' : '☀'}</span> {theme === 'dark' ? 'Dark' : 'Light'}
        </button>
      </header>

      {me?.needsProfile ? (
        <AboutYou onDone={reloadMe} />
      ) : me?.mfaPending ? (
        <MfaCode onDone={reloadMe} onLogout={logout} />
      ) : view === 'account' && me ? (
        <main><Hero account /><Settings me={me} onChanged={reloadMe} onLogout={logout} theme={theme} setTheme={setTheme} /></main>
      ) : view === 'write' && can('cups:create') ? (
        <main className="feed"><MyCups /></main>
      ) : view === 'queue' && can('queue:read') ? (
        <main className="feed"><Queue /></main>
      ) : view === 'stats' && can('stats:read') ? (
        <main className="feed"><Stats /></main>
      ) : view === 'admin' && (can('users:manage') || can('audit:read') || can('data:inspect')) ? (
        <main className="feed"><Admin can={can} me={me} /></main>
      ) : (
        <main className="feed">
          <Hero />
          {mfaSetupNeeded && <MfaEnrol required onDone={reloadMe} />}
          <div className="board-grid">
            {me === null && <SignIn onSignedIn={reloadMe} failed={signInFailed} />}
            {can('cups:create') && <Compose handle={me.handle} onPosted={loadPosts} />}
            <Rules />
          </div>
          <Feed posts={posts} error={error} can={can} onChange={loadPosts} />
        </main>
      )}

      <footer className="foot">
        BUE · Data Privacy 26CSCN26H · a privacy-hardened mini-application
      </footer>
    </div>
  );
}
