import { useCallback, useEffect, useState } from 'react';
import { api } from './api.js';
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
    ['stats', 'Campus stats', can('cups:read')],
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
      <header className="masthead">
        <div className="brand">
          <span className="pot" aria-hidden="true">🫖</span>
          <div>
            <h1>Spill The Tea</h1>
            <p className="tagline">Campus tea under a name the app gives you.</p>
          </div>
        </div>
        {me && !me.needsProfile && !me.mfaPending && (
          <nav className="tabs">
            {tabs.map(([id, label]) => (
              <button key={id} className={view === id ? 'tab active' : 'tab'} onClick={() => setView(id)}>{label}</button>
            ))}
          </nav>
        )}
      </header>

      {me?.needsProfile ? (
        <AboutYou onDone={reloadMe} />
      ) : me?.mfaPending ? (
        <MfaCode onDone={reloadMe} onLogout={logout} />
      ) : view === 'account' && me ? (
        <Settings me={me} onChanged={onAccountChange} />
      ) : view === 'write' && can('cups:create') ? (
        <main className="feed"><MyCups /></main>
      ) : view === 'queue' && can('queue:read') ? (
        <main className="feed"><Queue /></main>
      ) : view === 'stats' && can('cups:read') ? (
        <main className="feed"><Stats /></main>
      ) : view === 'admin' && (can('users:manage') || can('audit:read') || can('data:inspect')) ? (
        <main className="feed"><Admin can={can} me={me} /></main>
      ) : (
        <main className="feed">
          {me === null && <SignIn onSignedIn={reloadMe} failed={signInFailed} />}
          {mfaSetupNeeded && <MfaEnrol required onDone={reloadMe} />}
          {can('cups:create') && <Compose handle={me.handle} onPosted={loadPosts} />}
          <Feed posts={posts} error={error} can={can} onChange={loadPosts} />
        </main>
      )}

      <footer className="foot">
        BUE · Data Privacy 26CSCN26H · a privacy-hardened mini-application
      </footer>
    </div>
  );
}
