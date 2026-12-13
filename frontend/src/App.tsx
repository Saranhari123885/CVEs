import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  CheckCircle2,
  Database,
  Eye,
  EyeOff,
  History,
  KeyRound,
  LayoutDashboard,
  Lock,
  Menu,
  Moon,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import {
  apiFetch,
  clearAuth,
  getSavedUser,
  hasPermission,
  setCurrentUser,
  setSessionExpiredHandler,
  tryRefreshSession,
} from './api/client';
import { AlertsWorkflowPage } from './pages/AlertsWorkflowPage';
import { FindingsPage } from './pages/FindingsPage';
import { InventoryPage } from './pages/InventoryPage';
import { NotificationsPage } from './pages/NotificationsPage';
import { OperationsPage } from './pages/OperationsPage';
import { OverviewPage } from './pages/OverviewPage';
import { RolesPage } from './pages/RolesPage';
import { SystemHealthPage } from './pages/SystemHealthPage';
import { UsersPage } from './pages/UsersPage';
import { AuthUser, NavSection, OverviewData } from './types';

const NAV_ITEMS: { id: NavSection; label: string; icon: React.ReactNode; requiredPermission: string }[] = [
  { id: 'overview', label: '1. Overview', icon: <LayoutDashboard size={16} />, requiredPermission: 'dashboard.view' },
  { id: 'inventory', label: '2. Technology Inventory', icon: <Database size={16} />, requiredPermission: 'inventory.view' },
  { id: 'cves', label: '3. CVE Intelligence', icon: <Radar size={16} />, requiredPermission: 'cve.view' },
  { id: 'findings', label: '4. Vulnerability Findings', icon: <ShieldAlert size={16} />, requiredPermission: 'findings.view' },
  { id: 'alerts', label: '5. Alert Management', icon: <CheckCircle2 size={16} />, requiredPermission: 'findings.view' },
  { id: 'notifications', label: '6. Notifications', icon: <Bell size={16} />, requiredPermission: 'notifications.view' },
  { id: 'users', label: '7. User Management', icon: <Users size={16} />, requiredPermission: 'users.view' },
  { id: 'roles', label: '8. Role & Permissions', icon: <ShieldCheck size={16} />, requiredPermission: 'roles.view' },
  { id: 'audit', label: '9. Audit Logs', icon: <History size={16} />, requiredPermission: 'audit.view' },
  { id: 'health', label: '10. System Health', icon: <Activity size={16} />, requiredPermission: 'system_health.view' },
  { id: 'settings', label: '11. Settings', icon: <Settings size={16} />, requiredPermission: 'system_config.manage' },
];

type AuthViewMode = 'login' | 'forgot' | 'token_setup';

export function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);

  const [section, setSection] = useState<NavSection>(() => {
    const params = new URLSearchParams(window.location.search);
    const s = params.get('section') as NavSection | null;
    return s && NAV_ITEMS.some((i) => i.id === s) ? s : 'overview';
  });
  const [deepLinkAlertUid] = useState<string | null>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('alert');
  });

  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    return (localStorage.getItem('cvewatch_theme') as 'dark' | 'light') || 'dark';
  });
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [desktopSidebarOpen, setDesktopSidebarOpen] = useState(true);

  const closeSidebar = () => {
    if (window.innerWidth <= 960) {
      setSidebarOpen(false);
    } else {
      setDesktopSidebarOpen(false);
    }
  };

  const toggleSidebar = () => {
    if (window.innerWidth <= 960) {
      setSidebarOpen((prev) => !prev);
    } else {
      setDesktopSidebarOpen((prev) => !prev);
    }
  };

  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [sseConnected, setSseConnected] = useState(false);
  const [liveCount, setLiveCount] = useState(0);
  const [liveBanner, setLiveBanner] = useState<string>('');
  const [refreshTick, setRefreshTick] = useState(0);

  // Login / Forgot / Setup state
  const [authMode, setAuthMode] = useState<AuthViewMode>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('setup_token') || params.get('reset_token') ? 'token_setup' : 'login';
  });
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [authSubmitting, setAuthSubmitting] = useState(false);
  const [loginErr, setLoginErr] = useState('');
  const [authInfoMsg, setAuthInfoMsg] = useState('');

  // Forgot Password & Setup Token state
  const [forgotIdentifier, setForgotIdentifier] = useState('');
  const [tokenInput, setTokenInput] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('setup_token') || params.get('reset_token') || '';
  });
  const [newTokenPassword, setNewTokenPassword] = useState('');
  const [confirmTokenPassword, setConfirmTokenPassword] = useState('');

  // Forced first-login / user Change Password state
  const [currentPwdInput, setCurrentPwdInput] = useState('');
  const [newPwdInput, setNewPwdInput] = useState('');
  const [confirmPwdInput, setConfirmPwdInput] = useState('');
  const [changePwdModalOpen, setChangePwdModalOpen] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('cvewatch_theme', theme);
  }, [theme]);

  const syncUserSession = (u: AuthUser | null) => {
    setCurrentUser(u);
    setUser(u);
  };

  // Check active HttpOnly cookie session on initial load
  useEffect(() => {
    setSessionExpiredHandler(() => {
      syncUserSession(null);
      setOverview(null);
    });

    apiFetch<AuthUser>('/auth/me')
      .then((me) => {
        syncUserSession(me);
      })
      .catch(() => {
        clearAuth();
        syncUserSession(null);
      })
      .finally(() => {
        setAuthChecked(true);
      });

    return () => setSessionExpiredHandler(null);
  }, []);

  const loadOverview = async () => {
    if (!hasPermission('dashboard.view')) return;
    const data = await apiFetch<OverviewData>('/dashboard/overview');
    setOverview(data);
  };

  useEffect(() => {
    if (!user || user.requires_password_change || !hasPermission('dashboard.view')) return;
    let active = true;
    apiFetch<OverviewData>('/dashboard/overview')
      .then((data) => {
        if (active) setOverview(data);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [user, section, refreshTick]);

  // Real-time Server-Sent Events (SSE) using HttpOnly cookie credentials (never URL tokens)
  const refreshTimerRef = useRef<number | null>(null);
  const sseAttemptRef = useRef<number>(0);

  useEffect(() => {
    if (!user || user.requires_password_change) {
      return;
    }
    let closed = false;
    let es: EventSource | null = null;
    let reconnectTimer: number | null = null;

    const scheduleDebouncedRefresh = () => {
      if (refreshTimerRef.current !== null) return;
      refreshTimerRef.current = window.setTimeout(() => {
        refreshTimerRef.current = null;
        setRefreshTick((t) => t + 1);
      }, 1500);
    };

    const connectSse = () => {
      if (closed) return;
      es = new EventSource('/api/v1/realtime/events', { withCredentials: true });

      es.addEventListener('connected', () => {
        sseAttemptRef.current = 0;
        setSseConnected(true);
      });

      es.addEventListener('alert.created', (ev: MessageEvent) => {
        try {
          const parsed = JSON.parse(ev.data);
          const d = parsed.data || {};
          setLiveCount((c) => c + 1);
          setLiveBanner(`Real-Time Alert: ${d.cve_id} (${d.severity || d.priority_level}) on ${d.technology_name}`);
        } catch {
          // ignore malformed SSE payload
        }
        scheduleDebouncedRefresh();
      });

      es.addEventListener('notification.updated', scheduleDebouncedRefresh);
      es.addEventListener('sync.completed', scheduleDebouncedRefresh);

      es.onerror = () => {
        setSseConnected(false);
        if (es) {
          es.close();
          es = null;
        }
        if (closed) return;
        const attempt = sseAttemptRef.current + 1;
        sseAttemptRef.current = attempt;
        const delayMs = Math.min(30000, 2000 * Math.pow(2, Math.min(attempt - 1, 4)));
        reconnectTimer = window.setTimeout(async () => {
          if (closed || !getSavedUser()) return;
          await tryRefreshSession().catch(() => false);
          if (!closed && getSavedUser()) connectSse();
        }, delayMs);
      };
    };

    connectSse();

    return () => {
      closed = true;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      if (refreshTimerRef.current !== null) {
        window.clearTimeout(refreshTimerRef.current);
        refreshTimerRef.current = null;
      }
      if (es) es.close();
      setSseConnected(false);
    };
  }, [user]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    setAuthInfoMsg('');
    setAuthSubmitting(true);
    try {
      await apiFetch('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ identifier, password }),
      });
      const me = await apiFetch<AuthUser>('/auth/me');
      syncUserSession(me);
      setPassword('');
    } catch (err: any) {
      setLoginErr(err.message || 'Sign in failed.');
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleForgotPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    setAuthInfoMsg('');
    setAuthSubmitting(true);
    try {
      const res = await apiFetch<{ message: string }>('/auth/forgot-password', {
        method: 'POST',
        body: JSON.stringify({ identifier: forgotIdentifier }),
      });
      setAuthInfoMsg(res.message);
    } catch (err: any) {
      setLoginErr(err.message || 'Unable to process request.');
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleTokenSetupOrReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    setAuthInfoMsg('');
    if (newTokenPassword !== confirmTokenPassword) {
      setLoginErr('New password and confirmation do not match.');
      return;
    }
    setAuthSubmitting(true);
    try {
      const res = await apiFetch<{ message: string }>('/auth/reset-password', {
        method: 'POST',
        body: JSON.stringify({ token: tokenInput.trim(), new_password: newTokenPassword }),
      });
      setAuthInfoMsg(res.message || 'Password updated. You can now sign in.');
      setNewTokenPassword('');
      setConfirmTokenPassword('');
      setTokenInput('');
      setAuthMode('login');
    } catch (err: any) {
      setLoginErr(err.message || 'Invalid or expired setup/reset token.');
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    setAuthInfoMsg('');
    if (newPwdInput !== confirmPwdInput) {
      setLoginErr('New password and confirmation do not match.');
      return;
    }
    setAuthSubmitting(true);
    try {
      await apiFetch('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: currentPwdInput, new_password: newPwdInput }),
      });
      const me = await apiFetch<AuthUser>('/auth/me');
      syncUserSession(me);
      setCurrentPwdInput('');
      setNewPwdInput('');
      setConfirmPwdInput('');
      setChangePwdModalOpen(false);
      setAuthInfoMsg('Password changed successfully.');
    } catch (err: any) {
      setLoginErr(err.message || 'Unable to change password.');
    } finally {
      setAuthSubmitting(false);
    }
  };

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    try {
      await apiFetch('/auth/logout', { method: 'POST' });
    } catch {
      // Clear local memory regardless of backend connectivity/session state
    } finally {
      clearAuth();
      syncUserSession(null);
      setOverview(null);
      setLiveBanner('');
      setLiveCount(0);
      setChangePwdModalOpen(false);
      setLoginErr('');
      setAuthInfoMsg('');
      setLoggingOut(false);
    }
  };

  const handleSyncNow = async () => {
    setSyncing(true);
    try {
      await apiFetch('/monitoring/sync-now', { method: 'POST' });
      await loadOverview();
    } catch (err: any) {
      setLiveBanner(`Manual sync failed: ${err?.message || 'Permission or connectivity error'}`);
    } finally {
      setSyncing(false);
    }
  };

  if (!authChecked) {
    return (
      <div className="login-wrapper">
        <div className="login-box" style={{ textAlign: 'center' }}>
          <Lock size={24} color="#38bdf8" />
          <p style={{ marginTop: 10, color: 'var(--text-secondary)' }}>Verifying secure session...</p>
        </div>
      </div>
    );
  }

  // Unauthenticated view: Login / Forgot Password / Token Setup
  if (!user) {
    return (
      <div className="login-wrapper">
        <div className="login-box">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <Lock size={22} color="#38bdf8" />
              <div>
                <h2>TechStack CVE Watch</h2>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Enterprise Vulnerability Monitoring & RBAC</span>
              </div>
            </div>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              title="Toggle Light/Dark theme"
            >
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>
          </div>

          {loginErr && <div className="banner-warn">{loginErr}</div>}
          {authInfoMsg && (
            <div className="banner-warn" style={{ borderColor: 'rgba(16, 185, 129, 0.4)', background: 'rgba(16, 185, 129, 0.12)', color: '#6ee7b7' }}>
              {authInfoMsg}
            </div>
          )}

          {authMode === 'login' && (
            <form onSubmit={handleLogin}>
              <div className="form-group">
                <label>Official Email, Employee ID, or Username</label>
                <input
                  required
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="name@company.com or EMP-0001"
                  autoComplete="username"
                />
              </div>
              <div className="form-group">
                <label>Password</label>
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    required
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="current-password"
                    style={{ flex: 1 }}
                  />
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => setShowPassword(!showPassword)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    title={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <button className="btn" type="submit" disabled={authSubmitting} style={{ width: '100%', justifyContent: 'center' }}>
                {authSubmitting ? 'Signing In...' : 'Sign In'}
              </button>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 12, fontSize: 12 }}>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ fontSize: 12, padding: '4px 8px' }}
                  onClick={() => { setLoginErr(''); setAuthInfoMsg(''); setAuthMode('forgot'); }}
                >
                  Forgot Password?
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ fontSize: 12, padding: '4px 8px' }}
                  onClick={() => { setLoginErr(''); setAuthInfoMsg(''); setAuthMode('token_setup'); }}
                >
                  Use Setup / Reset Token
                </button>
              </div>
            </form>
          )}

          {authMode === 'forgot' && (
            <form onSubmit={handleForgotPassword}>
              <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 12 }}>
                Enter your Official Email or Employee ID. If email delivery is disabled locally, ask your Security Administrator to generate a single-use password reset token under User Management.
              </p>
              <div className="form-group">
                <label>Official Email or Employee ID</label>
                <input
                  required
                  value={forgotIdentifier}
                  onChange={(e) => setForgotIdentifier(e.target.value)}
                  placeholder="employee@company.com or EMP-1002"
                />
              </div>
              <button className="btn" type="submit" disabled={authSubmitting} style={{ width: '100%', justifyContent: 'center' }}>
                {authSubmitting ? 'Submitting...' : 'Request Reset Instructions'}
              </button>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 12 }}>
                <button type="button" className="btn-secondary" onClick={() => { setLoginErr(''); setAuthMode('login'); }}>
                  Back to Sign In
                </button>
                <button type="button" className="btn-secondary" onClick={() => { setLoginErr(''); setAuthMode('token_setup'); }}>
                  Enter Reset Token
                </button>
              </div>
            </form>
          )}

          {authMode === 'token_setup' && (
            <form onSubmit={handleTokenSetupOrReset}>
              <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 12 }}>
                Enter the single-use Account Setup or Password Reset token issued by your administrator (minimum 12 chars with uppercase, lowercase, digit, and special character).
              </p>
              <div className="form-group">
                <label>One-Time Setup / Reset Token</label>
                <input
                  required
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Paste single-use token"
                />
              </div>
              <div className="form-group">
                <label>New Password</label>
                <div style={{ display: 'flex', gap: 6 }}>
                  <input
                    required
                    type={showPassword ? 'text' : 'password'}
                    value={newTokenPassword}
                    onChange={(e) => setNewTokenPassword(e.target.value)}
                    minLength={12}
                    style={{ flex: 1 }}
                  />
                  <button type="button" aria-label="Toggle password visibility" className="btn-secondary" onClick={() => setShowPassword(!showPassword)}>
                    {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <div className="form-group">
                <label>Confirm New Password</label>
                <input
                  required
                  type={showPassword ? 'text' : 'password'}
                  value={confirmTokenPassword}
                  onChange={(e) => setConfirmTokenPassword(e.target.value)}
                  minLength={12}
                />
              </div>
              <button className="btn" type="submit" disabled={authSubmitting} style={{ width: '100%', justifyContent: 'center' }}>
                {authSubmitting ? 'Setting Password...' : 'Set Password & Continue'}
              </button>
              <button type="button" className="btn-secondary" style={{ width: '100%', justifyContent: 'center', marginTop: 8 }} onClick={() => { setLoginErr(''); setShowPassword(false); setAuthMode('login'); }}>
                Back to Sign In
              </button>
            </form>
          )}
        </div>
      </div>
    );
  }

  // Forced First-Login Password Change Gate (blocks all dashboard access until changed)
  if (user.requires_password_change) {
    return (
      <div className="login-wrapper">
        <form className="login-box" onSubmit={handleChangePassword}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
            <KeyRound size={22} color="#f59e0b" />
            <div>
              <h2>Password Change Required</h2>
              <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Signed in as {user.full_name || user.username} ({user.employee_id || user.role})
              </span>
            </div>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 12 }}>
            Your account requires a password update before you can access the security dashboard. Minimum 12 characters with upper, lower, digit, and special character.
          </p>
          {loginErr && <div className="banner-warn">{loginErr}</div>}
          <div className="form-group">
            <label>Current / Temporary Password</label>
            <input
              required
              type={showPassword ? 'text' : 'password'}
              value={currentPwdInput}
              onChange={(e) => setCurrentPwdInput(e.target.value)}
            />
          </div>
          <div className="form-group">
            <label>New Password</label>
            <div style={{ display: 'flex', gap: 6 }}>
              <input
                required
                type={showPassword ? 'text' : 'password'}
                value={newPwdInput}
                onChange={(e) => setNewPwdInput(e.target.value)}
                minLength={12}
                style={{ flex: 1 }}
              />
              <button type="button" aria-label="Toggle new password visibility" className="btn-secondary" onClick={() => setShowPassword(!showPassword)}>
                {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>
          <div className="form-group">
            <label>Confirm New Password</label>
            <input
              required
              type={showPassword ? 'text' : 'password'}
              value={confirmPwdInput}
              onChange={(e) => setConfirmPwdInput(e.target.value)}
              minLength={12}
            />
          </div>
          <button className="btn" type="submit" disabled={authSubmitting} style={{ width: '100%', justifyContent: 'center' }}>
            {authSubmitting ? 'Updating...' : 'Update Password & Enter Dashboard'}
          </button>
          <button type="button" className="btn-secondary" style={{ width: '100%', justifyContent: 'center', marginTop: 8 }} disabled={loggingOut} onClick={handleLogout}>
            {loggingOut ? 'Signing Out...' : 'Sign Out'}
          </button>
        </form>
      </div>
    );
  }

  const visibleNav = NAV_ITEMS.filter((item) => hasPermission(item.requiredPermission));
  const currentNavItem = NAV_ITEMS.find((n) => n.id === section);
  const canAccessCurrentSection = currentNavItem ? hasPermission(currentNavItem.requiredPermission) : false;

  return (
    <div className="app-shell">
      <div
        className={`sidebar-backdrop ${sidebarOpen ? 'open' : ''}`}
        onClick={() => setSidebarOpen(false)}
      />
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''} ${desktopSidebarOpen ? '' : 'collapsed'}`}>
        <div className="brand">
          <ShieldAlert size={24} color="#38bdf8" />
          <div style={{ flex: 1 }}>
            <h1>TechStack CVE Watch</h1>
            <span>Enterprise SecOps</span>
          </div>
          <button
            type="button"
            className="btn-secondary sidebar-toggle-btn"
            aria-label="Close navigation menu"
            title="Collapse navigation sidebar"
            onClick={closeSidebar}
          >
            <X size={14} />
          </button>
        </div>
        {visibleNav.map((item) => (
          <button
            type="button"
            key={item.id}
            className={`nav-item ${section === item.id ? 'active' : ''}`}
            onClick={() => {
              setSection(item.id);
              setSidebarOpen(false);
              if (item.id === 'alerts') setLiveCount(0);
            }}
          >
            {item.icon}
            <span style={{ flex: 1 }}>{item.label}</span>
            {item.id === 'alerts' && liveCount > 0 && (
              <span className="badge badge-critical">{liveCount}</span>
            )}
          </button>
        ))}
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="controls">
            <button
              type="button"
              className="btn-secondary sidebar-toggle-btn"
              aria-label="Toggle navigation menu"
              aria-expanded={desktopSidebarOpen || sidebarOpen}
              title="Toggle navigation sidebar"
              onClick={toggleSidebar}
            >
              <Menu size={16} />
            </button>
            <div style={{ fontSize: 14, fontWeight: 600 }}>
              {currentNavItem?.label}
            </div>
          </div>
          <div className="controls">
            <span className={`badge ${user && !user.requires_password_change && sseConnected ? 'badge-ok' : 'badge-unknown'}`}>
              {user && !user.requires_password_change && sseConnected ? 'Real-Time SSE Live' : 'Stream Reconnecting'}
            </span>
            {overview && (
              <span className="badge badge-critical">
                P1 Critical: {overview.metrics.critical_alerts}
              </span>
            )}
            <span className="badge badge-info" title={user.email || user.username}>
              {user.full_name || user.username} ({user.role})
            </span>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => { setLoginErr(''); setAuthInfoMsg(''); setChangePwdModalOpen(true); }}
              title="Change Password"
            >
              <KeyRound size={15} />
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              title="Toggle Light / Dark theme"
            >
              {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
            </button>
            <button type="button" className="btn-secondary" disabled={loggingOut} onClick={handleLogout}>
              {loggingOut ? 'Signing Out...' : 'Sign Out'}
            </button>
          </div>
        </header>

        <main className="content">
          {liveBanner && (
            <div className="banner-warn" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span>{liveBanner}</span>
              <div className="controls">
                <button type="button" className="btn-secondary" onClick={() => { setSection('alerts'); setLiveBanner(''); setLiveCount(0); }}>
                  Open Alerts
                </button>
                <button type="button" className="btn-secondary" onClick={() => setLiveBanner('')}>Dismiss</button>
              </div>
            </div>
          )}

          {changePwdModalOpen && (
            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-header">
                <h4 className="panel-title">Change Your Password</h4>
                <button type="button" className="btn-secondary" onClick={() => setChangePwdModalOpen(false)}>Close</button>
              </div>
              {loginErr && <div className="banner-warn">{loginErr}</div>}
              {authInfoMsg && <div className="banner-warn">{authInfoMsg}</div>}
              <form onSubmit={handleChangePassword} style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
                <div className="form-group">
                  <label>Current Password</label>
                  <input required type="password" value={currentPwdInput} onChange={(e) => setCurrentPwdInput(e.target.value)} />
                </div>
                <div className="form-group">
                  <label>New Password (12+ chars)</label>
                  <input required type="password" minLength={12} value={newPwdInput} onChange={(e) => setNewPwdInput(e.target.value)} />
                </div>
                <div className="form-group">
                  <label>Confirm New Password</label>
                  <input required type="password" minLength={12} value={confirmPwdInput} onChange={(e) => setConfirmPwdInput(e.target.value)} />
                </div>
                <div style={{ display: 'flex', alignItems: 'end', paddingBottom: 12 }}>
                  <button className="btn" type="submit" disabled={authSubmitting}>Update Password</button>
                </div>
              </form>
            </div>
          )}

          {!canAccessCurrentSection ? (
            <div className="panel" style={{ borderColor: 'rgba(239, 68, 68, 0.4)' }}>
              <div className="panel-header">
                <h3 className="panel-title">Access Denied (403)</h3>
              </div>
              <p style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
                Your assigned role (<strong>{user.role}</strong>) does not have the required permission (<code>{currentNavItem?.requiredPermission}</code>) to view this module.
              </p>
              <button
                type="button"
                className="btn"
                style={{ marginTop: 10 }}
                onClick={() => setSection(visibleNav[0]?.id || 'overview')}
              >
                Return to Permitted Workspace
              </button>
            </div>
          ) : (
            <>
              {section === 'overview' && (
                <OverviewPage data={overview} onSyncNow={handleSyncNow} syncing={syncing} onNavigate={setSection} />
              )}
              {section === 'inventory' && <InventoryPage />}
              {(section === 'cves' || section === 'findings') && <FindingsPage key={section} mode={section} />}
              {section === 'alerts' && <AlertsWorkflowPage initialAlertUid={deepLinkAlertUid} />}
              {section === 'notifications' && <NotificationsPage />}
              {section === 'users' && <UsersPage />}
              {section === 'roles' && <RolesPage />}
              {section === 'health' && <SystemHealthPage />}
              {(section === 'audit' || section === 'settings') && <OperationsPage key={section} mode={section} />}
            </>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
