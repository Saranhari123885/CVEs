import React, { useCallback, useEffect, useState } from 'react';
import { apiFetch, getSavedUser, hasPermission } from '../api/client';
import { ConfirmDialog, ConfirmDialogState } from '../components/ConfirmDialog';
import { TelegramPage } from './TelegramPage';

type NotifTab = 'telegram' | 'push' | 'policies' | 'outbox' | 'whatsapp';

function urlBase64ToUint8Array(base64String: string): Uint8Array {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const rawData = window.atob(base64);
  const outputArray = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; ++i) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

type PushDiagnosticCategory =
  | 'NOTIFICATION_PERMISSION_DENIED'
  | 'SERVICE_WORKER_UNSUPPORTED'
  | 'SERVICE_WORKER_REGISTRATION_FAILED'
  | 'SERVICE_WORKER_NOT_ACTIVATED'
  | 'PUSH_API_UNSUPPORTED'
  | 'VAPID_PUBLIC_KEY_INVALID'
  | 'PUSH_SERVICE_UNAVAILABLE'
  | 'PUSH_SUBSCRIPTION_FAILED'
  | 'BACKEND_REGISTRATION_FAILED'
  | 'AUTHENTICATION_FAILED'
  | 'CSRF_VALIDATION_FAILED'
  | 'DATABASE_REGISTRATION_FAILED'
  | 'UNKNOWN_REGISTRATION_ERROR';

interface PushDiagnosticReport {
  category: PushDiagnosticCategory;
  browserErrorName: string;
  safeMessage: string;
  stage: string;
  timestamp: string;
  correlationId: string;
  guidance: string[];
}

function makeCorrelationId(): string {
  return `PUSH-${Math.random().toString(36).slice(2, 10).toUpperCase()}`;
}

function waitForActiveServiceWorker(reg: ServiceWorkerRegistration, timeoutMs = 8000): Promise<ServiceWorker> {
  if (reg.active && reg.active.state === 'activated') {
    return Promise.resolve(reg.active);
  }
  const worker = reg.installing || reg.waiting || reg.active;
  if (!worker) {
    return Promise.reject(Object.assign(new Error('No active or installing service worker instance found.'), { name: 'ServiceWorkerNotActivatedError' }));
  }
  if (worker.state === 'activated') {
    return Promise.resolve(worker);
  }
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(() => {
      reject(Object.assign(new Error(`Service worker did not activate within ${timeoutMs}ms (state=${worker.state}).`), { name: 'ServiceWorkerActivationTimeoutError' }));
    }, timeoutMs);
    const onState = () => {
      if (worker.state === 'activated') {
        window.clearTimeout(timer);
        worker.removeEventListener('statechange', onState);
        resolve(worker);
      } else if (worker.state === 'redundant') {
        window.clearTimeout(timer);
        worker.removeEventListener('statechange', onState);
        reject(Object.assign(new Error('Service worker became redundant during activation.'), { name: 'ServiceWorkerRedundantError' }));
      }
    };
    worker.addEventListener('statechange', onState);
  });
}

function classifyPushRegistrationError(
  err: any,
  stage: string,
  correlationId: string,
): PushDiagnosticReport {
  const errName = String(err?.name || 'Error');
  const rawMsg = String(err?.message || 'Unknown Browser Push registration error');
  const lower = rawMsg.toLowerCase();
  const status: number | undefined = err?.status;
  const timestamp = new Date().toISOString();

  let category: PushDiagnosticCategory = 'UNKNOWN_REGISTRATION_ERROR';
  let safeMessage = rawMsg;
  let guidance: string[] = [];

  if (err?.diagnosticCategory) {
    category = err.diagnosticCategory;
  } else if (stage === 'BROWSER_SUPPORT') {
    category = lower.includes('pushmanager') ? 'PUSH_API_UNSUPPORTED' : 'SERVICE_WORKER_UNSUPPORTED';
  } else if (stage === 'PERMISSION' || errName === 'NotAllowedError' || lower.includes('permission')) {
    category = 'NOTIFICATION_PERMISSION_DENIED';
    safeMessage = 'Notification permission is denied or dismissed in Chrome.';
    guidance = [
      'Click the lock / tune icon left of http://localhost:5173 in Chrome -> set Notifications to Allow, then reload.',
    ];
  } else if (stage === 'VAPID_VALIDATE' || errName === 'InvalidAccessError') {
    category = 'VAPID_PUBLIC_KEY_INVALID';
    guidance = [
      'Verify VAPID_PUBLIC_KEY in .env is an 87-char Base64URL uncompressed P-256 key matching VAPID_PRIVATE_KEY.',
    ];
  } else if (stage === 'SW_REGISTER') {
    category = 'SERVICE_WORKER_REGISTRATION_FAILED';
    guidance = [
      'Verify http://localhost:5173/sw.js loads HTTP 200 with JavaScript Content-Type (not HTML).',
      'Open Chrome DevTools -> Application -> Service Workers and clear stale registrations if needed.',
    ];
  } else if (stage === 'SW_ACTIVATE') {
    category = 'SERVICE_WORKER_NOT_ACTIVATED';
    guidance = [
      'Reload the page once so the new /sw.js worker activates cleanly, then click Enable Browser Notifications.',
    ];
  } else if (stage === 'PUSH_SUBSCRIBE') {
    if (errName === 'AbortError' || lower.includes('push service error') || lower.includes('gcm') || lower.includes('fcm')) {
      category = 'PUSH_SERVICE_UNAVAILABLE';
      safeMessage = 'Chrome could not reach Google Push Messaging (FCM/GCM) to issue a subscription.';
      guidance = [
        'Use a standard non-Incognito Google Chrome window at http://localhost:5173 (not 127.0.0.1 or Brave with Google Push disabled).',
        'Open chrome://settings/privacy and ensure Google push/background services are permitted.',
        'Check whether a corporate VPN, proxy, Windows Firewall, or Antivirus HTTPS inspection blocks fcm.googleapis.com:443 or mtalk.google.com:5228.',
        'Open chrome://gcm-internals, click Start Recording, and retry to inspect live FCM connection status; or test in a fresh Chrome profile.',
      ];
    } else {
      category = 'PUSH_SUBSCRIPTION_FAILED';
      guidance = [
        'Verify VAPID_PUBLIC_KEY and Service Worker state in Chrome DevTools -> Application.',
      ];
    }
  } else if (stage === 'BACKEND_PERSIST') {
    if (status === 401) {
      category = 'AUTHENTICATION_FAILED';
      guidance = ['Your session expired. Sign in again and retry.'];
    } else if (status === 403 && lower.includes('csrf')) {
      category = 'CSRF_VALIDATION_FAILED';
      guidance = ['Reload the page so the cvewatch_csrf cookie refreshes cleanly.'];
    } else if ((status && status >= 500) || lower.includes('database_registration_failed')) {
      category = 'DATABASE_REGISTRATION_FAILED';
      guidance = ['Check backend uvicorn logs for SQLite/PostgreSQL write errors.'];
    } else {
      category = 'BACKEND_REGISTRATION_FAILED';
      guidance = ['Verify backend port 8001 is running and check the correlation ID in Audit Logs.'];
    }
  }

  return {
    category,
    browserErrorName: errName,
    safeMessage,
    stage,
    timestamp,
    correlationId,
    guidance,
  };
}

export const NotificationsPage: React.FC = () => {
  const user = getSavedUser();
  const isAdmin = hasPermission('notifications.manage');
  const [tab, setTab] = useState<NotifTab>('telegram');
  const [msg, setMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');
  const [pushDiagnostic, setPushDiagnostic] = useState<PushDiagnosticReport | null>(null);
  const [confirmDlg, setConfirmDlg] = useState<ConfirmDialogState | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  // Browser Push state
  const [vapidInfo, setVapidInfo] = useState<any>(null);
  const [pushSubs, setPushSubs] = useState<any[]>([]);
  const [pushCounts, setPushCounts] = useState<any>({});
  const [pushHistory, setPushHistory] = useState<any[]>([]);
  const [deviceLabel, setDeviceLabel] = useState('Workstation Browser');
  const [subscribing, setSubscribing] = useState(false);
  const [pushStage, setPushStage] = useState<{
    swState: string;
    hasBrowserSub: boolean;
    vapidBytes: number;
    pushServiceAccepted: boolean;
    swPushReceived: boolean;
    notificationDisplayed: boolean;
    lastEventAt?: string;
    lastSwError?: string;
  }>({
    swState: 'checking',
    hasBrowserSub: false,
    vapidBytes: 0,
    pushServiceAccepted: false,
    swPushReceived: false,
    notificationDisplayed: false,
  });

  // Policy & User Prefs state
  const [orgPolicy, setOrgPolicy] = useState<any>(null);
  const [userPref, setUserPref] = useState({
    telegram_enabled: true,
    browser_push_enabled: true,
    min_severity: 'HIGH',
    quiet_hours_enabled: false,
    quiet_hours_start: '22:00',
    quiet_hours_end: '07:00',
  });

  // Outbox & Unified History
  const [outbox, setOutbox] = useState<any>(null);
  const [unifiedHistory, setUnifiedHistory] = useState<any[]>([]);

  // WhatsApp History + Allowlist
  const [waDeliveries, setWaDeliveries] = useState<any[]>([]);
  const [waRecipients, setWaRecipients] = useState<any[]>([]);

  const loadTabData = useCallback(async () => {
    setErrMsg('');
    if (tab === 'push') {
      const [vk, subsRes, histRes] = await Promise.all([
        apiFetch('/push/vapid-public-key'),
        apiFetch(`/push/subscriptions?scope=${isAdmin ? 'all' : 'mine'}`),
        apiFetch('/push/history'),
      ]);
      setVapidInfo(vk);
      setPushSubs(subsRes.items || []);
      setPushCounts(subsRes.counts || {});
      setPushHistory(histRes.items || []);

      let decodedLen = 0;
      if (vk?.vapid_public_key) {
        try {
          decodedLen = urlBase64ToUint8Array(vk.vapid_public_key).length;
        } catch {
          decodedLen = 0;
        }
      }
      let swState = 'unsupported';
      let hasBrowserSub = false;
      if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
        const reg = await navigator.serviceWorker.getRegistration('/sw.js').catch(() => undefined);
        swState = reg?.active ? 'active' : reg?.installing ? 'installing' : reg?.waiting ? 'waiting' : 'not_registered';
        if (reg && 'pushManager' in reg) {
          const existing = await reg.pushManager.getSubscription().catch(() => null);
          hasBrowserSub = !!existing;
        }
      }
      setPushStage((prev) => ({ ...prev, swState, hasBrowserSub, vapidBytes: decodedLen }));
    } else if (tab === 'policies') {
      const [polRes, prefRes] = await Promise.all([
        apiFetch('/notifications/policy'),
        apiFetch('/notifications/preferences'),
      ]);
      setOrgPolicy(polRes.policy);
      setUserPref(prefRes);
    } else if (tab === 'outbox') {
      const [histRes, obRes] = await Promise.all([
        apiFetch('/notifications/history'),
        isAdmin ? apiFetch('/notifications/outbox') : Promise.resolve(null),
      ]);
      setUnifiedHistory(histRes.items || []);
      setOutbox(obRes);
    } else if (tab === 'whatsapp') {
      const [deliv, recs] = await Promise.all([
        apiFetch('/alerts/deliveries'),
        isAdmin ? apiFetch('/settings/recipients').catch(() => []) : Promise.resolve([]),
      ]);
      setWaDeliveries(deliv.items || []);
      setWaRecipients(Array.isArray(recs) ? recs : []);
    }
  }, [isAdmin, tab]);

  useEffect(() => {
    if (tab === 'telegram') return;
    let active = true;
    void Promise.resolve()
      .then(() => {
        if (active) return loadTabData();
      })
      .catch((e: any) => {
        if (active) setErrMsg(e.message || 'Failed to load notification data');
      });
    return () => {
      active = false;
    };
  }, [tab, loadTabData]);

  useEffect(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;
    const onSwMessage = (ev: MessageEvent) => {
      if (ev.data?.type === 'SW_PUSH_DISPLAYED') {
        setPushStage((prev) => ({
          ...prev,
          swPushReceived: true,
          notificationDisplayed: true,
          lastEventAt: ev.data.at,
          lastSwError: undefined,
        }));
      } else if (ev.data?.type === 'SW_PUSH_ERROR') {
        setPushStage((prev) => ({
          ...prev,
          swPushReceived: true,
          notificationDisplayed: false,
          lastEventAt: ev.data.at,
          lastSwError: ev.data.error,
        }));
      }
    };
    navigator.serviceWorker.addEventListener('message', onSwMessage);
    return () => navigator.serviceWorker.removeEventListener('message', onSwMessage);
  }, []);

  const handleEnableBrowserPush = async () => {
    setMsg('');
    setErrMsg('');
    setPushDiagnostic(null);
    const correlationId = makeCorrelationId();
    let stage = 'BROWSER_SUPPORT';
    setSubscribing(true);
    try {
      if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
        throw Object.assign(new Error('Service Worker API is not supported in this browser or context.'), {
          name: 'NotSupportedError',
          diagnosticCategory: 'SERVICE_WORKER_UNSUPPORTED',
        });
      }
      if (!('PushManager' in window)) {
        throw Object.assign(new Error('Web Push API (PushManager) is not supported in this browser.'), {
          name: 'NotSupportedError',
          diagnosticCategory: 'PUSH_API_UNSUPPORTED',
        });
      }
      if (!window.isSecureContext) {
        throw Object.assign(
          new Error('Web Push requires a Secure Context (open via http://localhost:5173 or https://, not an HTTP IP address).'),
          { name: 'SecurityError', diagnosticCategory: 'SERVICE_WORKER_UNSUPPORTED' },
        );
      }

      stage = 'VAPID_VALIDATE';
      if (!vapidInfo?.enabled || !vapidInfo?.vapid_public_key) {
        throw Object.assign(
          new Error('Browser Push is disabled on the backend or VAPID_PUBLIC_KEY is missing.'),
          { name: 'VapidConfigurationError', diagnosticCategory: 'VAPID_PUBLIC_KEY_INVALID' },
        );
      }
      const keyBytes = urlBase64ToUint8Array(vapidInfo.vapid_public_key);
      if (keyBytes.length !== 65 || keyBytes[0] !== 0x04) {
        throw Object.assign(
          new Error(`Invalid decoded VAPID public key (${keyBytes.length} bytes, expected 65-byte uncompressed P-256 key).`),
          { name: 'InvalidAccessError', diagnosticCategory: 'VAPID_PUBLIC_KEY_INVALID' },
        );
      }

      stage = 'PERMISSION';
      const permission = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
      if (permission !== 'granted') {
        throw Object.assign(
          new Error(`Browser notification permission is '${permission}'.`),
          { name: 'NotAllowedError', diagnosticCategory: 'NOTIFICATION_PERMISSION_DENIED' },
        );
      }

      stage = 'SW_REGISTER';
      const reg = await navigator.serviceWorker.register('/sw.js', { scope: '/' });

      stage = 'SW_ACTIVATE';
      await waitForActiveServiceWorker(reg, 8000);
      await navigator.serviceWorker.ready;

      stage = 'PUSH_SUBSCRIBE';
      let sub = await reg.pushManager.getSubscription();
      let reused = false;
      if (sub) {
        const existingKey = sub.options?.applicationServerKey
          ? new Uint8Array(sub.options.applicationServerKey)
          : null;
        const keysMatch =
          !!existingKey &&
          existingKey.length === keyBytes.length &&
          existingKey.every((b, idx) => b === keyBytes[idx]);
        if (keysMatch) {
          reused = true;
        } else {
          // Key mismatch from rotated VAPID keys: explicitly replace incompatible subscription
          await sub.unsubscribe().catch(() => {});
          sub = null;
        }
      }
      if (!sub) {
        sub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: keyBytes as unknown as BufferSource,
        });
      }

      stage = 'BACKEND_PERSIST';
      const raw = sub.toJSON();
      const saved = await apiFetch('/push/subscribe', {
        method: 'POST',
        headers: { 'X-Request-ID': correlationId },
        body: JSON.stringify({
          endpoint: raw.endpoint,
          keys: { p256dh: raw.keys?.p256dh, auth: raw.keys?.auth },
          expiration_time: sub.expirationTime ?? raw.expirationTime ?? null,
          device_label: deviceLabel || 'Web Browser',
        }),
      });
      if (!saved?.persisted || saved?.status !== 'ACTIVE') {
        throw Object.assign(new Error('Backend did not confirm ACTIVE subscription persistence.'), {
          name: 'BackendPersistenceError',
          diagnosticCategory: 'DATABASE_REGISTRATION_FAILED',
        });
      }

      setPushStage((prev) => ({
        ...prev,
        swState: 'active',
        hasBrowserSub: true,
        vapidBytes: keyBytes.length,
      }));
      setMsg(
        reused
          ? `Compatible browser subscription reused and confirmed ACTIVE in database (ref=${saved.correlation_id || correlationId}).`
          : `Browser Push subscription created and saved ACTIVE in database (ref=${saved.correlation_id || correlationId}).`,
      );
      await loadTabData();
    } catch (e: any) {
      const diag = classifyPushRegistrationError(e, stage, correlationId);
      setPushDiagnostic(diag);
      setErrMsg(`[${diag.category}] ${diag.safeMessage}`);
      apiFetch('/push/diagnostics', {
        method: 'POST',
        body: JSON.stringify({
          diagnostic_category: diag.category,
          browser_error_name: diag.browserErrorName,
          safe_message: diag.safeMessage,
          registration_stage: diag.stage,
          correlation_id: diag.correlationId,
        }),
      }).catch(() => {});
    } finally {
      setSubscribing(false);
    }
  };

  const handleDisablePushSub = async (subId: number) => {
    setMsg('');
    setErrMsg('');
    try {
      await apiFetch(`/push/subscribe?subscription_id=${subId}`, { method: 'DELETE' });
      setMsg('Browser Push subscription disabled.');
      await loadTabData();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleRemovePushSub = (s: any) => {
    setConfirmDlg({
      title: 'Remove Browser Push Subscription',
      message: `Remove browser push subscription '${s.device_label}' (${s.masked_endpoint})?`,
      confirmLabel: 'Remove Subscription',
      danger: true,
      onConfirm: async () => {
        setConfirmBusy(true);
        setMsg('');
        setErrMsg('');
        try {
          await apiFetch(`/push/subscriptions/${s.id}`, { method: 'DELETE' });
          setMsg(`Removed browser push subscription '${s.device_label}'.`);
          setConfirmDlg(null);
          await loadTabData();
        } catch (e: any) {
          setErrMsg(e.message);
          setConfirmDlg(null);
        } finally {
          setConfirmBusy(false);
        }
      },
    });
  };

  const handleSendTestPush = async (subId?: number) => {
    setMsg('');
    setErrMsg('');
    try {
      setPushStage((prev) => ({ ...prev, pushServiceAccepted: false, swPushReceived: false, notificationDisplayed: false, lastSwError: undefined }));
      const res = await apiFetch('/push/test', {
        method: 'POST',
        body: JSON.stringify(subId ? { subscription_id: subId } : {}),
      });
      if (res.status === 'ACCEPTED') {
        setPushStage((prev) => ({ ...prev, pushServiceAccepted: true }));
        setMsg(`Push service ACCEPTED payload (${res.test_ref}). Wait for service worker notification display confirmation below.`);
      } else {
        setErrMsg(`Browser Push test status ${res.status}: ${res.error_message || 'Delivery failed'}`);
      }
      await loadTabData();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleSaveOrgPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orgPolicy) return;
    setMsg('');
    setErrMsg('');
    try {
      await apiFetch('/notifications/policy', {
        method: 'PUT',
        body: JSON.stringify({
          CRITICAL: orgPolicy.channels.CRITICAL,
          HIGH: orgPolicy.channels.HIGH,
          MEDIUM: orgPolicy.channels.MEDIUM,
          LOW: orgPolicy.channels.LOW,
          notify_on_escalation: orgPolicy.notify_on_escalation,
          notify_on_status_change: orgPolicy.notify_on_status_change,
          notify_resolved: orgPolicy.notify_resolved,
          quiet_hours_enabled: orgPolicy.quiet_hours_enabled,
          quiet_hours_start: orgPolicy.quiet_hours_start,
          quiet_hours_end: orgPolicy.quiet_hours_end,
          max_retries: orgPolicy.max_retries,
        }),
      });
      setMsg('Organization notification policy saved.');
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleSaveUserPrefs = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErrMsg('');
    try {
      await apiFetch('/notifications/preferences', {
        method: 'PUT',
        body: JSON.stringify(userPref),
      });
      setMsg('Your personal notification preferences were saved.');
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  const handleProcessOutbox = async () => {
    setMsg('');
    setErrMsg('');
    try {
      const res = await apiFetch('/notifications/outbox/process', { method: 'POST' });
      setMsg(`Outbox drained: events=${res.events_processed}, telegram_sent=${res.telegram_sent}, push_sent=${res.push_sent}`);
      await loadTabData();
    } catch (e: any) {
      setErrMsg(e.message);
    }
  };

  return (
    <div>
      <div className="tabs">
        <button type="button" className={`tab-btn ${tab === 'telegram' ? 'active' : ''}`} onClick={() => setTab('telegram')}>1. Telegram Bot</button>
        <button type="button" className={`tab-btn ${tab === 'push' ? 'active' : ''}`} onClick={() => setTab('push')}>2. Browser Push Notifications</button>
        <button type="button" className={`tab-btn ${tab === 'policies' ? 'active' : ''}`} onClick={() => setTab('policies')}>3. Policies & Preferences</button>
        <button type="button" className={`tab-btn ${tab === 'outbox' ? 'active' : ''}`} onClick={() => setTab('outbox')}>4. Real-Time Outbox & History</button>
        <button type="button" className={`tab-btn ${tab === 'whatsapp' ? 'active' : ''}`} onClick={() => setTab('whatsapp')}>5. WhatsApp Cloud API</button>
      </div>

      {msg && <div className="banner-ok">{msg}</div>}
      {errMsg && <div className="banner-warn">{errMsg}</div>}

      {tab === 'telegram' && <TelegramPage />}

      {tab === 'push' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          <div className="grid-two">
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">Web Push / VAPID Status</h3>
                <span className={`badge ${vapidInfo?.enabled && vapidInfo?.vapid_configured ? 'badge-ok' : 'badge-unknown'}`}>
                  {vapidInfo?.enabled ? 'ENABLED' : 'DISABLED'}
                </span>
              </div>
              <div style={{ fontSize: 13, display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div>
                  <strong>Browser Permission:</strong>{' '}
                  <code>{typeof Notification !== 'undefined' ? Notification.permission : 'unsupported'}</code>
                </div>
                <div><strong>VAPID Keys Configured:</strong> {vapidInfo?.vapid_configured ? 'Yes (Private Key secured on backend)' : 'No'}</div>
                <div><strong>Active Subscriptions:</strong> {pushCounts.ACTIVE ?? 0} | <strong>Expired:</strong> {pushCounts.EXPIRED ?? 0}</div>
                {vapidInfo?.readiness_issues?.length > 0 && (
                  <div className="banner-warn">{vapidInfo.readiness_issues.join('; ')}</div>
                )}
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">Subscribe This Browser</h3>
              </div>
              <div className="controls">
                <input
                  value={deviceLabel}
                  onChange={(e) => setDeviceLabel(e.target.value)}
                  placeholder="Device label (e.g., SecOps Chrome)"
                />
                <button type="button" className="btn" onClick={handleEnableBrowserPush} disabled={subscribing}>
                  {subscribing ? 'Subscribing...' : 'Enable Browser Notifications'}
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  disabled={!pushSubs.some((s) => s.user_id === user?.id && s.is_active)}
                  title={
                    pushSubs.some((s) => s.user_id === user?.id && s.is_active)
                      ? 'Send a static test push notification to your active browser subscription'
                      : 'Click Enable Browser Notifications first to save an active subscription for your account'
                  }
                  onClick={() => handleSendTestPush()}
                >
                  Send Browser Push Test Alert
                </button>
              </div>
              <p style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 8 }}>
                Requires <code>https://</code> or <code>http://localhost:5173</code> (not <code>127.0.0.1</code>). Clicking an incoming notification opens the finding in TechStack CVE Watch.
              </p>
              <div style={{ fontSize: 12, display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                <span className={`badge ${typeof Notification !== 'undefined' && Notification.permission === 'granted' ? 'badge-ok' : 'badge-unknown'}`}>
                  1. Permission: {typeof Notification !== 'undefined' ? Notification.permission : 'unsupported'}
                </span>
                <span className={`badge ${pushStage.swState === 'active' ? 'badge-ok' : 'badge-unknown'}`}>
                  2. SW: {pushStage.swState}
                </span>
                <span className={`badge ${pushStage.vapidBytes === 65 ? 'badge-ok' : 'badge-unknown'}`}>
                  3. VAPID Key: {pushStage.vapidBytes === 65 ? '65B P-256 OK' : 'Not Decoded'}
                </span>
                <span className={`badge ${pushStage.hasBrowserSub ? 'badge-ok' : 'badge-unknown'}`}>
                  4. Browser Sub: {pushStage.hasBrowserSub ? 'Created' : 'None'}
                </span>
                <span className={`badge ${pushSubs.some((s) => s.user_id === user?.id && s.is_active) ? 'badge-ok' : 'badge-unknown'}`}>
                  5. Saved in DB: {pushSubs.some((s) => s.user_id === user?.id && s.is_active) ? 'ACTIVE' : 'Missing'}
                </span>
                <span className={`badge ${pushStage.pushServiceAccepted ? 'badge-info' : 'badge-unknown'}`}>
                  6. Push API: {pushStage.pushServiceAccepted ? 'ACCEPTED (HTTP only)' : 'Pending'}
                </span>
                <span className={`badge ${pushStage.swPushReceived ? 'badge-ok' : 'badge-unknown'}`}>
                  7. SW Push Event: {pushStage.swPushReceived ? 'Received' : 'Not Observed'}
                </span>
                <span className={`badge ${pushStage.notificationDisplayed ? 'badge-ok' : 'badge-unknown'}`}>
                  8. Displayed: {pushStage.notificationDisplayed ? 'Confirmed' : 'Not Confirmed'}
                </span>
              </div>
              {pushStage.lastSwError && (
                <div className="banner-warn" style={{ marginTop: 8 }}>
                  Service Worker display error: {pushStage.lastSwError}
                </div>
              )}
              {pushDiagnostic && (
                <div className="banner-warn" style={{ marginTop: 10, fontSize: 12 }}>
                  <div>
                    <strong>Diagnostic Category:</strong> <code>{pushDiagnostic.category}</code> |{' '}
                    <strong>Stage:</strong> <code>{pushDiagnostic.stage}</code> |{' '}
                    <strong>Error:</strong> <code>{pushDiagnostic.browserErrorName}</code>
                  </div>
                  <div style={{ marginTop: 4 }}>
                    <strong>Ref ID:</strong> <code>{pushDiagnostic.correlationId}</code> |{' '}
                    <strong>Time:</strong> {new Date(pushDiagnostic.timestamp).toLocaleString()}
                  </div>
                  {pushDiagnostic.guidance.length > 0 && (
                    <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
                      {pushDiagnostic.guidance.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3 className="panel-title">Registered Browser Subscriptions ({pushSubs.length})</h3></div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>User</th><th>Device</th><th>Masked Endpoint</th><th>Status</th><th>Last Success</th><th>Actions</th></tr>
                </thead>
                <tbody>
                  {pushSubs.length === 0 ? (
                    <tr><td colSpan={6} style={{ color: 'var(--text-secondary)' }}>No browser push subscriptions registered yet.</td></tr>
                  ) : (
                    pushSubs.map((s) => (
                      <tr key={s.id}>
                        <td>{s.username || user?.username}</td>
                        <td>{s.device_label}</td>
                        <td><code>{s.masked_endpoint}</code></td>
                        <td><span className={`badge ${s.status === 'ACTIVE' ? 'badge-ok' : 'badge-critical'}`}>{s.status}</span></td>
                        <td style={{ fontSize: 12 }}>{s.last_success_at ? new Date(s.last_success_at).toLocaleString() : '—'}</td>
                        <td className="controls">
                          {s.is_active && <button type="button" className="btn-secondary" onClick={() => handleSendTestPush(s.id)}>Test</button>}
                          {s.is_active && <button type="button" className="btn-secondary" onClick={() => handleDisablePushSub(s.id)}>Disable</button>}
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ color: '#ef4444', borderColor: 'rgba(239, 68, 68, 0.4)' }}
                            onClick={() => handleRemovePushSub(s)}
                          >
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header"><h3 className="panel-title">Browser Push Delivery History ({pushHistory.length})</h3></div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Notification ID</th><th>Type</th><th>CVE / Technology</th><th>Device</th><th>Status</th><th>Provider Response</th><th>Created</th><th>Error</th></tr></thead>
                <tbody>
                  {pushHistory.length === 0 ? (
                    <tr><td colSpan={8} style={{ color: 'var(--text-secondary)' }}>No Browser Push notifications sent yet.</td></tr>
                  ) : (
                    pushHistory.map((h) => (
                      <tr key={h.id}>
                        <td><code>{h.notification_id || h.test_ref || `NTF-${h.id}`}</code></td>
                        <td><span className={`badge ${h.is_test ? 'badge-unknown' : 'badge-high'}`}>{h.notification_type || (h.is_test ? 'TEST_ALERT' : 'REAL_ALERT')}</span></td>
                        <td>
                          <div><code>{h.cve_id || (h.is_test ? 'STATIC SIMULATION' : '—')}</code></div>
                          {h.technology_name && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{h.technology_name}</div>}
                        </td>
                        <td>{h.device_label} ({h.masked_endpoint})</td>
                        <td>
                          <span className={`badge ${h.status === 'ACCEPTED' ? 'badge-ok' : 'badge-critical'}`}>{h.delivery_stage || h.status}</span>
                          {h.delivery_stage && h.delivery_stage !== h.status && (
                            <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>({h.status})</div>
                          )}
                        </td>
                        <td style={{ fontSize: 12 }}>{h.provider_response || '—'}</td>
                        <td style={{ fontSize: 12 }}>{new Date(h.sent_at || h.created_at).toLocaleString()}</td>
                        <td style={{ fontSize: 12, color: '#ef4444' }}>{h.error_message || '—'}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'policies' && (
        <div className="grid-two">
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Organization Channel Policy</h3>
              <span className="badge badge-info">{isAdmin ? 'Admin Editable' : 'Read-Only'}</span>
            </div>
            {orgPolicy && (
              <form onSubmit={handleSaveOrgPolicy}>
                <table>
                  <thead><tr><th>Severity</th><th>Telegram</th><th>Browser Push</th></tr></thead>
                  <tbody>
                    {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
                      <tr key={sev}>
                        <td><strong>{sev}</strong></td>
                        <td>
                          <input
                            type="checkbox"
                            disabled={!isAdmin}
                            checked={!!orgPolicy.channels?.[sev]?.telegram}
                            onChange={(e) => setOrgPolicy({
                              ...orgPolicy,
                              channels: { ...orgPolicy.channels, [sev]: { ...orgPolicy.channels[sev], telegram: e.target.checked } },
                            })}
                          />
                        </td>
                        <td>
                          <input
                            type="checkbox"
                            disabled={!isAdmin}
                            checked={!!orgPolicy.channels?.[sev]?.browser_push}
                            onChange={(e) => setOrgPolicy({
                              ...orgPolicy,
                              channels: { ...orgPolicy.channels, [sev]: { ...orgPolicy.channels[sev], browser_push: e.target.checked } },
                            })}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 8, fontSize: 13 }}>
                  <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <input type="checkbox" disabled={!isAdmin} checked={orgPolicy.quiet_hours_enabled} onChange={(e) => setOrgPolicy({ ...orgPolicy, quiet_hours_enabled: e.target.checked })} />
                    <span>Enable Quiet Hours ({orgPolicy.quiet_hours_start} – {orgPolicy.quiet_hours_end} UTC, CRITICAL bypasses)</span>
                  </label>
                  <div className="form-group">
                    <label>Max Retries</label>
                    <input type="number" min={1} max={10} disabled={!isAdmin} value={orgPolicy.max_retries} onChange={(e) => setOrgPolicy({ ...orgPolicy, max_retries: Number(e.target.value) })} />
                  </div>
                </div>
                {isAdmin && <button className="btn" type="submit">Save Organization Policy</button>}
              </form>
            )}
          </div>

          <div className="panel">
            <div className="panel-header"><h3 className="panel-title">My Personal Notification Preferences</h3></div>
            <form onSubmit={handleSaveUserPrefs} style={{ display: 'flex', flexDirection: 'column', gap: 10, fontSize: 13 }}>
              <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input type="checkbox" checked={userPref.telegram_enabled} onChange={(e) => setUserPref({ ...userPref, telegram_enabled: e.target.checked })} />
                <span>Receive Telegram alerts (when my chat is approved)</span>
              </label>
              <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input type="checkbox" checked={userPref.browser_push_enabled} onChange={(e) => setUserPref({ ...userPref, browser_push_enabled: e.target.checked })} />
                <span>Receive Browser Push alerts</span>
              </label>
              <div className="form-group">
                <label>Minimum Severity Threshold</label>
                <select value={userPref.min_severity} onChange={(e) => setUserPref({ ...userPref, min_severity: e.target.value })}>
                  <option value="CRITICAL">CRITICAL only</option>
                  <option value="HIGH">HIGH and CRITICAL</option>
                  <option value="MEDIUM">MEDIUM, HIGH, and CRITICAL</option>
                  <option value="LOW">All Severities</option>
                </select>
              </div>
              <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <input type="checkbox" checked={userPref.quiet_hours_enabled} onChange={(e) => setUserPref({ ...userPref, quiet_hours_enabled: e.target.checked })} />
                <span>Enable Personal Quiet Hours (UTC)</span>
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="form-group"><label>Start (HH:MM)</label><input pattern="^\d{2}:\d{2}$" title="Use 24-hour HH:MM format" value={userPref.quiet_hours_start || '22:00'} onChange={(e) => setUserPref({ ...userPref, quiet_hours_start: e.target.value })} /></div>
                <div className="form-group"><label>End (HH:MM)</label><input pattern="^\d{2}:\d{2}$" title="Use 24-hour HH:MM format" value={userPref.quiet_hours_end || '07:00'} onChange={(e) => setUserPref({ ...userPref, quiet_hours_end: e.target.value })} /></div>
              </div>
              <div><button className="btn" type="submit">Save My Preferences</button></div>
            </form>
          </div>
        </div>
      )}

      {tab === 'outbox' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {outbox && (
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">Transactional Notification Outbox Queue</h3>
                <button type="button" className="btn-secondary" onClick={handleProcessOutbox}>Process Pending Queue Now</button>
              </div>
              <div className="controls" style={{ marginBottom: 12 }}>
                <span className="badge badge-info">PENDING: {outbox.counts.PENDING}</span>
                <span className="badge badge-info">PROCESSING: {outbox.counts.PROCESSING}</span>
                <span className="badge badge-ok">COMPLETED: {outbox.counts.COMPLETED}</span>
                <span className="badge badge-medium">PARTIAL: {outbox.counts.PARTIAL}</span>
                <span className="badge badge-critical">FAILED: {outbox.counts.FAILED}</span>
              </div>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Event UID</th><th>Type</th><th>CVE / Severity</th><th>Status</th><th>Attempts</th><th>Created</th></tr></thead>
                  <tbody>
                    {outbox.items.slice(0, 20).map((e: any) => (
                      <tr key={e.id}>
                        <td><code>{e.event_uid}</code></td>
                        <td>{e.event_type}</td>
                        <td>{e.cve_id} ({e.severity})</td>
                        <td><span className={`badge ${e.status === 'COMPLETED' ? 'badge-ok' : e.status === 'FAILED' ? 'badge-critical' : 'badge-info'}`}>{e.status}</span></td>
                        <td>{e.attempt_count}</td>
                        <td style={{ fontSize: 12 }}>{new Date(e.created_at).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="panel">
            <div className="panel-header"><h3 className="panel-title">Unified Multi-Channel Delivery History ({unifiedHistory.length})</h3></div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Notification ID</th><th>Type</th><th>CVE / Technology</th><th>Severity</th><th>Channel</th><th>Recipient</th><th>Created</th><th>Status</th><th>Provider Response</th><th>Error</th></tr></thead>
                <tbody>
                  {unifiedHistory.map((d) => (
                    <tr key={d.id}>
                      <td><code>{d.notification_id || d.test_ref || `NTF-${d.id}`}</code></td>
                      <td>
                        <span className={`badge ${d.is_test ? 'badge-unknown' : 'badge-high'}`}>
                          {d.notification_type || (d.is_test ? 'TEST_ALERT' : 'REAL_ALERT')}
                        </span>
                      </td>
                      <td>
                        <div><code>{d.cve_id || (d.is_test ? 'STATIC SIMULATION' : '—')}</code></div>
                        {d.technology_name && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{d.technology_name}</div>}
                      </td>
                      <td>{d.severity_label}</td>
                      <td><span className="badge badge-info">{d.channel}</span></td>
                      <td>{d.target}</td>
                      <td style={{ fontSize: 12 }}>{new Date(d.sent_at || d.created_at).toLocaleString()}</td>
                      <td><span className={`badge ${d.status === 'ACCEPTED' ? 'badge-ok' : d.status === 'RETRY_PENDING' ? 'badge-info' : 'badge-critical'}`}>{d.status}</span></td>
                      <td style={{ fontSize: 12 }}>{d.provider_response || '—'}</td>
                      <td style={{ fontSize: 12, color: '#ef4444' }}>{d.error_message || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'whatsapp' && (
        <div className="panel">
          <div className="panel-header"><h3 className="panel-title">WhatsApp Delivery History ({waDeliveries.length}) & Recipients ({waRecipients.length})</h3></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Alert / Test</th><th>Recipient</th><th>CVE</th><th>Mode</th><th>Status</th><th>Time</th></tr></thead>
              <tbody>
                {waDeliveries.length === 0 ? (
                  <tr><td colSpan={6} style={{ color: 'var(--text-secondary)' }}>No WhatsApp deliveries recorded.</td></tr>
                ) : (
                  waDeliveries.map((d) => (
                    <tr key={d.id}>
                      <td><strong>{d.alert_uid}</strong></td>
                      <td>{d.recipient_name} ({d.recipient_masked})</td>
                      <td>{d.cve_id}</td>
                      <td>{d.delivery_mode}</td>
                      <td><span className="badge badge-info">{d.status}</span></td>
                      <td style={{ fontSize: 12 }}>{new Date(d.created_at).toLocaleString()}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
      <ConfirmDialog dialog={confirmDlg} busy={confirmBusy} onCancel={() => setConfirmDlg(null)} />
    </div>
  );
};

