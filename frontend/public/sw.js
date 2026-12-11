/* TechStack CVE Watch - Official Web Push Service Worker */

self.addEventListener('install', function (event) {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener('activate', function (event) {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', function (event) {
  let data = {
    title: 'TECHSTACK CVE WATCH — Security Alert',
    body: 'A new vulnerability alert requires review in the security dashboard.',
    url: '/?section=alerts',
    tag: 'cvewatch-alert',
  };

  if (event.data) {
    try {
      const parsed = event.data.json();
      data = Object.assign(data, parsed);
    } catch (e) {
      data.body = event.data.text() || data.body;
    }
  }

  const options = {
    body: data.body,
    tag: data.tag || 'cvewatch-alert',
    renotify: true,
    requireInteraction: data.severity === 'CRITICAL',
    data: {
      url: data.url || '/?section=alerts',
      alert_uid: data.alert_uid || null,
      cve_id: data.cve_id || null,
    },
  };

  event.waitUntil(
    self.registration
      .showNotification(data.title, options)
      .then(function () {
        return self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (clients) {
          clients.forEach(function (client) {
            client.postMessage({
              type: 'SW_PUSH_DISPLAYED',
              tag: options.tag,
              alert_uid: options.data.alert_uid,
              url: options.data.url,
              at: new Date().toISOString(),
            });
          });
        });
      })
      .catch(function (err) {
        return self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (clients) {
          clients.forEach(function (client) {
            client.postMessage({
              type: 'SW_PUSH_ERROR',
              error: String(err && err.message ? err.message : err),
              at: new Date().toISOString(),
            });
          });
        });
      })
  );
});

function sanitizeSameOriginUrl(rawUrl) {
  try {
    const resolved = new URL(String(rawUrl || '/?section=alerts'), self.location.origin);
    if (resolved.origin !== self.location.origin) {
      return '/?section=alerts';
    }
    return resolved.pathname + resolved.search + resolved.hash;
  } catch (e) {
    return '/?section=alerts';
  }
}

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  const targetUrl = sanitizeSameOriginUrl(event.notification.data && event.notification.data.url);

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (clientList) {
      for (let i = 0; i < clientList.length; i++) {
        const client = clientList[i];
        if ('navigate' in client && 'focus' in client) {
          return client.navigate(targetUrl).then(function (navClient) {
            return (navClient || client).focus();
          });
        }
        if ('focus' in client) {
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
    })
  );
});
