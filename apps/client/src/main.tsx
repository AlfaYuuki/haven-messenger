import React, { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import './styles.css';

type AccountId = 'owner-a' | 'owner-b';
type Me = { accountId: AccountId; deviceId: string; deviceLabel: string };
type Device = { id: string; label: string; status: 'pending' | 'active' | 'revoked'; current: number; created_at: number };
type PendingRequest = { id: string; pending_device_id: string; device_label: string; created_at: number; expires_at: number };
type ApiResult = Record<string, any>;

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/u, '') ?? '';

async function api<T extends ApiResult = ApiResult>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers: { ...(init.body ? { 'Content-Type': 'application/json' } : {}), ...init.headers },
  });
  const payload: ApiResult = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof payload.error === 'string' ? payload.error : 'The request failed.');
  return payload as T;
}

function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [requests, setRequests] = useState<PendingRequest[]>([]);
  const [invitation, setInvitation] = useState('');
  const [accountId, setAccountId] = useState<AccountId>('owner-a');
  const [deviceLabel, setDeviceLabel] = useState('');
  const [pairingToken, setPairingToken] = useState('');
  const [pairingStatus, setPairingStatus] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const identity = await api<Me>('/api/me');
      setMe(identity);
      const [deviceResult, requestResult] = await Promise.all([
        api<{ devices: Device[] }>('/api/devices'),
        api<{ requests: PendingRequest[] }>('/api/devices/requests'),
      ]);
      setDevices(deviceResult.devices ?? []);
      setRequests(requestResult.requests ?? []);
    } catch {
      setMe(null);
      setDevices([]);
      setRequests([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  const run = async (action: () => Promise<void>) => {
    setError('');
    setNotice('');
    setBusy(true);
    try { await action(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Something went wrong.'); }
    finally { setBusy(false); }
  };

  const login = () => run(async () => {
    const { options } = await api<{ options: Parameters<typeof startAuthentication>[0]['optionsJSON'] }>('/api/auth/login/options', { method: 'POST', body: '{}' });
    const response = await startAuthentication({ optionsJSON: options });
    await api('/api/auth/login/verify', { method: 'POST', body: JSON.stringify({ response }) });
    setNotice('Passkey verified. You are signed in.');
    await refresh();
  });

  const bootstrap = () => run(async () => {
    if (!invitation.trim() || !deviceLabel.trim()) throw new Error('Enter the one-time invitation and a device name.');
    const { options, deviceId } = await api<{ options: Parameters<typeof startRegistration>[0]['optionsJSON']; deviceId: string }>(
      '/api/auth/bootstrap/options',
      { method: 'POST', body: JSON.stringify({ invitation: invitation.trim(), deviceLabel: deviceLabel.trim() }) },
    );
    const response = await startRegistration({ optionsJSON: options });
    await api('/api/auth/bootstrap/verify', {
      method: 'POST',
      body: JSON.stringify({ invitation: invitation.trim(), deviceId, response }),
    });
    setInvitation('');
    setNotice('First device enrolled successfully.');
    await refresh();
  });

  const createPairingRequest = () => run(async () => {
    if (!deviceLabel.trim()) throw new Error('Enter a name for this device.');
    const result = await api<{ requestId: string; pairingToken: string; expiresAt: number }>(
      '/api/devices/requests',
      { method: 'POST', body: JSON.stringify({ accountId, deviceLabel: deviceLabel.trim() }) },
    );
    setPairingToken(result.pairingToken);
    setPairingStatus('pending');
    setNotice('Pairing request created. Approve it from an already-authorized device.');
  });

  const checkPairing = () => run(async () => {
    if (!pairingToken) throw new Error('Create a pairing request first.');
    const status = await api<{ status: string }>('/api/devices/requests/status', { method: 'POST', body: JSON.stringify({ pairingToken }) });
    setPairingStatus(status.status);
    if (status.status !== 'approved') {
      setNotice(status.status === 'expired' ? 'This pairing request expired. Start a new one.' : 'Still waiting for approval.');
      return;
    }
    const { options } = await api<{ options: Parameters<typeof startRegistration>[0]['optionsJSON'] }>(
      '/api/devices/requests/registration/options',
      { method: 'POST', body: JSON.stringify({ pairingToken }) },
    );
    const response = await startRegistration({ optionsJSON: options });
    await api('/api/devices/requests/registration/verify', {
      method: 'POST',
      body: JSON.stringify({ pairingToken, response }),
    });
    setPairingToken('');
    setPairingStatus('');
    setNotice('This device is approved and enrolled.');
    await refresh();
  });

  const approve = (requestId: string) => run(async () => {
    await api('/api/devices/requests/approve', { method: 'POST', body: JSON.stringify({ requestId }) });
    setNotice('Device approved. The new device can now finish passkey enrollment.');
    await refresh();
  });

  const revoke = (id: string) => run(async () => {
    await api(`/api/devices/${id}/revoke`, { method: 'POST', body: '{}' });
    setNotice('Device revoked and its sessions invalidated.');
    await refresh();
  });

  const logout = () => run(async () => {
    await api('/api/auth/logout', { method: 'POST', body: '{}' });
    await refresh();
  });

  const logoutAll = () => run(async () => {
    await api('/api/auth/logout-all', { method: 'POST', body: '{}' });
    await refresh();
  });

  if (loading) return <main className="shell"><section className="panel"><div className="mark">H</div><p className="eyebrow">PRIVATE SPACE FOR TWO</p><h1>HAVEN</h1><p className="muted">Checking this device…</p></section></main>;

  return (
    <main className="shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="HAVEN home"><span className="brand-mark">H</span><span>HAVEN</span></a>
        <span className="privacy-tag"><i /> PASSKEY SECURITY</span>
      </header>

      <section className="hero">
        <p className="eyebrow">A PRIVATE SPACE FOR TWO</p>
        <h1>Welcome to <span>HAVEN.</span></h1>
        <p className="subtitle">Thoughtful communication. Privacy by design.</p>
      </section>

      {error && <div className="alert error" role="alert">{error}</div>}
      {notice && <div className="alert success" role="status">{notice}</div>}

      {me ? (
        <section className="workspace">
          <div className="section-heading">
            <div><p className="eyebrow">SIGNED IN</p><h2>{me.accountId === 'owner-a' ? 'Account A' : 'Account B'}</h2><p className="muted">This device: {me.deviceLabel}</p></div>
            <span className="live-pill"><i /> ACTIVE SESSION</span>
          </div>

          <div className="content-grid">
            <section className="card">
              <div className="card-heading"><div><p className="eyebrow">TRUSTED ACCESS</p><h3>Your devices</h3></div><span className="count">{devices.length}</span></div>
              <div className="device-list">
                {devices.map((device) => (
                  <div className="device-row" key={device.id}>
                    <div className="device-icon">▣</div>
                    <div className="device-info"><strong>{device.label}</strong><small>{device.status}{device.current ? ' · this device' : ''}</small></div>
                    {device.status === 'active' && !device.current && <button className="text-button danger-text" disabled={busy} onClick={() => void revoke(device.id)}>Revoke</button>}
                  </div>
                ))}
                {devices.length === 0 && <p className="muted">No devices found.</p>}
              </div>
            </section>

            <section className="card">
              <div className="card-heading"><div><p className="eyebrow">NEW DEVICE</p><h3>Approval requests</h3></div><span className="count">{requests.length}</span></div>
              {requests.length ? <div className="device-list">
                {requests.map((item) => (
                  <div className="request-row" key={item.id}>
                    <div><strong>{item.device_label}</strong><small>Expires {new Date(item.expires_at).toLocaleTimeString()}</small></div>
                    <button className="button small" disabled={busy} onClick={() => void approve(item.id)}>Approve</button>
                  </div>
                ))}
              </div> : <p className="muted empty">No devices are waiting for approval.</p>}
            </section>
          </div>

          <div className="session-actions">
            <button className="button secondary" disabled={busy} onClick={() => void logout()}>Sign out</button>
            <button className="text-button danger-text" disabled={busy} onClick={() => void logoutAll()}>Sign out all devices</button>
          </div>
        </section>
      ) : (
        <section className="auth-grid">
          <article className="card primary-card">
            <p className="eyebrow">RETURNING DEVICE</p>
            <h2>Sign in with a passkey</h2>
            <p className="muted">Use the passkey already registered to this device or synced through your authenticator.</p>
            <button className="button full" disabled={busy} onClick={() => void login()}>{busy ? 'Please wait…' : 'Continue with passkey'} <span>↗</span></button>
            <div className="fine-print">Your biometric or device PIN stays with your authenticator. HAVEN never receives it.</div>
          </article>

          <article className="card">
            <p className="eyebrow">FIRST DEVICE ONLY</p>
            <h2>Set up an account</h2>
            <p className="muted">Use a one-time invitation issued through the private provisioning process.</p>
            <label>One-time invitation<input type="password" autoComplete="off" value={invitation} onChange={(event) => setInvitation(event.target.value)} placeholder="Paste invitation token" /></label>
            <label>Device name<input value={deviceLabel} onChange={(event) => setDeviceLabel(event.target.value)} maxLength={48} placeholder="e.g. Alfa's laptop" /></label>
            <button className="button secondary full" disabled={busy} onClick={() => void bootstrap()}>Register first passkey</button>
          </article>

          <article className="card pair-card">
            <p className="eyebrow">ADDITIONAL DEVICE</p>
            <h2>Request device access</h2>
            <p className="muted">An already-authorized device must approve this request before a passkey can be registered.</p>
            <label>Account<select value={accountId} onChange={(event) => setAccountId(event.target.value as AccountId)}><option value="owner-a">Account A</option><option value="owner-b">Account B</option></select></label>
            <label>Device name<input value={deviceLabel} onChange={(event) => setDeviceLabel(event.target.value)} maxLength={48} placeholder="e.g. Android phone" /></label>
            <button className="button secondary full" disabled={busy} onClick={() => void createPairingRequest()}>Create approval request</button>
            {pairingToken && <div className="pairing-box">
              <span className="eyebrow">YOUR PRIVATE PAIRING TOKEN</span>
              <code>{pairingToken}</code>
              <button className="text-button" onClick={() => void navigator.clipboard?.writeText(pairingToken)}>Copy token</button>
              <p className="muted">Keep this token on this device. Approve the request from another active device, then check below.</p>
              <div className="pairing-footer"><span className={pairingStatus === 'approved' ? 'status-approved' : 'status-pending'}>{pairingStatus || 'pending'}</span><button className="button small" disabled={busy || pairingStatus === 'expired'} onClick={() => void checkPairing()}>Check & continue</button></div>
            </div>}
          </article>
        </section>
      )}

      <footer className="footer"><span>HAVEN · IDENTITY & ACCESS</span><span>END-TO-END ENCRYPTION IS A SEPARATE MILESTONE</span></footer>
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>);
