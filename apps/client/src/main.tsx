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

class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = 'ApiError';
  }
}

async function api<T extends ApiResult = ApiResult>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers: { ...(init.body ? { 'Content-Type': 'application/json' } : {}), ...init.headers },
  });
  const payload: ApiResult = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new ApiError(typeof payload.error === 'string' ? payload.error : 'The request failed.', response.status);
  }
  return payload as T;
}

function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [requests, setRequests] = useState<PendingRequest[]>([]);
  const [invitation, setInvitation] = useState('');
  const [pairingWindowSecret, setPairingWindowSecret] = useState('');
  const [deviceLabel, setDeviceLabel] = useState('');
  const [pairingToken, setPairingToken] = useState('');
  const [pairingCode, setPairingCode] = useState('');
  const [pairingStatus, setPairingStatus] = useState('');
  const [approvalCodes, setApprovalCodes] = useState<Record<string, string>>({});
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);

  const clearEphemeralSecrets = () => {
    setInvitation('');
    setPairingWindowSecret('');
    setPairingToken('');
    setPairingCode('');
    setPairingStatus('');
    setApprovalCodes({});
  };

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
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 401) {
        setMe(null);
        setDevices([]);
        setRequests([]);
        clearEphemeralSecrets();
      } else {
        setError('Unable to refresh account state. Your current session view has been preserved; retry when the connection is available.');
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  useEffect(() => {
    if (!me) return;
    const timer = window.setInterval(() => { void refresh(); }, 5000);
    return () => window.clearInterval(timer);
  }, [me, refresh]);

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

  const openPairingWindow = () => run(async () => {
    const response = await stepUp('pairing-window');
    const result = await api<{ pairingWindowToken: string; expiresAt: number }>(
      '/api/devices/pairing-window',
      { method: 'POST', body: JSON.stringify({ response }) },
    );
    setPairingWindowSecret(result.pairingWindowToken);
    setNotice('A one-use pairing window is open for 10 minutes. Share its token only with the device you are adding.');
  });

  const createPairingRequest = () => run(async () => {
    if (!pairingWindowSecret.trim()) throw new Error('Enter the one-use pairing token opened by an authorized device.');
    if (!deviceLabel.trim()) throw new Error('Enter a name for this device.');
    const result = await api<{ requestId: string; pairingToken: string; pairingCode: string; expiresAt: number }>(
      '/api/devices/requests',
      { method: 'POST', body: JSON.stringify({ pairingWindowToken: pairingWindowSecret.trim(), deviceLabel: deviceLabel.trim() }) },
    );
    setPairingWindowSecret('');
    setPairingToken(result.pairingToken);
    setPairingCode(result.pairingCode);
    setPairingStatus('pending');
    setNotice('Pairing request created. Share the comparison code with the person approving this device through a separate channel.');
  });

  const checkPairing = () => run(async () => {
    if (!pairingToken) throw new Error('Create a pairing request first.');
    const status = await api<{ status: string }>('/api/devices/requests/status', { method: 'POST', body: JSON.stringify({ pairingToken }) });
    setPairingStatus(status.status);
    if (status.status !== 'approved') {
      setNotice(status.status === 'expired' ? 'This pairing request expired. Start a new one.' : status.status === 'denied' ? 'This pairing request was denied. Create a new request if you still need access.' : 'Still waiting for approval.');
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
    setPairingCode('');
    setPairingStatus('');
    setNotice('This device is approved and enrolled.');
    await refresh();
  });

  const stepUp = async (contextId: string) => {
    const { options } = await api<{ options: Parameters<typeof startAuthentication>[0]['optionsJSON'] }>(
      '/api/auth/step-up/options',
      { method: 'POST', body: JSON.stringify({ contextId }) },
    );
    return startAuthentication({ optionsJSON: options });
  };

  const approve = (requestId: string) => run(async () => {
    const pairingCodeValue = (approvalCodes[requestId] ?? '').trim().toUpperCase();
    if (!/^[2-9A-HJ-NP-Z]{8}$/u.test(pairingCodeValue)) {
      throw new Error('Enter the eight-character code shown on the new device.');
    }
    const response = await stepUp(`approve:${requestId}`);
    await api('/api/devices/requests/approve', {
      method: 'POST',
      body: JSON.stringify({ requestId, pairingCode: pairingCodeValue, response }),
    });
    setApprovalCodes((current) => ({ ...current, [requestId]: '' }));
    setNotice('Passkey verified and device approved.');
    await refresh();
  });

  const deny = (requestId: string) => run(async () => {
    await api('/api/devices/requests/deny', { method: 'POST', body: JSON.stringify({ requestId }) });
    setApprovalCodes((current) => ({ ...current, [requestId]: '' }));
    setNotice('Device request denied.');
    await refresh();
  });

  const revoke = (id: string) => run(async () => {
    const response = await stepUp(`revoke:${id}`);
    await api(`/api/devices/${id}/revoke`, { method: 'POST', body: JSON.stringify({ response }) });
    setNotice('Passkey verified. Device revoked and its sessions invalidated.');
    await refresh();
  });

  const logout = () => run(async () => {
    await api('/api/auth/logout', { method: 'POST', body: '{}' });
    clearEphemeralSecrets();
    await refresh();
  });

  const logoutAll = () => run(async () => {
    const response = await stepUp('logout-all');
    await api('/api/auth/logout-all', { method: 'POST', body: JSON.stringify({ response }) });
    clearEphemeralSecrets();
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
              <div className="card-heading"><div><p className="eyebrow">TRUSTED ACCESS</p><h3>Your passkeys</h3></div><span className="count">{devices.length}</span></div>
              <p className="muted">A synced passkey may be available on more than one device. Revoking it here disables that credential across HAVEN; it does not necessarily remove copies from your platform password manager.</p>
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
              <div className="card-heading"><div><p className="eyebrow">NEW DEVICE</p><h3>Approval requests</h3></div><span className="count">{requests.length}</span><button className="text-button" disabled={busy} onClick={() => void refresh()}>Refresh</button></div>
              {requests.length ? <div className="device-list">
                {requests.map((item) => (
                  <div className="request-row" key={item.id}>
                    <div><strong>{item.device_label}</strong><small>Expires {new Date(item.expires_at).toLocaleTimeString()}</small></div>
                    <label>Compare code<input
                      value={approvalCodes[item.id] ?? ''}
                      onChange={(event) => setApprovalCodes((current) => ({ ...current, [item.id]: event.target.value.toUpperCase().replace(/[^2-9A-HJ-NP-Z]/gu, '').slice(0, 8) }))}
                      maxLength={8}
                      autoComplete="off"
                      placeholder="8-character code"
                    /></label>
                    <button className="button small" disabled={busy} onClick={() => void approve(item.id)}>Verify & approve</button>
                    <button className="text-button danger-text" disabled={busy} onClick={() => void deny(item.id)}>Deny</button>
                  </div>
                ))}
              </div> : <p className="muted empty">No devices are waiting for approval.</p>}
            </section>
          </div>

          <section className="card">
            <p className="eyebrow">AUTHORIZE A NEW DEVICE</p>
            <h3>Open a pairing window</h3>
            <p className="muted">Verify your passkey to create a one-use token. Enter that token on the new device within 10 minutes.</p>
            <button className="button secondary" disabled={busy} onClick={() => void openPairingWindow()}>Verify & open pairing window</button>
            {pairingWindowSecret && <div className="pairing-box">
              <span className="eyebrow">ONE-USE PAIRING TOKEN</span>
              <code>{pairingWindowSecret}</code>
              <button className="text-button" onClick={() => void navigator.clipboard?.writeText(pairingWindowSecret)}>Copy token</button>
              <p className="muted">Treat this as a temporary access credential. It expires after 10 minutes or one successful request.</p>
            </div>}
          </section>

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
            <p className="muted">Use a passkey from your platform passkey manager. M1 authorizes the passkey credential; separate cryptographic device identity arrives in M2.</p>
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
            <p className="muted">An already-authorized device must open a short-lived pairing window and approve this request before a passkey can be registered. Synced passkeys are supported; M1 approval authorizes the credential, not a unique physical device.</p>
            <label>One-use pairing token<input type="password" autoComplete="off" value={pairingWindowSecret} onChange={(event) => setPairingWindowSecret(event.target.value)} placeholder="Paste token from an authorized device" /></label>
            <label>Device name<input value={deviceLabel} onChange={(event) => setDeviceLabel(event.target.value)} maxLength={48} placeholder="e.g. Android phone" /></label>
            <button className="button secondary full" disabled={busy} onClick={() => void createPairingRequest()}>Create approval request</button>
            {pairingToken && <div className="pairing-box">
              <span className="eyebrow">PAIRING COMPARISON CODE</span>
              <code>{pairingCode}</code>
              <button className="text-button" onClick={() => void navigator.clipboard?.writeText(pairingCode)}>Copy code</button>
              <p className="muted">Share this code with the approving person through a separate trusted channel. Never share the private pairing token.</p>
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
