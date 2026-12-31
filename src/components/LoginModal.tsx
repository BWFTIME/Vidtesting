import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  X,
  LogIn,
  LogOut,
  RefreshCw,
  CheckCircle,
  AlertCircle,
  User,
  Lock,
  KeyRound,
  Eye,
  EyeOff,
  Globe,
  ShieldAlert,
  Loader2,
  Terminal,
  Power,
  ShieldCheck
} from 'lucide-react';
import type { Batch, UserSession } from '../types.ts';
import { APP_ICON } from '../utils/helpers.ts';

const PROXY_STORAGE_KEY = 'l2rstudy_proxy_config';

interface StoredProxyConfig {
  enabled: boolean;
  value: string;
}

interface LoginResultInfo {
  statusCode: number | string;
  responseType: 'JSON' | '403 HTML' | 'CORS' | 'Proxy Error' | 'Network';
  snippet: string;
  note?: string;
  routeLabel?: string;
}

interface ProxyIpInfo {
  ip: string;
  country?: string;
  countryCode?: string;
  city?: string;
  mode: 'proxy' | 'direct';
}

interface LoginModalProps {
  isOpen: boolean;
  required?: boolean;
  onClose: () => void;
  session: UserSession | null;
  enrolledCount: number;
  onLoginSuccess: (payload: {
    session: UserSession;
    enrolledIds: string[];
    batches?: Batch[];
  }) => void;
  onSyncNow: () => Promise<void>;
  onLogout: () => Promise<void>;
  notice?: string | null;
  apiEndpoint?: string;
  openAdminModalSignal?: number;
}

function loadProxyConfig(): StoredProxyConfig {
  try {
    const raw = localStorage.getItem(PROXY_STORAGE_KEY);
    if (!raw) return { enabled: false, value: '' };
    const parsed = JSON.parse(raw) as Partial<StoredProxyConfig>;
    return {
      enabled: Boolean(parsed.enabled),
      value: typeof parsed.value === 'string' ? parsed.value.trim() : ''
    };
  } catch {
    return { enabled: false, value: '' };
  }
}

function saveProxyConfig(cfg: StoredProxyConfig): void {
  try {
    localStorage.setItem(PROXY_STORAGE_KEY, JSON.stringify(cfg));
  } catch {}
}

function normalizeProxyDisplay(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) return '';
  const withoutProto = trimmed.replace(/^https?:\/\//i, '').replace(/^[^@]+@/, '').replace(/\/.*$/, '');
  return withoutProto.length > 26 ? `${withoutProto.slice(0, 23)}...` : withoutProto;
}

function isValidProxyInput(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  if (/^[\w.-]+:\d{1,5}$/.test(trimmed)) return true;
  try {
    const u = new URL(trimmed);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

function formatCooldown(secs: number): string {
  const clamped = Math.max(0, Math.floor(secs));
  const m = Math.floor(clamped / 60);
  const s = clamped % 60;
  return m > 0 ? `${m}m ${String(s).padStart(2, '0')}s` : `${s}s`;
}

function detectResponseType(
  status: number,
  contentType: string,
  bodyText: string,
  proxyActive: boolean,
  isNetworkErr = false
): LoginResultInfo['responseType'] {
  if (isNetworkErr) {
    return proxyActive ? 'Proxy Error' : 'CORS';
  }
  const ct = contentType.toLowerCase();
  const isHtml =
    ct.includes('text/html') || /^\s*(<!doctype html|<html)/i.test(bodyText);
  if (status === 403 && isHtml) return '403 HTML';
  if (isHtml && /cloudflare|attention required|cf-error/i.test(bodyText)) {
    return '403 HTML';
  }
  if (ct.includes('application/json')) {
    try {
      const parsed = JSON.parse(bodyText) as { cloudflareBlocked?: boolean; proxyError?: boolean };
      if (parsed.proxyError) return 'Proxy Error';
      if (parsed.cloudflareBlocked) return '403 HTML';
      return 'JSON';
    } catch {
      return 'JSON';
    }
  }
  try {
    JSON.parse(bodyText);
    return 'JSON';
  } catch {
    return proxyActive ? 'Proxy Error' : status === 403 ? '403 HTML' : 'Network';
  }
}

export const LoginModal: React.FC<LoginModalProps> = ({
  isOpen,
  required = false,
  onClose,
  session,
  enrolledCount,
  onLoginSuccess,
  onSyncNow,
  onLogout,
  notice = null,
  apiEndpoint = '/api/auth/login',
  openAdminModalSignal = 0
}) => {
  const [loginId, setLoginId] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [preAuthToken, setPreAuthToken] = useState<string | null>(null);
  const [otp, setOtp] = useState('');
  const [loggingIn, setLoggingIn] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [status, setStatus] = useState<{ type: 'info' | 'success' | 'error'; msg: string } | null>(null);

  // Proxy settings state (only populated & rendered after server verification)
  const [proxyInput, setProxyInput] = useState<string>('');
  const [activeProxy, setActiveProxy] = useState<string>('');
  const [proxyEnabled, setProxyEnabled] = useState<boolean>(false);
  const [serverDisplay, setServerDisplay] = useState<string>('');
  const [serverHasAuth, setServerHasAuth] = useState<boolean>(false);
  const [proxyBusy, setProxyBusy] = useState<boolean>(false);
  const [proxySavedHint, setProxySavedHint] = useState<{ ok: boolean; text: string } | null>(null);
  const [activeIpInfo, setActiveIpInfo] = useState<ProxyIpInfo | null>(null);
  const [resultBox, setResultBox] = useState<LoginResultInfo | null>(null);

  // Hidden admin verification state
  const [adminUnlocked, setAdminUnlocked] = useState<boolean>(false);
  const [adminConfigured, setAdminConfigured] = useState<boolean>(true);
  const [adminCooldownSecs, setAdminCooldownSecs] = useState<number>(0);
  const [showAdminModal, setShowAdminModal] = useState<boolean>(false);
  const [adminId, setAdminId] = useState<string>('');
  const [adminPassword, setAdminPassword] = useState<string>('');
  const [showAdminPassword, setShowAdminPassword] = useState<boolean>(false);
  const [adminBusy, setAdminBusy] = useState<boolean>(false);
  const [adminError, setAdminError] = useState<string | null>(null);

  const logoClicksRef = useRef<number[]>([]);
  const lastSignalRef = useRef<number>(openAdminModalSignal);

  const loadProtectedProxyConfig = useCallback(async () => {
    try {
      const res = await fetch('/api/proxy/config', {
        credentials: 'same-origin',
        cache: 'no-store'
      });
      if (res.status === 401) {
        setAdminUnlocked(false);
        return;
      }
      if (!res.ok) return;
      const data = (await res.json()) as {
        ok?: boolean;
        enabled?: boolean;
        display?: string;
        hasAuth?: boolean;
      };
      const local = loadProxyConfig();
      setServerDisplay(data.display || '');
      setServerHasAuth(Boolean(data.hasAuth));
      if (data.display) {
        setProxyEnabled(Boolean(data.enabled));
        setActiveProxy(local.value || data.display);
        setProxyInput((prev) => prev || local.value || data.display || '');
      } else {
        setProxyEnabled(Boolean(data.enabled));
        if (local.enabled && local.value) {
          setActiveProxy(local.value);
          setProxyInput((prev) => prev || local.value);
        }
      }
    } catch {}
  }, []);

  const fetchAdminStatus = useCallback(async (): Promise<{
    configured: boolean;
    cooldownSecs: number;
  } | null> => {
    try {
      const res = await fetch('/api/proxy/admin/status', {
        credentials: 'same-origin',
        cache: 'no-store'
      });
      if (!res.ok) return null;
      const data = (await res.json()) as {
        ok?: boolean;
        configured?: boolean;
        cooldownSecs?: number;
      };
      const configured = data.configured !== false;
      const cooldownSecs = Number(data.cooldownSecs) || 0;
      setAdminConfigured(configured);
      setAdminCooldownSecs(cooldownSecs);
      return { configured, cooldownSecs };
    } catch {
      return null;
    }
  }, []);

  const resetLocalProxyAdminState = useCallback(() => {
    setAdminUnlocked(false);
    setShowAdminModal(false);
    setAdminPassword('');
    setShowAdminPassword(false);
    setAdminError(null);
    setResultBox(null);
    setProxyInput('');
    setActiveProxy('');
    setProxyEnabled(false);
    setServerDisplay('');
    setServerHasAuth(false);
    setProxySavedHint(null);
    setActiveIpInfo(null);
  }, []);

  const handleSafeClose = useCallback(() => {
    if (adminUnlocked) {
      fetch('/api/proxy/admin/lock', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        }
      }).catch(() => {});
    }
    resetLocalProxyAdminState();
    onClose();
  }, [adminUnlocked, resetLocalProxyAdminState, onClose]);

  const openAdminVerification = useCallback(async () => {
    setAdminError(null);
    setAdminPassword('');
    setShowAdminPassword(false);
    if (adminUnlocked) {
      await loadProtectedProxyConfig();
      return;
    }
    // Always open the ID & Password verification modal — never auto-unlock from a prior session cookie
    await fetchAdminStatus();
    setShowAdminModal(true);
  }, [adminUnlocked, fetchAdminStatus, loadProtectedProxyConfig]);

  useEffect(() => {
    if (isOpen || required) {
      setStatus(!session && notice ? { type: 'error', msg: notice } : null);
      setPreAuthToken(null);
      setOtp('');
    } else {
      resetLocalProxyAdminState();
    }
  }, [isOpen, required, notice, session, resetLocalProxyAdminState]);

  // Trigger from Navbar triple-click
  useEffect(() => {
    if (openAdminModalSignal > 0 && openAdminModalSignal !== lastSignalRef.current) {
      lastSignalRef.current = openAdminModalSignal;
      void openAdminVerification();
    }
  }, [openAdminModalSignal, openAdminVerification]);

  // Cooldown countdown inside admin modal
  useEffect(() => {
    if (adminCooldownSecs <= 0) return;
    const timer = window.setInterval(() => {
      setAdminCooldownSecs((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [adminCooldownSecs]);

  if (!isOpen && !required) return null;

  const handleHeaderLogoClick = () => {
    const now = Date.now();
    const recent = logoClicksRef.current.filter((ts) => now - ts < 3000);
    recent.push(now);
    if (recent.length >= 3) {
      logoClicksRef.current = [];
      void openAdminVerification();
      return;
    }
    logoClicksRef.current = recent;
  };

  const handleAdminSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (adminCooldownSecs > 0) return;
    const trimmedId = adminId.trim();
    if (!trimmedId || !adminPassword) {
      setAdminError('Enter both ID and password.');
      return;
    }

    setAdminBusy(true);
    setAdminError(null);
    const endpoint = adminConfigured ? '/api/proxy/admin/unlock' : '/api/proxy/admin/setup';
    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify({ id: trimmedId, password: adminPassword })
      });
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        unlocked?: boolean;
        configured?: boolean;
        needsSetup?: boolean;
        cooldownSecs?: number;
        msg?: string;
      };

      if (res.status === 409 && data.needsSetup) {
        setAdminConfigured(false);
        setAdminError('Complete initial setup with your ID and password.');
        return;
      }

      if (res.status === 429) {
        const secs = Number(data.cooldownSecs) || 300;
        setAdminCooldownSecs(secs);
        setAdminError(data.msg || `Too many failed attempts. Wait ${formatCooldown(secs)}.`);
        return;
      }

      if (!res.ok || !data.ok) {
        setAdminError(data.msg || 'Invalid credentials.');
        return;
      }

      setAdminPassword('');
      setShowAdminPassword(false);
      setAdminConfigured(true);
      setAdminUnlocked(true);
      setAdminCooldownSecs(0);
      setShowAdminModal(false);
      await loadProtectedProxyConfig();
    } catch {
      setAdminError('Unable to verify right now. Please try again.');
    } finally {
      setAdminBusy(false);
    }
  };

  const handleLockProxyPanel = async () => {
    setProxyBusy(true);
    try {
      await fetch('/api/proxy/admin/lock', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        }
      });
    } catch {}
    setAdminUnlocked(false);
    setShowAdminModal(false);
    setResultBox(null);
    setProxyInput('');
    setActiveProxy('');
    setProxyEnabled(false);
    setServerDisplay('');
    setServerHasAuth(false);
    setProxySavedHint(null);
    setActiveIpInfo(null);
    setAdminPassword('');
    setAdminError(null);
    setProxyBusy(false);
  };

  const persistLocalProxy = (enabled: boolean, value: string) => {
    const clean = value.trim();
    setProxyEnabled(enabled);
    setActiveProxy(clean);
    saveProxyConfig({ enabled, value: clean });
  };

  const runProxyIpTest = async (enabled: boolean, proxyValue: string) => {
    try {
      const res = await fetch('/api/proxy/test', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify({
          enabled,
          ...(enabled && proxyValue ? { proxy: proxyValue } : {})
        })
      });
      if (res.status === 401) {
        setAdminUnlocked(false);
        return;
      }
      const rawText = await res.text().catch(() => '');
      let data: {
        ok?: boolean;
        ip?: string;
        country?: string;
        countryCode?: string;
        city?: string;
        mode?: 'proxy' | 'direct';
        proxyDisplay?: string;
        msg?: string;
        proxyError?: boolean;
      } = {};
      try {
        data = JSON.parse(rawText) as typeof data;
      } catch {}

      if (res.ok && data.ok && data.ip) {
        setActiveIpInfo({
          ip: data.ip,
          country: data.country,
          countryCode: data.countryCode,
          city: data.city,
          mode: data.mode || (enabled ? 'proxy' : 'direct')
        });
        const loc = [data.city, data.country].filter(Boolean).join(', ');
        setProxySavedHint({
          ok: true,
          text: `Active IP: ${data.ip}${loc ? ` (${loc})` : ''}`
        });
        setResultBox({
          statusCode: res.status,
          responseType: 'JSON',
          routeLabel: enabled && data.proxyDisplay ? `Proxy: ${data.proxyDisplay}` : 'Direct',
          snippet: rawText.slice(0, 300)
        });
      } else {
        setActiveIpInfo(null);
        setProxySavedHint({
          ok: false,
          text: data.msg || 'Proxy check failed. Try another IP:PORT.'
        });
        setResultBox({
          statusCode: res.status,
          responseType: data.proxyError ? 'Proxy Error' : 'JSON',
          routeLabel: enabled && proxyValue ? `Proxy: ${normalizeProxyDisplay(proxyValue)}` : 'Direct',
          snippet: rawText.slice(0, 300) || '(empty response)',
          note: enabled
            ? 'If proxy is dead or requires auth, enter another working IP:PORT or http://user:pass@ip:port.'
            : undefined
        });
      }
    } catch (err: unknown) {
      setActiveIpInfo(null);
      setProxySavedHint({ ok: false, text: 'Could not reach server to test proxy.' });
      setResultBox({
        statusCode: 'ERR',
        responseType: enabled ? 'Proxy Error' : 'CORS',
        routeLabel: enabled && proxyValue ? `Proxy: ${normalizeProxyDisplay(proxyValue)}` : 'Direct',
        snippet: ((err as Error)?.message || 'Network error').slice(0, 300),
        note: 'Browser cannot use raw IP:PORT directly — route via backend/relay'
      });
    }
  };

  const applyProxyToServer = async (enabled: boolean, candidate?: string) => {
    const clean = candidate !== undefined ? candidate.trim() : undefined;
    const bodyObj: Record<string, unknown> = { enabled };
    if (clean !== undefined) {
      // Avoid overwriting server-side authenticated proxy with masked ip:port display
      const isMaskedDisplay = serverHasAuth && serverDisplay && clean === serverDisplay && !clean.includes('@');
      if (!isMaskedDisplay) {
        bodyObj.proxy = clean;
      }
    }
    setProxyBusy(true);
    setProxySavedHint({ ok: true, text: enabled ? 'Switching proxy & checking IP...' : 'Switching to Direct...' });
    try {
      const res = await fetch('/api/proxy/config', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify(bodyObj)
      });
      if (res.status === 401) {
        setAdminUnlocked(false);
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        enabled?: boolean;
        display?: string;
        hasAuth?: boolean;
        msg?: string;
      };
      if (!res.ok || !data.ok) {
        setProxySavedHint({ ok: false, text: data.msg || 'Failed to apply proxy.' });
        return;
      }
      setServerDisplay(data.display || '');
      setServerHasAuth(Boolean(data.hasAuth));
      const persistedVal = typeof bodyObj.proxy === 'string' ? bodyObj.proxy : activeProxy || data.display || '';
      persistLocalProxy(Boolean(data.enabled), persistedVal);
      await runProxyIpTest(Boolean(data.enabled), typeof bodyObj.proxy === 'string' ? bodyObj.proxy : '');
    } catch {
      setProxySavedHint({ ok: false, text: 'Network error while updating proxy.' });
    } finally {
      setProxyBusy(false);
    }
  };

  const handleApplyProxy = () => {
    const clean = proxyInput.trim();
    if (!clean) {
      void applyProxyToServer(false, '');
      return;
    }
    if (!isValidProxyInput(clean)) {
      setProxySavedHint({ ok: false, text: 'Use IP:PORT or http://ip:port' });
      return;
    }
    void applyProxyToServer(true, clean);
  };

  const handleToggleProxy = () => {
    const nextEnabled = !proxyEnabled;
    const candidate = (proxyInput.trim() || activeProxy).trim();
    if (nextEnabled && !candidate) {
      setProxySavedHint({ ok: false, text: 'Enter a proxy first' });
      return;
    }
    if (nextEnabled && !isValidProxyInput(candidate)) {
      setProxySavedHint({ ok: false, text: 'Use IP:PORT or http://ip:port' });
      return;
    }
    void applyProxyToServer(nextEnabled, candidate);
  };

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedId = loginId.trim();
    if (!trimmedId || !password) {
      setStatus({ type: 'error', msg: 'Please enter both your Vidyagram ID and password.' });
      return;
    }

    // Only allow proxy overrides when the proxy panel is unlocked
    const typedProxy = adminUnlocked ? proxyInput.trim() : '';
    const proxyValue = adminUnlocked ? typedProxy || activeProxy.trim() : '';
    const usingProxy = adminUnlocked && proxyEnabled && Boolean(proxyValue);
    const isMaskedServerDisplay =
      usingProxy && serverHasAuth && Boolean(serverDisplay) && proxyValue === serverDisplay && !proxyValue.includes('@');

    if (usingProxy && !isMaskedServerDisplay && !isValidProxyInput(proxyValue)) {
      setStatus({ type: 'error', msg: 'Invalid proxy format. Use IP:PORT or http://ip:port.' });
      return;
    }

    setLoggingIn(true);
    setResultBox(null);
    setStatus({
      type: 'info',
      msg: usingProxy
        ? `Signing in via proxy ${normalizeProxyDisplay(proxyValue)}...`
        : 'Signing in to Vidyagram...'
    });

    try {
      const payload: Record<string, unknown> = {
        id: trimmedId,
        loginId: trimmedId,
        password
      };
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest'
      };

      if (adminUnlocked) {
        payload.proxyEnabled = usingProxy;
        if (usingProxy && !isMaskedServerDisplay) {
          payload.proxy = proxyValue;
          headers['X-Proxy-Config'] = proxyValue;
          setActiveProxy(proxyValue);
          saveProxyConfig({ enabled: true, value: proxyValue });
        }
      }

      const res = await fetch(apiEndpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers,
        body: JSON.stringify(payload)
      });

      const contentType = res.headers.get('content-type') || '';
      const rawText = await res.text().catch(() => '');
      const snippet = rawText.slice(0, 300) || '(empty response)';

      let data: {
        success?: boolean;
        requiresOtp?: boolean;
        preAuthToken?: string;
        cloudflareBlocked?: boolean;
        proxyError?: boolean;
        proxyUsed?: string;
        msg?: string;
        error?: string;
        session?: UserSession;
        enrolledIds?: string[];
        batches?: Batch[];
      } = {};
      try {
        data = JSON.parse(rawText) as typeof data;
      } catch {}

      if (adminUnlocked) {
        const detectedType = detectResponseType(res.status, contentType, rawText, usingProxy, false);
        const routeLabel = data.proxyUsed
          ? data.proxyUsed === 'Direct'
            ? 'Direct'
            : `Proxy: ${data.proxyUsed}`
          : usingProxy
          ? `Proxy: ${normalizeProxyDisplay(proxyValue)}`
          : 'Direct';

        setResultBox({
          statusCode: res.status,
          responseType: data.proxyError ? 'Proxy Error' : detectedType,
          routeLabel,
          snippet,
          note: data.cloudflareBlocked
            ? usingProxy
              ? 'This proxy IP was blocked by Cloudflare — switch to another Indian proxy and click Apply Proxy.'
              : 'This server IP was blocked by Cloudflare — enter a working Indian IP:PORT proxy above and click Apply Proxy.'
            : undefined
        });
      }

      if (res.status === 503) {
        setStatus({
          type: 'error',
          msg: data.msg || 'Service is temporarily unavailable. Please wait a moment and try again.'
        });
        return;
      }

      if (data.requiresOtp && data.preAuthToken) {
        setPreAuthToken(data.preAuthToken);
        setStatus({
          type: 'info',
          msg: data.msg || 'Enter the 4-digit OTP sent to your registered mobile.'
        });
        return;
      }

      if (!res.ok || !data.success || !data.session) {
        if (adminUnlocked) {
          const isServerOrBlock =
            Boolean(data.cloudflareBlocked) ||
            Boolean(data.proxyError) ||
            res.status === 502 ||
            res.status === 429 ||
            res.status === 403;
          setStatus({
            type: 'error',
            msg:
              data.msg ||
              data.error ||
              (isServerOrBlock
                ? 'Request blocked or proxy failed. Try another Indian IP:PORT proxy.'
                : 'Invalid Vidyagram ID or password.')
          });
        } else {
          setStatus({
            type: 'error',
            msg:
              data.msg ||
              data.error ||
              (res.status === 401
                ? 'Invalid Vidyagram ID or password.'
                : 'Unable to sign in right now. Please try again.')
          });
        }
        return;
      }

      setPassword('');
      setShowPassword(false);
      onLoginSuccess({
        session: data.session,
        enrolledIds: Array.isArray(data.enrolledIds) ? data.enrolledIds : [],
        batches: Array.isArray(data.batches) ? data.batches : undefined
      });
      setStatus({ type: 'success', msg: 'Logged in! Loading your batches...' });
      if (!required) {
        setTimeout(() => onClose(), 350);
      }
    } catch (err: unknown) {
      if (adminUnlocked) {
        const errMsg = (err as Error)?.message || 'Network or CORS error while connecting.';
        setResultBox({
          statusCode: 'ERR',
          responseType: usingProxy ? 'Proxy Error' : 'CORS',
          routeLabel: usingProxy ? `Proxy: ${normalizeProxyDisplay(proxyValue)}` : 'Direct',
          snippet: errMsg.slice(0, 300),
          note: 'Browser cannot use raw IP:PORT directly — route via backend/relay'
        });
      }
      setStatus({ type: 'error', msg: 'Unable to connect right now. Please try again.' });
    } finally {
      setLoggingIn(false);
    }
  };

  const handleOtpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedOtp = otp.trim();
    if (!cleanedOtp || !preAuthToken) {
      setStatus({ type: 'error', msg: 'Please enter the 4-digit OTP.' });
      return;
    }

    setLoggingIn(true);
    setStatus({ type: 'info', msg: 'Verifying OTP...' });
    try {
      const res = await fetch('/api/auth/verify_otp', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest'
        },
        body: JSON.stringify({
          otp: cleanedOtp,
          preAuthToken,
          loginId: loginId.trim()
        })
      });

      const contentType = res.headers.get('content-type') || '';
      const rawText = await res.text().catch(() => '');
      let data: {
        success?: boolean;
        msg?: string;
        session?: UserSession;
        enrolledIds?: string[];
        batches?: Batch[];
      } = {};
      try {
        data = JSON.parse(rawText) as typeof data;
      } catch {}

      if (adminUnlocked) {
        setResultBox({
          statusCode: res.status,
          responseType: detectResponseType(res.status, contentType, rawText, false, false),
          routeLabel: proxyEnabled && activeProxy ? `Proxy: ${normalizeProxyDisplay(activeProxy)}` : 'Direct',
          snippet: rawText.slice(0, 300) || '(empty response)'
        });
      }

      if (res.status === 503) {
        setStatus({
          type: 'error',
          msg: data.msg || 'Service is temporarily unavailable. Please try again in a moment.'
        });
        return;
      }

      if (!res.ok || !data.success || !data.session) {
        setStatus({ type: 'error', msg: data.msg || 'Wrong OTP. Please try again.' });
        return;
      }

      setPreAuthToken(null);
      setOtp('');
      onLoginSuccess({
        session: data.session,
        enrolledIds: Array.isArray(data.enrolledIds) ? data.enrolledIds : [],
        batches: Array.isArray(data.batches) ? data.batches : undefined
      });
      setStatus({ type: 'success', msg: 'Logged in! Loading your batches...' });
      if (!required) {
        setTimeout(() => onClose(), 350);
      }
    } catch (err: unknown) {
      if (adminUnlocked) {
        setResultBox({
          statusCode: 'ERR',
          responseType: 'CORS',
          snippet: ((err as Error)?.message || 'Network error while verifying OTP.').slice(0, 300)
        });
      }
      setStatus({ type: 'error', msg: 'Unable to verify OTP right now. Please try again.' });
    } finally {
      setLoggingIn(false);
    }
  };

  const handleManualSync = async () => {
    setSyncing(true);
    setStatus(null);
    try {
      await onSyncNow();
      setStatus({ type: 'success', msg: 'Your batches refreshed from Vidyagram.' });
    } catch (err: unknown) {
      const e = err as Error;
      setStatus({ type: 'error', msg: e.message || 'Could not refresh batches right now.' });
    } finally {
      setSyncing(false);
    }
  };

  const handleLogoutClick = async () => {
    setLoggingOut(true);
    try {
      await onLogout();
      setPassword('');
      setPreAuthToken(null);
      setOtp('');
      setResultBox(null);
      setAdminUnlocked(false);
      setShowAdminModal(false);
      setAdminPassword('');
      setAdminError(null);
      setProxyInput('');
      setActiveProxy('');
      setProxyEnabled(false);
      setServerDisplay('');
      setServerHasAuth(false);
      setProxySavedHint(null);
      setActiveIpInfo(null);
      setStatus({ type: 'info', msg: 'Logged out.' });
    } finally {
      setLoggingOut(false);
    }
  };

  const proxyStatusLabel =
    proxyEnabled && activeProxy
      ? `Proxy: ${normalizeProxyDisplay(activeProxy)}`
      : 'Direct';

  const cardContent = (
    <div className="relative w-full max-w-md z-10 space-y-3">
      {/* Main Neon-Bordered Login Card */}
      <div className="relative rounded-3xl p-[1px] bg-gradient-to-br from-cyan-400/70 via-blue-500/40 to-fuchsia-500/60 shadow-[0_0_40px_-10px_rgba(34,211,238,0.35),0_0_60px_-20px_rgba(192,132,252,0.3)]">
        <div className="relative bg-[#090c14] rounded-[23px] p-6 sm:p-7 overflow-hidden">
          <div className="pointer-events-none absolute -top-24 -right-24 w-48 h-48 rounded-full bg-cyan-500/10 blur-3xl" />
          <div className="pointer-events-none absolute -bottom-24 -left-24 w-48 h-48 rounded-full bg-fuchsia-500/10 blur-3xl" />

          {!required && (
            <button
              onClick={handleSafeClose}
              className="absolute top-4 right-4 p-2 text-zinc-400 hover:text-white rounded-full bg-white/5 hover:bg-white/10 transition-colors z-10"
              aria-label="Close"
            >
              <X className="w-4 h-4" />
            </button>
          )}

          {/* Brand Header (silent 3-click trigger in 3s) */}
          <div className="relative flex items-center mb-5">
            <button
              type="button"
              onClick={handleHeaderLogoClick}
              className="flex items-center gap-3 text-left focus:outline-none select-none touch-manipulation"
            >
              <div className="w-10 h-10 rounded-xl overflow-hidden bg-white/10 ring-1 ring-cyan-400/40 shadow-[0_0_16px_rgba(34,211,238,0.25)] shrink-0">
                <img
                  src={APP_ICON}
                  alt="L2R STUDY"
                  className="w-full h-full object-cover pointer-events-none"
                  referrerPolicy="no-referrer"
                  onError={(e) => {
                    (e.target as HTMLElement).style.display = 'none';
                  }}
                />
              </div>
              <div>
                <span className="font-heading font-extrabold text-base tracking-[0.18em] text-[#f3d18d] uppercase block leading-none">
                  L2R STUDY
                </span>
                <span className="text-[11px] text-cyan-300/80 tracking-wide">
                  Vidyagram Secure Login
                </span>
              </div>
            </button>
          </div>

          <div className="relative mb-4">
            <h2 className="text-xl font-bold text-white font-heading">
              {session ? 'Account & Session' : preAuthToken ? 'Verify Login OTP' : 'Sign In to Vidyagram'}
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              {session
                ? 'This device stays signed in until you click Logout.'
                : preAuthToken
                ? 'Enter the one-time verification code sent to your mobile.'
                : 'Enter your ID (mobile or email) and password to access your batches.'}
            </p>
          </div>

          {status && (
            <div
              className={`relative mb-4 px-3.5 py-2.5 rounded-xl text-xs flex items-start gap-2 border ${
                status.type === 'error'
                  ? 'bg-rose-500/10 text-rose-300 border-rose-500/35'
                  : status.type === 'success'
                  ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/35'
                  : 'bg-cyan-500/10 text-cyan-200 border-cyan-500/30'
              }`}
            >
              {status.type === 'error' ? (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              ) : (
                <CheckCircle className="w-4 h-4 shrink-0 mt-0.5" />
              )}
              <span className="leading-relaxed">{status.msg}</span>
            </div>
          )}

          {session ? (
            <div className="relative space-y-4">
              <div className="bg-[#111624] border border-cyan-500/20 rounded-2xl p-4 space-y-2.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-zinc-400">Account</span>
                  <span className="text-white font-semibold">{session.firstName || session.loginId}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-zinc-400">Vidyagram ID</span>
                  <span className="text-zinc-300 font-mono text-[11px]">{session.userId}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-zinc-400">Saved Batches</span>
                  <span className="text-emerald-400 font-semibold">{enrolledCount}</span>
                </div>
                {adminUnlocked && (
                  <div className="flex items-center justify-between">
                    <span className="text-zinc-400">Route</span>
                    <span className="text-cyan-300 font-mono text-[11px]">{proxyStatusLabel}</span>
                  </div>
                )}
              </div>

              <div className="flex flex-col sm:flex-row gap-2.5">
                <button
                  type="button"
                  onClick={handleManualSync}
                  disabled={syncing}
                  className="flex-1 py-3 px-4 rounded-xl bg-gradient-to-r from-cyan-400 to-blue-500 hover:from-cyan-300 hover:to-blue-400 text-[#050811] text-xs font-bold flex items-center justify-center gap-2 transition-all disabled:opacity-60"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
                  <span>{syncing ? 'Refreshing...' : 'Refresh My Batches'}</span>
                </button>

                <button
                  type="button"
                  onClick={handleLogoutClick}
                  disabled={loggingOut}
                  className="py-3 px-4 rounded-xl bg-white/5 hover:bg-white/10 text-zinc-200 border border-white/10 text-xs font-semibold flex items-center justify-center gap-2 transition-colors disabled:opacity-60"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>{loggingOut ? 'Logging out...' : 'Logout'}</span>
                </button>
              </div>
            </div>
          ) : preAuthToken ? (
            <form onSubmit={handleOtpSubmit} className="relative space-y-4">
              <div>
                <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                  Verification OTP
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-cyan-400/70 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    inputMode="numeric"
                    placeholder="Enter 4-digit OTP"
                    value={otp}
                    onChange={(e) => setOtp(e.target.value)}
                    className="w-full bg-[#101522] border border-cyan-500/25 text-white text-sm rounded-xl pl-10 pr-3 py-2.5 placeholder:text-zinc-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400/40"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loggingIn}
                className="w-full py-3 px-4 rounded-xl bg-gradient-to-r from-cyan-400 to-blue-500 hover:from-cyan-300 hover:to-blue-400 text-[#050811] font-bold text-sm flex items-center justify-center gap-2 transition-all shadow-[0_0_20px_-6px_rgba(34,211,238,0.6)] disabled:opacity-60"
              >
                {loggingIn ? <Loader2 className="w-4 h-4 animate-spin" /> : <LogIn className="w-4 h-4" />}
                <span>{loggingIn ? 'Verifying...' : 'Verify & Login'}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setPreAuthToken(null);
                  setOtp('');
                  setStatus(null);
                }}
                className="w-full py-2 text-xs text-zinc-400 hover:text-cyan-300 transition-colors"
              >
                ← Back to ID &amp; Password
              </button>
            </form>
          ) : (
            <form onSubmit={handleLoginSubmit} className="relative space-y-3.5">
              <div>
                <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                  ID / Mobile / Email
                </label>
                <div className="relative">
                  <User className="w-4 h-4 text-cyan-400/70 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    autoComplete="username"
                    placeholder="Enter mobile number or email"
                    value={loginId}
                    onChange={(e) => setLoginId(e.target.value)}
                    className="w-full bg-[#101522] border border-white/10 text-white text-sm rounded-xl pl-10 pr-3 py-2.5 placeholder:text-zinc-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-zinc-300 mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-cyan-400/70 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="current-password"
                    placeholder="Enter your password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full bg-[#101522] border border-white/10 text-white text-sm rounded-xl pl-10 pr-10 py-2.5 placeholder:text-zinc-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400/40 transition-colors"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-cyan-300 transition-colors"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={loggingIn || proxyBusy}
                className="w-full py-3 px-4 rounded-xl bg-gradient-to-r from-cyan-400 via-blue-500 to-fuchsia-500 hover:brightness-110 text-[#050811] font-extrabold text-sm flex items-center justify-center gap-2 transition-all shadow-[0_0_24px_-6px_rgba(34,211,238,0.65)] disabled:opacity-60"
              >
                {loggingIn ? <Loader2 className="w-4 h-4 animate-spin" /> : <LogIn className="w-4 h-4" />}
                <span>{loggingIn ? 'Logging in...' : 'Login'}</span>
              </button>
            </form>
          )}

          {/* Hidden Change Proxy Section — rendered ONLY after server-verified unlock */}
          {adminUnlocked && (
            <div className="relative pt-3.5 mt-4 border-t border-white/[0.08] space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-zinc-300">
                  <Globe className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Change Proxy</span>
                </div>

                <span
                  className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-mono border max-w-[210px] truncate ${
                    proxyEnabled && activeProxy
                      ? 'bg-cyan-500/15 text-cyan-200 border-cyan-400/40'
                      : 'bg-white/5 text-zinc-400 border-white/10'
                  }`}
                  title={proxyEnabled && activeProxy ? `Proxy: ${activeProxy}` : 'Direct connection'}
                >
                  <span
                    className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                      proxyEnabled && activeProxy ? 'bg-cyan-400 shadow-[0_0_6px_#22d3ee]' : 'bg-zinc-500'
                    }`}
                  />
                  <span className="truncate">{proxyStatusLabel}</span>
                </span>
              </div>

              <div className="flex items-center gap-2">
                <input
                  type="text"
                  placeholder="IP:PORT or http://user:pass@ip:port"
                  value={proxyInput}
                  onChange={(e) => setProxyInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      handleApplyProxy();
                    }
                  }}
                  className="flex-1 min-w-0 bg-[#101522] border border-white/10 text-zinc-100 text-xs font-mono rounded-lg px-2.5 py-2 placeholder:text-zinc-500 focus:outline-none focus:border-cyan-400/70"
                />
                <button
                  type="button"
                  onClick={handleApplyProxy}
                  disabled={proxyBusy}
                  className="shrink-0 px-3 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-400/35 text-[11px] font-semibold transition-colors whitespace-nowrap disabled:opacity-60 flex items-center gap-1"
                >
                  {proxyBusy && <Loader2 className="w-3 h-3 animate-spin" />}
                  <span>Apply Proxy</span>
                </button>
                <button
                  type="button"
                  onClick={handleToggleProxy}
                  disabled={proxyBusy}
                  aria-pressed={proxyEnabled}
                  title={proxyEnabled ? 'Turn Proxy OFF (Direct)' : 'Turn Proxy ON'}
                  className={`shrink-0 px-2.5 py-2 rounded-lg border text-[11px] font-bold flex items-center gap-1 transition-colors disabled:opacity-60 ${
                    proxyEnabled
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-400/40'
                      : 'bg-white/5 text-zinc-400 border-white/10 hover:text-zinc-200'
                  }`}
                >
                  <Power className="w-3 h-3" />
                  <span>{proxyEnabled ? 'ON' : 'OFF'}</span>
                </button>
              </div>

              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0 flex-1">
                  {proxySavedHint && (
                    <p
                      className={`text-[11px] leading-tight truncate ${
                        proxySavedHint.ok ? 'text-emerald-300' : 'text-amber-300'
                      }`}
                    >
                      {proxySavedHint.text}
                    </p>
                  )}
                  {!proxySavedHint && activeIpInfo && (
                    <p className="text-[11px] text-zinc-400 font-mono leading-tight truncate">
                      IP: {activeIpInfo.ip}
                      {activeIpInfo.country ? ` · ${activeIpInfo.country}` : ''}
                    </p>
                  )}
                </div>

                <button
                  type="button"
                  onClick={handleLockProxyPanel}
                  disabled={proxyBusy}
                  className="shrink-0 px-2.5 py-1 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 text-[10.5px] font-semibold flex items-center gap-1 transition-colors disabled:opacity-60"
                >
                  <Lock className="w-3 h-3" />
                  <span>Lock / Hide Proxy</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Compact Response / Result Box — shown ONLY when unlocked */}
      {adminUnlocked && resultBox && (
        <div className="rounded-2xl p-[1px] bg-gradient-to-r from-cyan-500/30 via-white/10 to-fuchsia-500/30">
          <div className="bg-[#090c14] rounded-[15px] p-3.5 text-xs space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-zinc-300 font-semibold">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>Response</span>
                {resultBox.routeLabel && (
                  <span className="text-[10px] font-mono text-zinc-500 truncate max-w-[140px]">
                    ({resultBox.routeLabel})
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <span
                  className={`px-2 py-0.5 rounded-md font-mono text-[10px] font-bold border ${
                    typeof resultBox.statusCode === 'number' && resultBox.statusCode >= 200 && resultBox.statusCode < 300
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                      : 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                  }`}
                >
                  {resultBox.statusCode}
                </span>
                <span className="px-2 py-0.5 rounded-md font-mono text-[10px] bg-white/5 text-cyan-200 border border-white/10">
                  {resultBox.responseType}
                </span>
              </div>
            </div>

            <pre className="bg-[#05070c] border border-white/[0.06] rounded-lg p-2.5 text-[10.5px] font-mono text-zinc-300 whitespace-pre-wrap break-all max-h-28 overflow-auto leading-relaxed">
              {resultBox.snippet}
            </pre>

            {resultBox.note && (
              <div className="flex items-start gap-1.5 text-[11px] text-amber-300/95 bg-amber-500/10 border border-amber-500/25 rounded-lg px-2.5 py-1.5">
                <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>{resultBox.note}</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );

  const adminModalOverlay = showAdminModal ? (
    <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/85 backdrop-blur-md">
      <div
        className="fixed inset-0"
        onClick={() => {
          if (!adminBusy) {
            setShowAdminModal(false);
            setAdminPassword('');
            setAdminError(null);
          }
        }}
      />
      <div className="relative z-10 w-full max-w-sm rounded-3xl p-[1px] bg-gradient-to-br from-cyan-400/60 via-blue-500/35 to-fuchsia-500/50 shadow-[0_0_40px_-10px_rgba(34,211,238,0.35)]">
        <div className="relative bg-[#090c14] rounded-[23px] p-6">
          <button
            type="button"
            onClick={() => {
              setShowAdminModal(false);
              setAdminPassword('');
              setAdminError(null);
            }}
            aria-label="Close verification"
            className="absolute top-4 right-4 p-1.5 text-zinc-400 hover:text-white rounded-full bg-white/5 hover:bg-white/10 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>

          <div className="flex items-center gap-2.5 mb-4">
            <div className="w-9 h-9 rounded-xl bg-cyan-500/15 border border-cyan-400/35 flex items-center justify-center text-cyan-300">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white font-heading leading-tight">
                {adminConfigured ? 'Verification Required' : 'First-Time Setup'}
              </h3>
              <p className="text-[11px] text-zinc-400 mt-0.5">
                {adminConfigured
                  ? 'Enter your authorized ID and password.'
                  : 'Create verification ID and password for this server.'}
              </p>
            </div>
          </div>

          {adminError && adminCooldownSecs <= 0 && (
            <div className="mb-3.5 px-3 py-2 rounded-xl bg-rose-500/10 border border-rose-500/35 text-rose-300 text-xs flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span className="leading-snug">{adminError}</span>
            </div>
          )}

          {adminCooldownSecs > 0 && (
            <div className="mb-3.5 px-3 py-2 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs">
              Locked due to failed attempts. Try again in {formatCooldown(adminCooldownSecs)}.
            </div>
          )}

          <form onSubmit={handleAdminSubmit} className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">
                User ID / Mobile
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-cyan-400/70 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  autoComplete="off"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  placeholder="Enter ID or mobile"
                  value={adminId}
                  onChange={(e) => setAdminId(e.target.value)}
                  disabled={adminBusy || adminCooldownSecs > 0}
                  className="w-full bg-[#101522] border border-white/10 text-white text-sm rounded-xl pl-9 pr-3 py-2.5 placeholder:text-zinc-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400/40 disabled:opacity-60"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-cyan-400/70 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type={showAdminPassword ? 'text' : 'password'}
                  autoComplete="off"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  placeholder="Enter password"
                  value={adminPassword}
                  onChange={(e) => setAdminPassword(e.target.value)}
                  disabled={adminBusy || adminCooldownSecs > 0}
                  className="w-full bg-[#101522] border border-white/10 text-white text-sm rounded-xl pl-9 pr-10 py-2.5 placeholder:text-zinc-500 focus:outline-none focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400/40 disabled:opacity-60"
                />
                <button
                  type="button"
                  onClick={() => setShowAdminPassword((prev) => !prev)}
                  aria-label={showAdminPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-zinc-400 hover:text-cyan-300 transition-colors"
                >
                  {showAdminPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={adminBusy || adminCooldownSecs > 0}
              className="w-full py-2.5 px-4 rounded-xl bg-gradient-to-r from-cyan-400 to-blue-500 hover:from-cyan-300 hover:to-blue-400 text-[#050811] text-sm font-bold flex items-center justify-center gap-2 transition-all disabled:opacity-60"
            >
              {adminBusy ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
              <span>
                {adminBusy
                  ? adminConfigured
                    ? 'Verifying...'
                    : 'Saving...'
                  : adminConfigured
                  ? 'Unlock'
                  : 'Save & Unlock'}
              </span>
            </button>
          </form>
        </div>
      </div>
    </div>
  ) : null;

  if (required) {
    return (
      <div className="min-h-screen w-full flex items-center justify-center p-4 page-bg">
        {cardContent}
        {adminModalOverlay}
      </div>
    );
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md">
      <div className="fixed inset-0" onClick={handleSafeClose} />
      {cardContent}
      {adminModalOverlay}
    </div>
  );
};
