import type {
  AdminAuditLogItem,
  ConnectionLogItem,
  DeviceConfigBundle,
  UserAccount,
  UserDevice,
  VpnNode,
} from '@vpn/shared';

const TOKEN_STORAGE_KEY = 'wg_admin_jwt';

export function getStoredAdminToken(): string | null {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredAdminToken(token: string | null): void {
  if (token) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  overrideToken?: string
): Promise<T> {
  const token = overrideToken ?? getStoredAdminToken();
  const headers: Record<string, string> = {
    ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    ...((options.headers as Record<string, string>) || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(path, {
    ...options,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !overrideToken && !path.includes('/auth/')) {
      setStoredAdminToken(null);
    }
    throw new Error(data.message || `请求失败 (${res.status})`);
  }
  return data as T;
}

export const adminApi = {
  login: (username: string, password: string, totpCode?: string) =>
    apiRequest<{
      status: 'authenticated' | 'requires_2fa_verify' | 'requires_2fa_setup';
      token?: string;
      pre2faToken?: string;
      totpEnabled?: boolean;
    }>('/api/admin/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, totpCode }),
    }),

  setup2FA: (pre2faToken: string) =>
    apiRequest<{ secret: string; otpauthUrl: string; qrCodeDataUrl: string }>(
      '/api/admin/auth/2fa/setup',
      { method: 'POST' },
      pre2faToken
    ),

  verify2FA: (pre2faToken: string, code: string) =>
    apiRequest<{ status: 'authenticated'; token: string }>(
      '/api/admin/auth/2fa/verify',
      { method: 'POST', body: JSON.stringify({ code }) },
      pre2faToken
    ),

  getDashboard: () =>
    apiRequest<{
      nodes: { total: number; online: number; maintenance: number };
      users: { total: number; active: number };
      devices: { total: number; active: number };
    }>('/api/admin/dashboard'),

  getNodes: () => apiRequest<{ nodes: VpnNode[] }>('/api/admin/nodes'),

  createNode: (payload: {
    name: string;
    region: string;
    host: string;
    wgPort: number;
    serverPublicKey?: string;
    dnsServers?: string;
    ipv6Supported?: boolean;
    egressIpv4?: string;
  }) =>
    apiRequest<{ node: VpnNode; agentToken: string }>('/api/admin/nodes', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateNode: (
    id: string,
    payload: Partial<{
      name: string;
      region: string;
      host: string;
      wgPort: number;
      isMaintenance: boolean;
      dnsServers: string;
      ipv6Supported: boolean;
      egressIpv4: string | null;
    }>
  ) =>
    apiRequest<{ node: VpnNode }>(`/api/admin/nodes/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteNode: (id: string) =>
    apiRequest<{ ok: boolean }>(`/api/admin/nodes/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getNodeCredentials: (id: string) =>
    apiRequest<{
      nodeId: string;
      agentToken: string;
      wgPort: number;
      serverPublicKey: string;
    }>(`/api/admin/nodes/${encodeURIComponent(id)}/agent-credentials`),

  getUsers: () => apiRequest<{ users: UserAccount[] }>('/api/admin/users'),

  createUser: (payload: {
    username: string;
    displayName?: string;
    password: string;
    remark?: string;
  }) =>
    apiRequest<{ user: UserAccount }>('/api/admin/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  setUserStatus: (id: string, status: 'active' | 'disabled') =>
    apiRequest<{ ok: boolean }>(`/api/admin/users/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  resetUserConfig: (id: string, newPassword?: string) =>
    apiRequest<{ ok: boolean; revokedDevices: number }>(
      `/api/admin/users/${encodeURIComponent(id)}/reset-config`,
      {
        method: 'POST',
        body: JSON.stringify(newPassword ? { newPassword } : {}),
      }
    ),

  getDevices: (userId?: string) =>
    apiRequest<{ devices: UserDevice[] }>(
      userId ? `/api/admin/devices?userId=${encodeURIComponent(userId)}` : '/api/admin/devices'
    ),

  generateDeviceConfig: (
    userId: string,
    payload: { deviceName: string; platform?: string; nodeId?: string }
  ) =>
    apiRequest<{ device: UserDevice; configBundle: DeviceConfigBundle }>(
      `/api/admin/users/${encodeURIComponent(userId)}/devices`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  getDeviceConfig: (deviceId: string, nodeId?: string) =>
    apiRequest<{ configBundle: DeviceConfigBundle }>(
      `/api/admin/devices/${encodeURIComponent(deviceId)}/config${
        nodeId ? `?nodeId=${encodeURIComponent(nodeId)}` : ''
      }`
    ),

  revokeDevice: (deviceId: string) =>
    apiRequest<{ ok: boolean }>(`/api/admin/devices/${encodeURIComponent(deviceId)}/revoke`, {
      method: 'POST',
    }),

  getConnectionLogs: () =>
    apiRequest<{ logs: ConnectionLogItem[] }>('/api/admin/logs/connections'),

  getAuditLogs: () => apiRequest<{ logs: AdminAuditLogItem[] }>('/api/admin/logs/audits'),
};
