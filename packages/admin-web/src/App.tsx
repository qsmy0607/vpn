import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  Edit3,
  Eye,
  EyeOff,
  KeyRound,
  Laptop,
  Lock,
  LogOut,
  Plus,
  QrCode,
  RefreshCw,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  Trash2,
  Users,
  Wrench,
  X,
} from 'lucide-react';
import type {
  AdminAuditLogItem,
  ConnectionLogItem,
  DeviceConfigBundle,
  UserAccount,
  UserDevice,
  VpnNode,
} from '@vpn/shared';
import { adminApi, getStoredAdminToken, setStoredAdminToken } from './api';

type TabKey = 'nodes' | 'users' | 'connections' | 'audits';

const REGION_PRESETS = ['香港', '日本', '新加坡', '美国', '欧洲'];

export default function App() {
  const [authed, setAuthed] = useState<boolean>(() => Boolean(getStoredAdminToken()));
  const [authStage, setAuthStage] = useState<'login' | '2fa_setup' | '2fa_verify'>('login');
  const [pre2faToken, setPre2faToken] = useState<string>('');
  const [totpSetupInfo, setTotpSetupInfo] = useState<{
    secret: string;
    qrCodeDataUrl: string;
  } | null>(null);
  const [loginForm, setLoginForm] = useState({ username: 'admin', password: '', code: '' });
  const [showAdminPwd, setShowAdminPwd] = useState<boolean>(false);
  const [showCreateUserPwd, setShowCreateUserPwd] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string>('');
  const [busy, setBusy] = useState<boolean>(false);

  const [activeTab, setActiveTab] = useState<TabKey>('nodes');
  const [toast, setToast] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [stats, setStats] = useState({
    nodes: { total: 0, online: 0, maintenance: 0 },
    users: { total: 0, active: 0 },
    devices: { total: 0, active: 0 },
  });
  const [nodes, setNodes] = useState<VpnNode[]>([]);
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [devices, setDevices] = useState<UserDevice[]>([]);
  const [connLogs, setConnLogs] = useState<ConnectionLogItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLogItem[]>([]);

  // Modals
  const [nodeModal, setNodeModal] = useState<{
    mode: 'create' | 'edit';
    node?: VpnNode;
  } | null>(null);
  const [nodeForm, setNodeForm] = useState({
    name: '',
    region: '香港',
    host: '',
    wgPort: 51820,
    serverPublicKey: '',
    dnsServers: '1.1.1.1, 8.8.8.8',
    egressIpv4: '',
    ipv6Supported: false,
  });

  const [credModal, setCredModal] = useState<{
    nodeName: string;
    nodeId: string;
    agentToken: string;
    serverPublicKey: string;
    wgPort: number;
  } | null>(null);

  const [createUserModal, setCreateUserModal] = useState(false);
  const [userForm, setUserForm] = useState({
    username: '',
    displayName: '',
    password: '',
    remark: '',
  });

  const [selectedUserForDevices, setSelectedUserForDevices] = useState<UserAccount | null>(null);
  const [newDeviceName, setNewDeviceName] = useState('Windows 客户端');
  const [selectedNodeIdForConfig, setSelectedNodeIdForConfig] = useState<string>('');
  const [qrBundleModal, setQrBundleModal] = useState<DeviceConfigBundle | null>(null);

  const notify = (text: string, type: 'ok' | 'err' = 'ok') => {
    setToast({ text, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadAllData = useCallback(async () => {
    if (!getStoredAdminToken()) return;
    try {
      const [dashRes, nodesRes, usersRes, devsRes, connRes, auditRes] = await Promise.all([
        adminApi.getDashboard(),
        adminApi.getNodes(),
        adminApi.getUsers(),
        adminApi.getDevices(),
        adminApi.getConnectionLogs(),
        adminApi.getAuditLogs(),
      ]);
      setStats(dashRes);
      setNodes(nodesRes.nodes);
      setUsers(usersRes.users);
      setDevices(devsRes.devices);
      setConnLogs(connRes.logs);
      setAuditLogs(auditRes.logs);
      if (!selectedNodeIdForConfig && nodesRes.nodes.length > 0) {
        setSelectedNodeIdForConfig(nodesRes.nodes[0].id);
      }
    } catch (err) {
      if (!getStoredAdminToken()) {
        setAuthed(false);
      } else {
        notify((err as Error).message, 'err');
      }
    }
  }, [selectedNodeIdForConfig]);

  useEffect(() => {
    if (authed) {
      loadAllData();
      const t = setInterval(loadAllData, 8000);
      return () => clearInterval(t);
    }
  }, [authed, loadAllData]);

  // Auth handlers
  const handlePasswordLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');
    setBusy(true);
    try {
      const res = await adminApi.login(loginForm.username, loginForm.password);
      if (res.status === 'authenticated' && res.token) {
        setStoredAdminToken(res.token);
        setAuthed(true);
      } else if (res.status === 'requires_2fa_setup' && res.pre2faToken) {
        setPre2faToken(res.pre2faToken);
        const setup = await adminApi.setup2FA(res.pre2faToken);
        setTotpSetupInfo({ secret: setup.secret, qrCodeDataUrl: setup.qrCodeDataUrl });
        setAuthStage('2fa_setup');
      } else if (res.status === 'requires_2fa_verify' && res.pre2faToken) {
        setPre2faToken(res.pre2faToken);
        setAuthStage('2fa_verify');
      }
    } catch (err) {
      setAuthError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleVerify2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError('');
    setBusy(true);
    try {
      const res = await adminApi.verify2FA(pre2faToken, loginForm.code);
      setStoredAdminToken(res.token);
      setAuthed(true);
      setLoginForm({ ...loginForm, password: '', code: '' });
    } catch (err) {
      setAuthError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = () => {
    setStoredAdminToken(null);
    setAuthed(false);
    setAuthStage('login');
  };

  // Node handlers
  const openCreateNode = () => {
    setNodeForm({
      name: '美国 洛杉矶-01',
      region: '美国',
      host: 'us1.vpn.example.com',
      wgPort: 51820,
      serverPublicKey: '',
      dnsServers: '1.1.1.1, 8.8.8.8',
      egressIpv4: '',
      ipv6Supported: false,
    });
    setNodeModal({ mode: 'create' });
  };

  const openEditNode = (node: VpnNode) => {
    setNodeForm({
      name: node.name,
      region: node.region,
      host: node.host,
      wgPort: node.wgPort,
      serverPublicKey: node.serverPublicKey,
      dnsServers: node.dnsServers,
      egressIpv4: node.egressIpv4 || '',
      ipv6Supported: node.ipv6Supported,
    });
    setNodeModal({ mode: 'edit', node });
  };

  const handleSaveNode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nodeModal) return;
    try {
      if (nodeModal.mode === 'create') {
        await adminApi.createNode({
          name: nodeForm.name,
          region: nodeForm.region,
          host: nodeForm.host,
          wgPort: Number(nodeForm.wgPort),
          serverPublicKey: nodeForm.serverPublicKey.trim() || undefined,
          dnsServers: nodeForm.dnsServers,
          egressIpv4: nodeForm.egressIpv4.trim() || undefined,
          ipv6Supported: nodeForm.ipv6Supported,
        });
        notify('节点已添加');
      } else if (nodeModal.node) {
        await adminApi.updateNode(nodeModal.node.id, {
          name: nodeForm.name,
          region: nodeForm.region,
          host: nodeForm.host,
          wgPort: Number(nodeForm.wgPort),
          dnsServers: nodeForm.dnsServers,
          egressIpv4: nodeForm.egressIpv4.trim() || null,
          ipv6Supported: nodeForm.ipv6Supported,
        });
        notify('节点信息已更新');
      }
      setNodeModal(null);
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleToggleMaintenance = async (node: VpnNode) => {
    try {
      await adminApi.updateNode(node.id, { isMaintenance: !node.isMaintenance });
      notify(node.isMaintenance ? `已恢复节点 ${node.name}` : `节点 ${node.name} 已设为维护状态`);
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleDeleteNode = async (node: VpnNode) => {
    if (!window.confirm(`确定要删除节点 [${node.region}] ${node.name} 吗？`)) return;
    try {
      await adminApi.deleteNode(node.id);
      notify(`节点 ${node.name} 已删除`);
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleShowCredentials = async (node: VpnNode) => {
    try {
      const creds = await adminApi.getNodeCredentials(node.id);
      setCredModal({
        nodeName: node.name,
        ...creds,
      });
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  // User & Device handlers
  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await adminApi.createUser(userForm);
      setCreateUserModal(false);
      setUserForm({ username: '', displayName: '', password: '', remark: '' });
      notify('新用户创建成功');
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleToggleUserStatus = async (user: UserAccount) => {
    const next = user.status === 'active' ? 'disabled' : 'active';
    if (
      next === 'disabled' &&
      !window.confirm(`确定禁用用户 ${user.username} 吗？该用户所有正在连接的 VPN 隧道将立即断开。`)
    ) {
      return;
    }
    try {
      await adminApi.setUserStatus(user.id, next);
      notify(next === 'disabled' ? `已禁用用户 ${user.username}` : `已启用用户 ${user.username}`);
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleResetUser = async (user: UserAccount) => {
    if (
      !window.confirm(
        `确定重置用户 ${user.username} 的全部配置吗？所有已登录设备与 WireGuard 密钥将立即吊销。`
      )
    ) {
      return;
    }
    try {
      const res = await adminApi.resetUserConfig(user.id);
      notify(`已重置用户配置，共撤销 ${res.revokedDevices} 台设备`);
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleGenerateConfig = async (user: UserAccount) => {
    try {
      const res = await adminApi.generateDeviceConfig(user.id, {
        deviceName: newDeviceName.trim() || '新授权设备',
        platform: 'WireGuard',
        nodeId: selectedNodeIdForConfig || undefined,
      });
      setQrBundleModal(res.configBundle);
      notify('已自动生成独立密钥、分配内网 IP 并同步至节点');
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleViewDeviceQr = async (device: UserDevice, nodeId?: string) => {
    try {
      const res = await adminApi.getDeviceConfig(device.id, nodeId || selectedNodeIdForConfig);
      setQrBundleModal(res.configBundle);
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const handleRevokeDevice = async (device: UserDevice) => {
    if (!window.confirm(`确定立即撤销设备 [${device.deviceName}] (${device.assignedIpv4}) 吗？`)) {
      return;
    }
    try {
      await adminApi.revokeDevice(device.id);
      notify(`设备 ${device.deviceName} 密钥已吊销，节点正在同步移除 Peer`);
      await loadAllData();
    } catch (err) {
      notify((err as Error).message, 'err');
    }
  };

  const downloadConfFile = (bundle: DeviceConfigBundle) => {
    if (!bundle.configText) return;
    const blob = new Blob([bundle.configText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `wg-${bundle.region}-${bundle.deviceId.slice(0, 6)}.conf`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // ---------------- LOGIN / 2FA SCREEN ----------------
  if (!authed) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 px-4">
        <div className="w-full max-w-md rounded-2xl bg-slate-900 border border-slate-800 p-8 shadow-2xl">
          <div className="flex items-center gap-3 mb-6">
            <div className="p-2.5 rounded-xl bg-emerald-500/15 text-emerald-400">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">WireGuard VPN 管理中心</h1>
              <p className="text-xs text-slate-400">强制 HTTPS · 管理员双因素认证 (2FA)</p>
            </div>
          </div>

          {authError && (
            <div className="mb-4 rounded-lg bg-rose-500/15 border border-rose-500/30 px-3.5 py-2.5 text-sm text-rose-300">
              {authError}
            </div>
          )}

          {authStage === 'login' && (
            <form onSubmit={handlePasswordLogin} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1.5">管理员账号</label>
                <input
                  type="text"
                  required
                  value={loginForm.username}
                  onChange={(e) => setLoginForm({ ...loginForm, username: e.target.value })}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2.5 text-sm text-white focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1.5">登录密码</label>
                <div className="relative">
                  <input
                    type={showAdminPwd ? 'text' : 'password'}
                    required
                    placeholder="输入管理员密码"
                    value={loginForm.password}
                    onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 pl-3.5 pr-10 py-2.5 text-sm text-white focus:border-emerald-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowAdminPwd((v) => !v)}
                    title={showAdminPwd ? '隐藏密码' : '显示完整密码'}
                    className="absolute inset-y-0 right-0 flex items-center pr-3 text-slate-400 hover:text-emerald-400 cursor-pointer"
                  >
                    {showAdminPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 py-2.5 text-sm font-semibold text-white transition cursor-pointer"
              >
                {busy ? '正在验证...' : '下一步：双因素认证'}
              </button>
            </form>
          )}

          {authStage === '2fa_setup' && totpSetupInfo && (
            <form onSubmit={handleVerify2FA} className="space-y-4">
              <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-3 text-xs text-amber-200">
                首次登录需强制启用管理员双因素认证 (2FA)。请使用 Google / Microsoft Authenticator 扫描二维码：
              </div>
              <div className="flex flex-col items-center bg-white rounded-xl p-3">
                <img src={totpSetupInfo.qrCodeDataUrl} alt="2FA QR" className="w-44 h-44" />
              </div>
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 text-xs font-mono text-slate-300 break-all">
                密钥: {totpSetupInfo.secret}
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1.5">
                  输入身份验证器 6 位动态码
                </label>
                <input
                  type="text"
                  required
                  maxLength={6}
                  placeholder="000000"
                  value={loginForm.code}
                  onChange={(e) => setLoginForm({ ...loginForm, code: e.target.value })}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2.5 text-center tracking-widest text-lg font-mono text-white focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-emerald-600 hover:bg-emerald-500 py-2.5 text-sm font-semibold text-white transition cursor-pointer"
              >
                {busy ? '正在启用...' : '启用 2FA 并进入后台'}
              </button>
            </form>
          )}

          {authStage === '2fa_verify' && (
            <form onSubmit={handleVerify2FA} className="space-y-4">
              <div className="flex items-center gap-2 text-sm text-slate-300">
                <Lock className="w-4 h-4 text-emerald-400" />
                请输入身份验证器 App 中的 6 位动态口令
              </div>
              <input
                type="text"
                required
                maxLength={6}
                autoFocus
                placeholder="000000"
                value={loginForm.code}
                onChange={(e) => setLoginForm({ ...loginForm, code: e.target.value })}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-3 text-center tracking-widest text-xl font-mono text-white focus:border-emerald-500 focus:outline-none"
              />
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setAuthStage('login')}
                  className="w-1/3 rounded-lg border border-slate-700 py-2.5 text-sm text-slate-300 hover:bg-slate-800 cursor-pointer"
                >
                  返回
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-2/3 rounded-lg bg-emerald-600 hover:bg-emerald-500 py-2.5 text-sm font-semibold text-white cursor-pointer"
                >
                  验证并登录
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    );
  }

  const userDevicesForDrawer = selectedUserForDevices
    ? devices.filter((d) => d.userId === selectedUserForDevices.id)
    : [];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Toast Notification */}
      {toast && (
        <div
          className={`fixed top-4 right-4 z-50 rounded-xl px-4 py-3 text-sm font-medium shadow-xl border ${
            toast.type === 'ok'
              ? 'bg-emerald-950/90 border-emerald-500/40 text-emerald-200'
              : 'bg-rose-950/90 border-rose-500/40 text-rose-200'
          }`}
        >
          {toast.text}
        </div>
      )}

      {/* Top Navigation */}
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur">
        <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-emerald-500/15 text-emerald-400">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-base font-bold text-white">自建多节点 WireGuard 管理后台</h1>
              <p className="text-xs text-slate-400">第一阶段控制台 · 私钥加密零日志 · 实时撤销</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={loadAllData}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              刷新状态
            </button>
            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-500/20 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              安全退出
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-6 space-y-6">
        {/* Metrics Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>在线地区节点</span>
              <Server className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-white">
              {stats.nodes.online}{' '}
              <span className="text-sm font-normal text-slate-400">/ {stats.nodes.total} 个节点</span>
            </div>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>维护中节点</span>
              <Wrench className="w-4 h-4 text-amber-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-white">{stats.nodes.maintenance}</div>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>启用账号数</span>
              <Users className="w-4 h-4 text-sky-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-white">
              {stats.users.active}{' '}
              <span className="text-sm font-normal text-slate-400">/ {stats.users.total} 总用户</span>
            </div>
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>有效设备密钥 (Peers)</span>
              <Laptop className="w-4 h-4 text-violet-400" />
            </div>
            <div className="mt-2 text-2xl font-bold text-white">
              {stats.devices.active}{' '}
              <span className="text-sm font-normal text-slate-400">/ {stats.devices.total} 总记录</span>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
          {(
            [
              { key: 'nodes', label: '节点管理', icon: Server },
              { key: 'users', label: '用户与设备配置', icon: Users },
              { key: 'connections', label: '基本连接日志', icon: Activity },
              { key: 'audits', label: '管理员操作日志', icon: ShieldAlert },
            ] as const
          ).map((t) => {
            const Icon = t.icon;
            const active = activeTab === t.key;
            return (
              <button
                key={t.key}
                onClick={() => setActiveTab(t.key)}
                className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition cursor-pointer ${
                  active
                    ? 'bg-emerald-600 text-white'
                    : 'bg-slate-900 text-slate-400 hover:text-white hover:bg-slate-800'
                }`}
              >
                <Icon className="w-4 h-4" />
                {t.label}
              </button>
            );
          })}
        </div>

        {/* TAB 1: NODE MANAGEMENT */}
        {activeTab === 'nodes' && (
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-semibold text-white">地区 WireGuard 节点列表</h2>
                <p className="text-xs text-slate-400">
                  优先使用域名连接（如 hk1.vpn.example.com:51820），更换服务器只需更新 DNS 记录
                </p>
              </div>
              <button
                onClick={openCreateNode}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <Plus className="w-4 h-4" />
                添加节点
              </button>
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-xs text-slate-400">
                  <tr>
                    <th className="px-4 py-3">地区 / 节点名称</th>
                    <th className="px-4 py-3">连接域名:端口</th>
                    <th className="px-4 py-3">状态</th>
                    <th className="px-4 py-3">延迟</th>
                    <th className="px-4 py-3">当前负载 / Peers</th>
                    <th className="px-4 py-3">出口 IPv4 / 公钥摘要</th>
                    <th className="px-4 py-3 text-right">管理操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {nodes.map((node) => (
                    <tr key={node.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="rounded-md bg-slate-800 px-2 py-0.5 text-xs font-medium text-sky-300">
                            {node.region}
                          </span>
                          <span className="font-medium text-white">{node.name}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-300">
                        {node.host}:{node.wgPort}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1.5">
                          {node.isMaintenance ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2.5 py-0.5 text-xs text-amber-300">
                              <AlertTriangle className="w-3 h-3" /> 维护中
                            </span>
                          ) : node.onlineStatus === 'online' ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs text-emerald-300">
                              <CheckCircle2 className="w-3 h-3" /> 在线
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-full bg-slate-700/60 px-2.5 py-0.5 text-xs text-slate-300">
                              离线
                            </span>
                          )}
                          {node.ipv6Supported && (
                            <span className="rounded-full bg-indigo-500/15 px-2 py-0.5 text-[11px] text-indigo-300">
                              IPv6
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs">
                        {node.latencyMs !== null ? (
                          <span className="font-mono text-emerald-400">{node.latencyMs} ms</span>
                        ) : (
                          <span className="text-slate-500">--</span>
                        )}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <div className="w-20 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                            <div
                              className="h-full bg-emerald-500"
                              style={{ width: `${Math.min(100, node.currentLoad)}%` }}
                            />
                          </div>
                          <span className="text-xs text-slate-300">
                            {node.currentLoad}% ({node.activePeers})
                          </span>
                        </div>
                      </td>
                      <td className="px-4 py-3 text-xs font-mono text-slate-400">
                        <div>{node.egressIpv4 || '待上报'}</div>
                        <div className="text-[11px] text-slate-500">
                          {node.serverPublicKey.slice(0, 14)}...
                        </div>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => handleToggleMaintenance(node)}
                            title="切换维护状态"
                            className="rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
                          >
                            {node.isMaintenance ? '解除维护' : '设为维护'}
                          </button>
                          <button
                            onClick={() => handleShowCredentials(node)}
                            title="查看 Agent 部署密钥"
                            className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800 cursor-pointer"
                          >
                            <KeyRound className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => openEditNode(node)}
                            title="编辑节点"
                            className="rounded-lg border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800 cursor-pointer"
                          >
                            <Edit3 className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => handleDeleteNode(node)}
                            title="删除节点"
                            className="rounded-lg border border-rose-500/30 p-1.5 text-rose-400 hover:bg-rose-500/15 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* TAB 2: USERS & DEVICES */}
        {activeTab === 'users' && (
          <section className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-semibold text-white">用户与独立设备密钥管理</h2>
                <p className="text-xs text-slate-400">
                  每个用户每台设备分配独立 WireGuard 密钥与内网 IP；支持一键禁用账号、重置配置或撤销单台设备
                </p>
              </div>
              <button
                onClick={() => setCreateUserModal(true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <Plus className="w-4 h-4" />
                创建用户
              </button>
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-xs text-slate-400">
                  <tr>
                    <th className="px-4 py-3">用户名 / 显示名称</th>
                    <th className="px-4 py-3">状态</th>
                    <th className="px-4 py-3">授权设备数</th>
                    <th className="px-4 py-3">备注</th>
                    <th className="px-4 py-3">创建时间</th>
                    <th className="px-4 py-3 text-right">管理操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-3">
                        <div className="font-semibold text-white">{u.username}</div>
                        <div className="text-xs text-slate-400">{u.displayName}</div>
                      </td>
                      <td className="px-4 py-3">
                        {u.status === 'active' ? (
                          <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs text-emerald-300">
                            正常
                          </span>
                        ) : (
                          <span className="rounded-full bg-rose-500/15 px-2.5 py-0.5 text-xs text-rose-300">
                            已禁用
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-300">
                        <span className="font-semibold text-white">{u.activeDeviceCount}</span> 活跃 /{' '}
                        {u.deviceCount} 总计
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400">{u.remark || '-'}</td>
                      <td className="px-4 py-3 text-xs text-slate-400">
                        {new Date(u.createdAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            onClick={() => setSelectedUserForDevices(u)}
                            className="inline-flex items-center gap-1 rounded-lg bg-sky-500/15 border border-sky-500/30 px-2.5 py-1 text-xs text-sky-300 hover:bg-sky-500/25 cursor-pointer"
                          >
                            <QrCode className="w-3.5 h-3.5" />
                            设备与配置 ({u.activeDeviceCount})
                          </button>
                          <button
                            onClick={() => handleResetUser(u)}
                            title="重置用户全部配置并吊销旧设备"
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
                          >
                            <RotateCcw className="w-3.5 h-3.5" />
                            重置配置
                          </button>
                          <button
                            onClick={() => handleToggleUserStatus(u)}
                            className={`rounded-lg px-2.5 py-1 text-xs border cursor-pointer ${
                              u.status === 'active'
                                ? 'border-rose-500/30 text-rose-300 hover:bg-rose-500/15'
                                : 'border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/15'
                            }`}
                          >
                            {u.status === 'active' ? '禁用' : '启用'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* TAB 3: CONNECTION LOGS */}
        {activeTab === 'connections' && (
          <section className="space-y-4">
            <h2 className="text-lg font-semibold text-white">客户端基本连接日志</h2>
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-xs text-slate-400">
                  <tr>
                    <th className="px-4 py-3">时间</th>
                    <th className="px-4 py-3">用户</th>
                    <th className="px-4 py-3">设备</th>
                    <th className="px-4 py-3">动作</th>
                    <th className="px-4 py-3">目标节点</th>
                    <th className="px-4 py-3">来源摘要</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {connLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 text-slate-400">
                        {new Date(log.createdAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-2.5 font-medium text-white">{log.username}</td>
                      <td className="px-4 py-2.5 text-slate-300">{log.deviceName}</td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`rounded-full px-2 py-0.5 ${
                            log.action === 'connect'
                              ? 'bg-emerald-500/15 text-emerald-300'
                              : log.action === 'switch'
                              ? 'bg-sky-500/15 text-sky-300'
                              : log.action === 'revoked_kick'
                              ? 'bg-rose-500/15 text-rose-300'
                              : 'bg-slate-700 text-slate-300'
                          }`}
                        >
                          {log.action}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">{log.nodeName || '-'}</td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">{log.clientIpSummary}</td>
                    </tr>
                  ))}
                  {connLogs.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                        暂无连接日志
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* TAB 4: ADMIN AUDIT LOGS */}
        {activeTab === 'audits' && (
          <section className="space-y-4">
            <h2 className="text-lg font-semibold text-white">管理员安全审计日志</h2>
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-xs text-slate-400">
                  <tr>
                    <th className="px-4 py-3">时间</th>
                    <th className="px-4 py-3">管理员</th>
                    <th className="px-4 py-3">操作类型</th>
                    <th className="px-4 py-3">来源 IP</th>
                    <th className="px-4 py-3">详细摘要</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 text-slate-400">
                        {new Date(log.createdAt).toLocaleString()}
                      </td>
                      <td className="px-4 py-2.5 font-medium text-white">{log.adminUsername}</td>
                      <td className="px-4 py-2.5">
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-amber-300">
                          {log.action}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-400">{log.ipAddress}</td>
                      <td className="px-4 py-2.5 text-slate-200">{log.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>

      {/* MODAL: CREATE / EDIT NODE */}
      {nodeModal && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 px-4">
          <div className="w-full max-w-lg rounded-2xl bg-slate-900 border border-slate-800 p-6 shadow-2xl">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-base font-bold text-white">
                {nodeModal.mode === 'create' ? '添加 WireGuard 地区节点' : '修改节点信息'}
              </h3>
              <button onClick={() => setNodeModal(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleSaveNode} className="space-y-3.5 text-sm">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">地区</label>
                  <input
                    list="region-presets"
                    required
                    value={nodeForm.region}
                    onChange={(e) => setNodeForm({ ...nodeForm, region: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white"
                  />
                  <datalist id="region-presets">
                    {REGION_PRESETS.map((r) => (
                      <option key={r} value={r} />
                    ))}
                  </datalist>
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">节点名称</label>
                  <input
                    required
                    value={nodeForm.name}
                    onChange={(e) => setNodeForm({ ...nodeForm, name: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white"
                  />
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label className="block text-xs text-slate-400 mb-1">
                    服务器域名或公网 IP（推荐域名）
                  </label>
                  <input
                    required
                    placeholder="vpn.example.com"
                    value={nodeForm.host}
                    onChange={(e) => setNodeForm({ ...nodeForm, host: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">WireGuard 端口</label>
                  <input
                    type="number"
                    required
                    value={nodeForm.wgPort}
                    onChange={(e) => setNodeForm({ ...nodeForm, wgPort: Number(e.target.value) })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-white"
                  />
                </div>
              </div>

              {nodeModal.mode === 'create' && (
                <div>
                  <label className="block text-xs text-slate-400 mb-1">
                    服务器公钥（留空则由后台自动生成加密密钥对）
                  </label>
                  <input
                    placeholder="可选：44位 Base64 WireGuard 公钥"
                    value={nodeForm.serverPublicKey}
                    onChange={(e) => setNodeForm({ ...nodeForm, serverPublicKey: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-xs text-white"
                  />
                </div>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">客户端 DNS</label>
                  <input
                    value={nodeForm.dnsServers}
                    onChange={(e) => setNodeForm({ ...nodeForm, dnsServers: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-xs text-white"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">节点出口 IPv4（选填）</label>
                  <input
                    placeholder="203.0.113.10"
                    value={nodeForm.egressIpv4}
                    onChange={(e) => setNodeForm({ ...nodeForm, egressIpv4: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-xs text-white"
                  />
                </div>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-300 pt-1">
                <input
                  type="checkbox"
                  checked={nodeForm.ipv6Supported}
                  onChange={(e) => setNodeForm({ ...nodeForm, ipv6Supported: e.target.checked })}
                />
                该节点支持 IPv6 双栈隧道转发 (::/0)
              </label>

              <div className="flex justify-end gap-2 pt-3">
                <button
                  type="button"
                  onClick={() => setNodeModal(null)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300"
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                >
                  保存节点
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL: NODE AGENT DEPLOY CREDENTIALS */}
      {credModal && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 px-4">
          <div className="w-full max-w-lg rounded-2xl bg-slate-900 border border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-white">
                节点同步 Agent 凭证：{credModal.nodeName}
              </h3>
              <button onClick={() => setCredModal(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="space-y-2 text-xs">
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono space-y-1">
                <div>VPN_NODE_ID={credModal.nodeId}</div>
                <div className="break-all text-emerald-400">VPN_NODE_TOKEN={credModal.agentToken}</div>
                <div>WG_PUBLIC_KEY={credModal.serverPublicKey}</div>
              </div>
              <p className="text-slate-400">
                在目标地区 Linux 服务器运行 <code>deploy/setup-node.sh</code> 并填入上述参数即可完成自动同步。
              </p>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: CREATE USER */}
      {createUserModal && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 px-4">
          <div className="w-full max-w-md rounded-2xl bg-slate-900 border border-slate-800 p-6 shadow-2xl">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-base font-bold text-white">创建 VPN 用户账号</h3>
              <button
                onClick={() => setCreateUserModal(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleCreateUser} className="space-y-3 text-sm">
              <div>
                <label className="block text-xs text-slate-400 mb-1">登录用户名</label>
                <input
                  required
                  placeholder="如 bob"
                  value={userForm.username}
                  onChange={(e) => setUserForm({ ...userForm, username: e.target.value })}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">显示名称</label>
                <input
                  placeholder="如 研发部-Bob"
                  value={userForm.displayName}
                  onChange={(e) => setUserForm({ ...userForm, displayName: e.target.value })}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">初始密码（至少6位）</label>
                <div className="relative">
                  <input
                    type={showCreateUserPwd ? 'text' : 'password'}
                    required
                    minLength={6}
                    value={userForm.password}
                    onChange={(e) => setUserForm({ ...userForm, password: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 pl-3 pr-10 py-2 text-white"
                  />
                  <button
                    type="button"
                    onClick={() => setShowCreateUserPwd((v) => !v)}
                    title={showCreateUserPwd ? '隐藏密码' : '显示完整密码'}
                    className="absolute inset-y-0 right-0 flex items-center pr-3 text-slate-400 hover:text-emerald-400 cursor-pointer"
                  >
                    {showCreateUserPwd ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">备注</label>
                <input
                  value={userForm.remark}
                  onChange={(e) => setUserForm({ ...userForm, remark: e.target.value })}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-white"
                />
              </div>
              <div className="flex justify-end gap-2 pt-3">
                <button
                  type="button"
                  onClick={() => setCreateUserModal(false)}
                  className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300"
                >
                  取消
                </button>
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white cursor-pointer"
                >
                  创建账号
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL: USER DEVICES & GENERATE CONFIG / QR */}
      {selectedUserForDevices && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 px-4">
          <div className="w-full max-w-3xl max-h-[88vh] overflow-y-auto rounded-2xl bg-slate-900 border border-slate-800 p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-white">
                  用户设备与配置管理：{selectedUserForDevices.username}
                </h3>
                <p className="text-xs text-slate-400">
                  每台设备使用独立密钥与独立内网 IP；撤销后各地区节点自动移除对应 Peer
                </p>
              </div>
              <button
                onClick={() => setSelectedUserForDevices(null)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Generate new managed device config bar */}
            <div className="rounded-xl bg-slate-950 border border-slate-800 p-4 flex flex-wrap items-end gap-3">
              <div className="flex-1 min-w-[160px]">
                <label className="block text-xs text-slate-400 mb-1">新设备名称</label>
                <input
                  value={newDeviceName}
                  onChange={(e) => setNewDeviceName(e.target.value)}
                  className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-white"
                />
              </div>
              <div className="min-w-[180px]">
                <label className="block text-xs text-slate-400 mb-1">默认连接节点</label>
                <select
                  value={selectedNodeIdForConfig}
                  onChange={(e) => setSelectedNodeIdForConfig(e.target.value)}
                  className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-white"
                >
                  {nodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      [{n.region}] {n.name}
                    </option>
                  ))}
                </select>
              </div>
              <button
                onClick={() => handleGenerateConfig(selectedUserForDevices)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white cursor-pointer"
              >
                <QrCode className="w-3.5 h-3.5" />
                生成独立密钥与二维码
              </button>
            </div>

            <div className="overflow-x-auto rounded-xl border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-3 py-2.5">设备名称 / 平台</th>
                    <th className="px-3 py-2.5">VPN 内网地址</th>
                    <th className="px-3 py-2.5">客户端公钥</th>
                    <th className="px-3 py-2.5">状态</th>
                    <th className="px-3 py-2.5 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {userDevicesForDrawer.map((dev) => (
                    <tr key={dev.id}>
                      <td className="px-3 py-2.5">
                        <div className="font-medium text-white">{dev.deviceName}</div>
                        <div className="text-slate-500">{dev.platform}</div>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-300">{dev.assignedIpv4}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-400">
                        {dev.wgPublicKey.slice(0, 16)}...
                      </td>
                      <td className="px-3 py-2.5">
                        {dev.status === 'active' ? (
                          <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
                            有效
                          </span>
                        ) : (
                          <span className="rounded-full bg-rose-500/15 px-2 py-0.5 text-rose-300">
                            已撤销
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          {dev.status === 'active' && dev.hasManagedPrivateKey && (
                            <button
                              onClick={() => handleViewDeviceQr(dev)}
                              className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-1 text-sky-300 hover:bg-sky-500/20 cursor-pointer"
                            >
                              二维码/配置
                            </button>
                          )}
                          {dev.status === 'active' && (
                            <button
                              onClick={() => handleRevokeDevice(dev)}
                              className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                            >
                              立即撤销
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {userDevicesForDrawer.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                        该用户暂无登录设备或托管配置
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: WIREGUARD QR CODE & .CONF VIEWER */}
      {qrBundleModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 px-4">
          <div className="w-full max-w-xl rounded-2xl bg-slate-900 border border-slate-700 p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-white">
                  WireGuard 客户端配置与二维码 ([{qrBundleModal.region}] {qrBundleModal.nodeName})
                </h3>
                <p className="text-xs text-slate-400">
                  私钥已使用 AES-256-GCM 加密保护，不写入任何后台日志
                </p>
              </div>
              <button onClick={() => setQrBundleModal(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-center">
              {qrBundleModal.qrCodeDataUrl && (
                <div className="flex flex-col items-center bg-white rounded-xl p-3">
                  <img
                    src={qrBundleModal.qrCodeDataUrl}
                    alt="WireGuard QR Code"
                    className="w-52 h-52"
                  />
                </div>
              )}
              <div className="space-y-2">
                <pre className="rounded-xl bg-slate-950 border border-slate-800 p-3 text-[11px] font-mono text-emerald-300 overflow-x-auto">
                  {qrBundleModal.configText}
                </pre>
                <div className="flex gap-2">
                  <button
                    onClick={() => {
                      if (qrBundleModal.configText) {
                        navigator.clipboard.writeText(qrBundleModal.configText);
                        notify('配置已复制到剪贴板');
                      }
                    }}
                    className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg border border-slate-700 py-2 text-xs text-slate-200 hover:bg-slate-800 cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" /> 复制配置
                  </button>
                  <button
                    onClick={() => downloadConfFile(qrBundleModal)}
                    className="flex-1 inline-flex items-center justify-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 py-2 text-xs font-semibold text-white cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" /> 下载 .conf
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
