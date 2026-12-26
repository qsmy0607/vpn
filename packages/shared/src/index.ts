export type NodeOnlineStatus = 'online' | 'offline';
export type UserStatus = 'active' | 'disabled';
export type DeviceStatus = 'active' | 'revoked';

export interface VpnNode {
  id: string;
  name: string;
  region: string;
  host: string;
  wgPort: number;
  serverPublicKey: string;
  onlineStatus: NodeOnlineStatus;
  latencyMs: number | null;
  currentLoad: number;
  activePeers: number;
  isMaintenance: boolean;
  dnsServers: string;
  ipv6Supported: boolean;
  egressIpv4: string | null;
  lastHeartbeatAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ClientNodeView {
  id: string;
  name: string;
  region: string;
  host: string;
  wgPort: number;
  endpoint: string;
  serverPublicKey: string;
  onlineStatus: NodeOnlineStatus;
  latencyMs: number | null;
  currentLoad: number;
  isMaintenance: boolean;
  ipv6Supported: boolean;
  egressIpv4: string | null;
}

export interface UserAccount {
  id: string;
  username: string;
  displayName: string;
  status: UserStatus;
  remark: string;
  deviceCount: number;
  activeDeviceCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface UserDevice {
  id: string;
  userId: string;
  username?: string;
  deviceName: string;
  platform: string;
  deviceFingerprint: string;
  wgPublicKey: string;
  hasManagedPrivateKey: boolean;
  assignedIpv4: string;
  assignedIpv6: string | null;
  status: DeviceStatus;
  lastNodeId: string | null;
  lastNodeName?: string | null;
  lastConnectedAt: string | null;
  lastSeenAt: string | null;
  createdAt: string;
}

export interface DeviceConfigBundle {
  deviceId: string;
  nodeId: string;
  nodeName: string;
  region: string;
  endpoint: string;
  assignedIpv4: string;
  assignedIpv6: string | null;
  dnsServers: string;
  allowedIps: string;
  serverPublicKey: string;
  clientPublicKey: string;
  /** Only populated when server stores/generates encrypted managed key or during one-time generation */
  configText?: string;
  qrCodeDataUrl?: string;
  ipv6Supported: boolean;
  killSwitchRecommended: boolean;
}

export interface ConnectionLogItem {
  id: string;
  userId: string;
  username: string;
  deviceId: string;
  deviceName: string;
  nodeId: string | null;
  nodeName: string | null;
  action: 'connect' | 'disconnect' | 'switch' | 'revoked_kick';
  clientIpSummary: string;
  createdAt: string;
}

export interface AdminAuditLogItem {
  id: string;
  adminId: string;
  adminUsername: string;
  action: string;
  targetType: string;
  targetId: string;
  ipAddress: string;
  summary: string;
  createdAt: string;
}

export interface NodePeerSpec {
  deviceId: string;
  userId: string;
  publicKey: string;
  allowedIps: string;
}

export interface NodeSyncResponse {
  nodeId: string;
  name: string;
  wgPort: number;
  interfaceCidr: string;
  isMaintenance: boolean;
  syncVersion: number;
  peers: NodePeerSpec[];
}

export interface NodeHeartbeatPayload {
  latencyMs: number;
  currentLoad: number;
  activePeers: number;
  egressIpv4?: string;
  wgPublicKey?: string;
  connectedPublicKeys?: string[];
}
