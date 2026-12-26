import { execFileSync } from 'node:child_process';
import https from 'node:https';
import os from 'node:os';
import type { NodeHeartbeatPayload, NodePeerSpec, NodeSyncResponse } from '@vpn/shared';

export interface NodeAgentConfig {
  controlPlaneUrl: string;
  nodeId: string;
  authToken: string; // Admin-issued Node Agent token (agt_...) or Admin JWT
  wgInterface: string;
  mode: 'wireguard' | 'mock';
  pollIntervalMs?: number;
  allowInsecureTls?: boolean;
  simulatedBaseLatencyMs?: number;
  egressIpv4?: string;
}

interface InstalledPeerState {
  publicKey: string;
  allowedIps: string;
  lastHandshakeSec: number;
}

export class WireGuardNodeAgent {
  private readonly cfg: Required<Omit<NodeAgentConfig, 'egressIpv4'>> & { egressIpv4?: string };
  private lastSyncVersion = -1;
  private mockPeers = new Map<string, NodePeerSpec>();
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private cachedKernelPubKey: string | undefined;

  constructor(config: NodeAgentConfig) {
    this.cfg = {
      ...config,
      pollIntervalMs: config.pollIntervalMs ?? 5000,
      allowInsecureTls: config.allowInsecureTls ?? false,
      simulatedBaseLatencyMs: config.simulatedBaseLatencyMs ?? 38,
    };
  }

  public async start(): Promise<void> {
    if (this.running) return;
    this.running = true;
    await this.tick();
    this.timer = setInterval(() => {
      this.tick().catch((err) => {
        console.error(`[NodeAgent:${this.cfg.nodeId}] Tick error:`, (err as Error).message);
      });
    }, this.cfg.pollIntervalMs);
  }

  public stop(): void {
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  public getMockPeerCount(): number {
    return this.mockPeers.size;
  }

  public hasPeer(publicKey: string): boolean {
    if (this.cfg.mode === 'mock') {
      return this.mockPeers.has(publicKey);
    }
    return this.readKernelWireGuardPeers().has(publicKey);
  }

  public async tick(): Promise<void> {
    // 1. Report heartbeat & receive latest global peer syncVersion
    const metrics = this.collectNodeMetrics();
    const hbRes = await this.requestJson<{ ok: boolean; syncVersion: number }>(
      'POST',
      `/api/agent/nodes/${encodeURIComponent(this.cfg.nodeId)}/heartbeat`,
      metrics
    );

    // 2. Reconcile WireGuard peers immediately on startup or whenever syncVersion advances
    if (this.lastSyncVersion !== hbRes.syncVersion) {
      await this.syncPeers();
    }
  }

  public async syncPeers(): Promise<NodeSyncResponse> {
    const desired = await this.requestJson<NodeSyncResponse>(
      'GET',
      `/api/agent/nodes/${encodeURIComponent(this.cfg.nodeId)}/sync`
    );

    if (this.cfg.mode === 'mock') {
      this.applyMockPeers(desired.peers);
    } else {
      this.applyKernelWireGuardPeers(desired.peers);
    }

    this.lastSyncVersion = desired.syncVersion;
    return desired;
  }

  private applyMockPeers(desiredPeers: NodePeerSpec[]): void {
    const desiredMap = new Map(desiredPeers.map((p) => [p.publicKey, p]));
    for (const existingKey of Array.from(this.mockPeers.keys())) {
      if (!desiredMap.has(existingKey)) {
        this.mockPeers.delete(existingKey);
      }
    }
    for (const [pubKey, spec] of desiredMap.entries()) {
      this.mockPeers.set(pubKey, spec);
    }
  }

  private readKernelWireGuardPeers(): Map<string, InstalledPeerState> {
    const map = new Map<string, InstalledPeerState>();
    try {
      const out = execFileSync('wg', ['show', this.cfg.wgInterface, 'dump'], {
        encoding: 'utf8',
        timeout: 4000,
      });
      const lines = out.trim().split(/\r?\n/);
      // Line 0 is interface info; subsequent lines are peers
      for (let i = 1; i < lines.length; i++) {
        const cols = lines[i].split('\t');
        if (cols.length >= 5) {
          map.set(cols[0], {
            publicKey: cols[0],
            allowedIps: cols[3],
            lastHandshakeSec: Number(cols[4] || 0),
          });
        }
      }
    } catch (err) {
      console.error(
        `[NodeAgent:${this.cfg.nodeId}] Unable to read wg interface ${this.cfg.wgInterface}:`,
        (err as Error).message
      );
    }
    return map;
  }

  private applyKernelWireGuardPeers(desiredPeers: NodePeerSpec[]): void {
    const current = this.readKernelWireGuardPeers();
    const desiredMap = new Map(desiredPeers.map((p) => [p.publicKey, p]));

    // Remove revoked or disabled peers immediately
    for (const pubKey of current.keys()) {
      if (!desiredMap.has(pubKey)) {
        execFileSync('wg', ['set', this.cfg.wgInterface, 'peer', pubKey, 'remove'], {
          timeout: 4000,
        });
      }
    }

    // Add or update active peers incrementally without disrupting active tunnels
    for (const [pubKey, spec] of desiredMap.entries()) {
      const existing = current.get(pubKey);
      const normalizedDesired = spec.allowedIps.replace(/\s+/g, '');
      const normalizedExisting = existing?.allowedIps.replace(/\s+/g, '');
      if (!existing || normalizedExisting !== normalizedDesired) {
        execFileSync(
          'wg',
          ['set', this.cfg.wgInterface, 'peer', pubKey, 'allowed-ips', normalizedDesired],
          { timeout: 4000 }
        );
      }
    }
  }

  private collectNodeMetrics(): NodeHeartbeatPayload {
    if (this.cfg.mode === 'mock') {
      const jitter = Math.floor(Math.random() * 7) - 3;
      const latencyMs = Math.max(8, this.cfg.simulatedBaseLatencyMs + jitter);
      const activePeers = this.mockPeers.size;
      const currentLoad = Math.min(95, 8 + activePeers * 6 + Math.floor(Math.random() * 5));
      return {
        latencyMs,
        currentLoad,
        activePeers,
        egressIpv4: this.cfg.egressIpv4,
      };
    }

    const peers = this.readKernelWireGuardPeers();
    const nowSec = Math.floor(Date.now() / 1000);
    let activePeers = 0;
    for (const peer of peers.values()) {
      if (peer.lastHandshakeSec > 0 && nowSec - peer.lastHandshakeSec <= 180) {
        activePeers++;
      }
    }

    const cpus = Math.max(1, os.cpus().length);
    const loadAvg1m = os.loadavg()[0] || 0;
    const currentLoad = Math.min(100, Math.max(1, Math.round((loadAvg1m / cpus) * 100)));

    if (!this.cachedKernelPubKey) {
      try {
        const pub = execFileSync('wg', ['show', this.cfg.wgInterface, 'public-key'], {
          encoding: 'utf8',
          timeout: 3000,
        }).trim();
        if (pub.length === 44) {
          this.cachedKernelPubKey = pub;
        }
      } catch {
        // Ignore until wg interface is ready
      }
    }

    return {
      latencyMs: this.cfg.simulatedBaseLatencyMs,
      currentLoad,
      activePeers,
      egressIpv4: this.cfg.egressIpv4,
      wgPublicKey: this.cachedKernelPubKey,
    };
  }

  private requestJson<T>(method: 'GET' | 'POST', pathUrl: string, body?: unknown): Promise<T> {
    const target = new URL(pathUrl, this.cfg.controlPlaneUrl);
    const payload = body !== undefined ? JSON.stringify(body) : undefined;

    return new Promise<T>((resolve, reject) => {
      const req = https.request(
        target,
        {
          method,
          rejectUnauthorized: !this.cfg.allowInsecureTls,
          headers: {
            Authorization: `Bearer ${this.cfg.authToken}`,
            ...(payload
              ? {
                  'Content-Type': 'application/json',
                  'Content-Length': Buffer.byteLength(payload),
                }
              : {}),
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c) => chunks.push(Buffer.from(c)));
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            if ((res.statusCode || 500) >= 400) {
              reject(new Error(`HTTP ${res.statusCode}: ${text}`));
              return;
            }
            try {
              resolve(JSON.parse(text) as T);
            } catch (err) {
              reject(err);
            }
          });
        }
      );

      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  }
}
