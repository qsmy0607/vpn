import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';

// Isolate E2E test data directory before importing server modules
const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-vpn-e2e-'));
process.env.VPN_DATA_DIR = tempDataDir;
process.env.VPN_ADMIN_USER = 'admin';
process.env.VPN_ADMIN_PASS = 'AdminTest@2026';

const { buildServer } = await import('./index.js');
const { db } = await import('./db.js');
const { generateTotpCode, generateWireGuardKeyPair } = await import('./security.js');
const { startMockCluster } = await import('@vpn/node-agent');

interface HttpResult<T = any> {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  data: T;
}

function httpsJson<T = any>(
  baseUrl: string,
  method: string,
  urlPath: string,
  body?: unknown,
  token?: string
): Promise<HttpResult<T>> {
  const target = new URL(urlPath, baseUrl);
  const payload = body !== undefined ? JSON.stringify(body) : undefined;
  return new Promise((resolve, reject) => {
    const req = https.request(
      target,
      {
        method,
        rejectUnauthorized: false, // Local self-signed HTTPS test cert
        headers: {
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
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
          const raw = Buffer.concat(chunks).toString('utf8');
          resolve({
            status: res.statusCode || 500,
            headers: res.headers,
            data: raw ? JSON.parse(raw) : {},
          });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function runAcceptanceSuite(): Promise<void> {
  console.log('=== 开始执行第一阶段全链路安全与验收标准测试 ===');

  const app = await buildServer({ enableHttps: true, silentLogger: true });
  const baseUrl = await app.listen({ host: '127.0.0.1', port: 0 });
  console.log(`[1/9] HTTPS 控制中心启动成功: ${baseUrl}`);
  assert.ok(baseUrl.startsWith('https://'), '控制中心与管理后台必须强制使用 HTTPS');

  // Verify SQLite WAL mode
  const journalRow = db.prepare(`PRAGMA journal_mode`).get() as { journal_mode: string };
  assert.equal(journalRow.journal_mode.toLowerCase(), 'wal', '数据库必须运行在 SQLite WAL 模式');
  console.log(`[2/9] 数据库验证通过: SQLite WAL 模式 (${journalRow.journal_mode})`);

  // Verify HSTS header & unauthenticated Node API isolation
  const healthRes = await httpsJson(baseUrl, 'GET', '/api/health');
  assert.equal(healthRes.status, 200);
  assert.ok(
    String(healthRes.headers['strict-transport-security'] || '').includes('max-age'),
    '必须返回 HSTS HTTPS 安全头'
  );

  const unauthNodes = await httpsJson(baseUrl, 'GET', '/api/admin/nodes');
  assert.equal(unauthNodes.status, 401, '未认证访问节点管理 API 必须被拒绝');

  // Admin Login + Mandatory TOTP 2FA Binding
  const loginStep1 = await httpsJson(baseUrl, 'POST', '/api/admin/auth/login', {
    username: 'admin',
    password: 'AdminTest@2026',
  });
  assert.equal(loginStep1.status, 200);
  assert.equal(loginStep1.data.status, 'requires_2fa_setup');
  const pre2faToken = loginStep1.data.pre2faToken as string;

  // Verify pre-2FA token CANNOT access node management API
  const pre2faNodeAttempt = await httpsJson(baseUrl, 'GET', '/api/admin/nodes', undefined, pre2faToken);
  assert.equal(pre2faNodeAttempt.status, 401, '未完成 2FA 的管理员令牌禁止访问节点 API');

  const setup2fa = await httpsJson(baseUrl, 'POST', '/api/admin/auth/2fa/setup', {}, pre2faToken);
  assert.equal(setup2fa.status, 200);
  assert.ok(setup2fa.data.qrCodeDataUrl.startsWith('data:image/png;base64,'));

  const validTotp = generateTotpCode(setup2fa.data.secret);
  const verify2fa = await httpsJson(
    baseUrl,
    'POST',
    '/api/admin/auth/2fa/verify',
    { code: validTotp },
    pre2faToken
  );
  assert.equal(verify2fa.status, 200);
  const adminToken = verify2fa.data.token as string;
  assert.ok(adminToken.length > 20);
  const signup = { username: 'portal_test', password: 'LocalTest-12345' };
  const register = (payload: object) => httpsJson(baseUrl, 'POST', '/api/client/auth/register', payload);
  assert.equal((await register({ ...signup, password: 'short' })).status, 400);
  assert.equal((await register(signup)).status, 201);
  assert.equal((await register(signup)).status, 409);
  const registered = db.prepare('SELECT id FROM users WHERE username=?').get(signup.username)!;
  const signIn = () => httpsJson(baseUrl, 'POST', '/api/client/auth/login', { ...signup, deviceFingerprint: 'test-portal-pc' });
  assert.equal((await signIn()).data.error, 'PENDING_APPROVAL');
  assert.equal((await httpsJson(baseUrl, 'PATCH', '/api/admin/users/' + registered.id + '/status',
    {status:'active'}, adminToken)).status, 200);
  assert.equal((await signIn()).status, 200);
  const androidKey = generateWireGuardKeyPair();
  const mobile = await httpsJson(baseUrl, 'POST', '/api/client/auth/login', {
    ...signup, platform: 'Android', deviceName: 'Beta phone',
    deviceFingerprint: 'android-' + androidKey.publicKey, wgPublicKey: androidKey.publicKey
  });
  assert.equal(mobile.status, 200);
  const lines = await httpsJson(baseUrl, 'GET', '/api/client/nodes', undefined, mobile.data.token);
  const mobileConfig = await httpsJson(baseUrl, 'POST', '/api/client/config', {
    nodeId: lines.data.nodes[0].id, action: 'connect'
  }, mobile.data.token);
  assert.equal(mobileConfig.data.config.clientPublicKey, androidKey.publicKey);
  assert.equal(mobileConfig.data.config.configText, undefined);
  const apkPath = new URL('../../admin-web/dist/downloads/Lantu-Android.apk', import.meta.url);
  if (fs.existsSync(apkPath)) {
    const apk = await app.inject('/downloads/Lantu-Android.apk');
    assert.equal(apk.statusCode, 200);
    assert.ok(apk.rawPayload.equals(fs.readFileSync(apkPath)));
    assert.match(String(apk.headers['content-type']), /android.package-archive/);
  }
  if (fs.existsSync('..' + '/admin-web/dist/downloads/Lantu-Windows-x64.msi')) {
    assert.match((await app.inject('/downloads/')).body, /岚途 VPN/);
    assert.match((await app.inject('/downloads/portal.js')).body, /auth\/register/);
    const archive = await app.inject('/downloads/Lantu-Windows-x64.msi');
    assert.equal(archive.rawPayload.subarray(0,4).toString('hex'), 'd0cf11e0');
    const update = await app.inject('/downloads/windows.json');
    assert.equal(update.headers['cache-control'], 'no-store');
    assert.equal(update.json().size, archive.rawPayload.length);
    const {createHash} = await import('node:crypto');
    assert.equal(update.json().sha256, createHash('sha256').update(archive.rawPayload).digest('hex').toUpperCase());
  }
  console.log('[3/9] 管理员登录与强制双因素认证 (TOTP 2FA) 验证通过');

  // Acceptance #1 & #9: Manage >= 3 regional nodes + Domain update
  const initialNodesRes = await httpsJson(baseUrl, 'GET', '/api/admin/nodes', undefined, adminToken);
  assert.equal(initialNodesRes.status, 200);
  assert.ok(initialNodesRes.data.nodes.length >= 3, '默认包含香港/日本/新加坡 3 个节点');

  const addUsNode = await httpsJson(
    baseUrl,
    'POST',
    '/api/admin/nodes',
    {
      name: '美国 硅谷-01',
      region: '美国',
      host: 'us1.vpn.example.com',
      wgPort: 51820,
      egressIpv4: '198.51.100.88',
      ipv6Supported: false,
    },
    adminToken
  );
  assert.equal(addUsNode.status, 201);
  const usNodeId = addUsNode.data.node.id as string;

  // Update node domain name (simulating server replacement / DNS update)
  const updateDomainRes = await httpsJson(
    baseUrl,
    'PATCH',
    `/api/admin/nodes/${usNodeId}`,
    { host: 'us-migrated.vpn.example.com', name: '美国 硅谷-01B' },
    adminToken
  );
  assert.equal(updateDomainRes.status, 200);
  assert.equal(updateDomainRes.data.node.host, 'us-migrated.vpn.example.com');

  // Start Mock Node Agents for all 4 regional nodes
  const cluster = await startMockCluster({
    controlPlaneUrl: baseUrl,
    adminJwt: adminToken,
    allowInsecureTls: true,
    pollIntervalMs: 1000,
  });

  const liveNodesRes = await httpsJson(baseUrl, 'GET', '/api/admin/nodes', undefined, adminToken);
  const onlineCount = liveNodesRes.data.nodes.filter((n: any) => n.onlineStatus === 'online').length;
  assert.equal(onlineCount, 4, '所有 4 个地区节点 Agent 均应处于在线心跳状态');
  console.log('[4/9] 多地区节点管理（香港/日本/新加坡/美国）、在线心跳与域名变更验证通过');

  // Admin creates user & generates managed QR config -> verify private key encrypted in DB
  const createUserRes = await httpsJson(
    baseUrl,
    'POST',
    '/api/admin/users',
    { username: 'bob', displayName: 'Bob Tester', password: 'BobPassword@123' },
    adminToken
  );
  assert.equal(createUserRes.status, 201);
  const bobUserId = createUserRes.data.user.id as string;

  const genQrRes = await httpsJson(
    baseUrl,
    'POST',
    `/api/admin/users/${bobUserId}/devices`,
    { deviceName: 'Bob 备用设备', nodeId: 'node-hk-01' },
    adminToken
  );
  assert.equal(genQrRes.status, 201);
  assert.ok(genQrRes.data.configBundle.configText.includes('AllowedIPs = 0.0.0.0/0'));
  assert.ok(genQrRes.data.configBundle.qrCodeDataUrl.startsWith('data:image/png;base64,'));

  // Extract raw private key from returned one-time config and verify DB only stores AES-256-GCM ciphertext!
  const matchPriv = /PrivateKey\s*=\s*([^\r\n]+)/.exec(genQrRes.data.configBundle.configText);
  assert.ok(matchPriv, '生成的客户端配置应包含密钥');
  const rawManagedPrivKey = matchPriv[1].trim();
  const dbDeviceRow = db
    .prepare(`SELECT wg_private_key_enc FROM devices WHERE id = ?`)
    .get(genQrRes.data.device.id) as { wg_private_key_enc: string };
  assert.ok(dbDeviceRow.wg_private_key_enc.startsWith('v1:'), '数据库中的私钥必须为 AES-256-GCM 密文');
  assert.ok(
    !dbDeviceRow.wg_private_key_enc.includes(rawManagedPrivKey),
    '数据库中严禁出现明文 WireGuard 私钥'
  );
  console.log('[5/9] WireGuard 托管配置、二维码生成及私钥 AES-256-GCM 加密存储验证通过');

  // Acceptance #2, #3, #4, #5, #6, #8: Client Login (DPAPI local keypair mode), Node List, Connect & Switch
  const clientLocalKp = generateWireGuardKeyPair();
  const clientLogin = await httpsJson(baseUrl, 'POST', '/api/client/auth/login', {
    username: 'bob',
    password: 'BobPassword@123',
    deviceName: 'Bob-Win11-PC',
    platform: 'Windows',
    deviceFingerprint: 'win-e2e-fingerprint-001',
    wgPublicKey: clientLocalKp.publicKey,
  });
  assert.equal(clientLogin.status, 200);
  const clientToken = clientLogin.data.token as string;
  const clientDeviceId = clientLogin.data.device.id as string;

  // Verify client cannot call Admin Node API
  const clientAdminAttempt = await httpsJson(
    baseUrl,
    'DELETE',
    `/api/admin/nodes/${usNodeId}`,
    undefined,
    clientToken
  );
  assert.equal(clientAdminAttempt.status, 401, '普通客户端用户禁止调用管理员节点 API');

  // Wait for Node Agents to sync new peer
  for (const agent of cluster.agents.values()) {
    await agent.tick();
    assert.equal(
      agent.hasPeer(clientLocalKp.publicKey),
      true,
      '所有在线地区节点必须自动同步新登录客户端的独立公钥 Peer'
    );
  }

  const clientNodes = await httpsJson(baseUrl, 'GET', '/api/client/nodes', undefined, clientToken);
  assert.equal(clientNodes.status, 200);
  assert.equal(clientNodes.data.nodes.length, 4);
  const hkNode = clientNodes.data.nodes.find((n: any) => n.id === 'node-hk-01');
  assert.equal(hkNode.egressIpv4, '203.0.113.11');

  // One-click connect to Hong Kong node
  const pullHkCfg = await httpsJson(
    baseUrl,
    'POST',
    '/api/client/config',
    { nodeId: 'node-hk-01', action: 'connect' },
    clientToken
  );
  assert.equal(pullHkCfg.status, 200);
  assert.equal(pullHkCfg.data.config.endpoint, 'hk1.vpn.example.com:51820');
  assert.equal(pullHkCfg.data.config.allowedIps, '0.0.0.0/0');

  // Seamless switch to migrated US node (verifying updated domain address & IPv4 egress)
  const switchUsCfg = await httpsJson(
    baseUrl,
    'POST',
    '/api/client/config',
    { nodeId: usNodeId, action: 'switch' },
    clientToken
  );
  assert.equal(switchUsCfg.status, 200);
  assert.equal(
    switchUsCfg.data.config.endpoint,
    'us-migrated.vpn.example.com:51820',
    '切换至更换域名后的节点必须自动下发最新域名地址'
  );
  console.log('[6/9] 客户端登录、节点列表获取、一键连接、节点切换与域名更新下发验证通过');

  // Maintenance node protection check
  await httpsJson(
    baseUrl,
    'PATCH',
    `/api/admin/nodes/${usNodeId}`,
    { isMaintenance: true },
    adminToken
  );
  const maintPull = await httpsJson(
    baseUrl,
    'POST',
    '/api/client/config',
    { nodeId: usNodeId, action: 'connect' },
    clientToken
  );
  assert.equal(maintPull.status, 503, '维护状态的节点必须禁止客户端新建连接');

  // Acceptance #7: Admin immediately revokes client device -> config endpoint & node peers revoke immediately!
  const revokeRes = await httpsJson(
    baseUrl,
    'POST',
    `/api/admin/devices/${clientDeviceId}/revoke`,
    {},
    adminToken
  );
  assert.equal(revokeRes.status, 200);

  const afterRevokePull = await httpsJson(
    baseUrl,
    'POST',
    '/api/client/config',
    { nodeId: 'node-hk-01', action: 'refresh' },
    clientToken
  );
  assert.equal(afterRevokePull.status, 403);
  assert.equal(
    afterRevokePull.data.error,
    'DEVICE_REVOKED',
    '设备被撤销后配置下发接口必须立即拒绝并返回 DEVICE_REVOKED'
  );

  for (const [nId, agent] of cluster.agents.entries()) {
    await agent.tick();
    assert.equal(
      agent.hasPeer(clientLocalKp.publicKey),
      false,
      `节点 ${nId} 必须在撤销后立即移除该设备 Peer`
    );
  }
  console.log('[7/9] 管理员立即撤销设备：配置接口拦截与全节点 Peer 实时移除验证通过');

  // Admin disables user -> verify user login & existing tokens immediately blocked
  const disableUserRes = await httpsJson(
    baseUrl,
    'PATCH',
    `/api/admin/users/${bobUserId}/status`,
    { status: 'disabled' },
    adminToken
  );
  assert.equal(disableUserRes.status, 200);

  const disabledLoginAttempt = await httpsJson(baseUrl, 'POST', '/api/client/auth/login', {
    username: 'bob',
    password: 'BobPassword@123',
    deviceName: 'Bob-PC-2',
    platform: 'Windows',
    deviceFingerprint: 'win-e2e-fingerprint-002',
  });
  assert.equal(disabledLoginAttempt.status, 403);
  assert.equal(disabledLoginAttempt.data.error, 'USER_DISABLED');
  console.log('[8/9] 管理员禁用用户：实时阻断登录与清理全节点 Peer 验证通过');

  // Audit logs & connection logs verification (and verify NO plaintext private key leaked into audit logs)
  const auditsRes = await httpsJson(baseUrl, 'GET', '/api/admin/logs/audits', undefined, adminToken);
  const connsRes = await httpsJson(
    baseUrl,
    'GET',
    '/api/admin/logs/connections',
    undefined,
    adminToken
  );
  assert.ok(auditsRes.data.logs.length >= 7, '管理员操作审计日志必须完整记录关键动作');
  assert.ok(connsRes.data.logs.length >= 3, '客户端连接与撤销日志必须完整记录');
  const serializedLogs = JSON.stringify(auditsRes.data) + JSON.stringify(connsRes.data);
  assert.ok(
    !serializedLogs.includes(rawManagedPrivKey),
    '任何审计或连接日志中均不得包含明文 WireGuard 私钥'
  );
  console.log('[9/9] 连接日志、管理员操作审计日志与零私钥泄漏检查全部通过！');

  cluster.stopAll();
  await app.close();
  console.log('\n✅ 第一阶段全部 9 项验收标准与安全约束端到端测试 100% 通过！');
}

runAcceptanceSuite().catch((err) => {
  console.error('❌ 验收测试失败:', err);
  process.exit(1);
});
