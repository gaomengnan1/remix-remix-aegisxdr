import type { VulnLevel } from '../components/common/SecurityPrimitives';

export type DiscoverySource = 'passive' | 'easm' | 'merged' | 'manual';
export type RemediationActionType = 'vuln-ticket' | 'monitor-dispatched' | 'block-enforced';
export type RemediationStatus = 'pending' | RemediationActionType | 'pentest-verified';

export interface ExposureVulnDetail {
  cve: string;
  title: string;
  cvss: number;
  severity: VulnLevel;
  component: string;
  description?: string;
  hasExp?: boolean;
  fixAdvice: string;
}

export interface DispatchLogItem {
  id: string;
  time: string;
  actionType?: RemediationActionType;
  action: string;
  target: string;
  status: 'success' | 'failed';
  message: string;
}

export interface ExposureAssetRecord {
  id: string;
  externalIp?: string;
  externalPort?: number;
  internalIp: string;
  internalPort: number;
  assetName: string;
  protocol: string;
  component: string;
  isHighRiskPort: boolean;
  highRiskPortReason?: string;
  isHighRiskComponent: boolean;
  hasWeakPassword?: boolean;
  weakPasswordVulnName?: string;
  weakPasswordNote?: string;
  weakPasswordCredential?: string;
  source: DiscoverySource;
  discoveredAt: string;
  discoveredHoursAgo: number;
  natBypass?: boolean;
  probeTag?: string;
  severity: VulnLevel;
  vulns: ExposureVulnDetail[];
  priorityBoosted: boolean;
  remediationStatus: RemediationStatus;
  pentestStatus?: 'idle' | 'running' | 'completed';
  pentestSummary?: string;
  dispatchLogs: DispatchLogItem[];
}

export const INITIAL_EXPOSURE_ASSETS: ExposureAssetRecord[] = [
  {
    id: 'EXP-01',
    externalIp: '203.0.113.18',
    externalPort: 6379,
    internalIp: '10.24.92.11',
    internalPort: 6379,
    assetName: 'redis-cache-prod-03',
    protocol: 'TCP / RESP',
    component: 'Redis 6.2.6',
    isHighRiskPort: true,
    highRiskPortReason: '高危缓存端口直接暴露互联网且未启用强口令认证',
    isHighRiskComponent: true,
    hasWeakPassword: true,
    weakPasswordVulnName: 'Redis 未启用 AUTH 强认证（空口令访问）',
    weakPasswordNote: 'Redis 6379 端口直接暴露公网且未配置 requirepass 认证口令，攻击者可直接免密读写缓存数据或写入定时任务。',
    weakPasswordCredential: 'default / <空密码>',
    source: 'merged',
    discoveredAt: '今天 10:24',
    discoveredHoursAgo: 2,
    natBypass: true,
    probeTag: 'EASM-NTA-8821',
    severity: 'key-vuln',
    priorityBoosted: true,
    remediationStatus: 'block-enforced',
    pentestStatus: 'completed',
    pentestSummary: '验证存在未授权写入定时任务风险路径，已强制联动阻断外网入向转发。',
    vulns: [
      {
        cve: 'CVE-2023-28856',
        title: 'Redis HINCRBYFLOAT 命令内存越界写入漏洞',
        cvss: 9.1,
        severity: 'key-vuln',
        component: 'Redis 6.2.6',
        hasExp: false,
        description: '认证用户执行特制 HINCRBYFLOAT 参数可触发堆内存越界写入，存在进程崩溃与潜在权限提升风险。',
        fixAdvice: '升级 Redis 至 >= 6.2.12 并禁用公网映射',
      },
      {
        cve: 'CVE-2022-0543',
        title: 'Redis Lua 沙箱逃逸远程代码执行',
        cvss: 10.0,
        severity: 'key-vuln',
        component: 'Redis 6.2.6',
        hasExp: true,
        description: 'Debian/Ubuntu 打包环境中 Lua 引擎暴露 package 全局库，攻击者可通过 EVAL 脚本加载宿主机动态库执行任意系统命令。',
        fixAdvice: '限制内网安全组隔离并升级至 >= 7.0.15',
      },
      {
        cve: 'CVE-2023-41053',
        title: 'Redis 整数溢出导致的缓冲区越界读取',
        cvss: 7.4,
        severity: 'high',
        component: 'Redis 6.2.6',
        description: '处理超长字符串协议长度字段时存在整数计算溢出，可诱导服务端越界读取敏感内存内容。',
        fixAdvice: '启用 ACL 最小权限控制并升级组件版本',
      },
    ],
    dispatchLogs: [
      {
        id: 'log-1',
        time: '10:26:12',
        actionType: 'block-enforced',
        action: '提级 P0 并联动微隔离阻断',
        target: '威胁检测 & 微隔离引擎',
        status: 'success',
        message: '已阻断 203.0.113.18:6379 公网入向转发。',
      },
    ],
  },
  {
    id: 'EXP-02',
    internalIp: '10.24.31.109',
    internalPort: 2375,
    assetName: 'k8s-build-runner-09',
    protocol: 'HTTP / Docker API',
    component: 'Docker Engine 20.10.9',
    isHighRiskPort: true,
    highRiskPortReason: 'Docker Remote API 未加密端口暴露公网，可直接接管宿主机',
    isHighRiskComponent: true,
    hasWeakPassword: false,
    source: 'passive',
    discoveredAt: '今天 08:50',
    discoveredHoursAgo: 4,
    severity: 'key-vuln',
    priorityBoosted: true,
    remediationStatus: 'pending',
    pentestStatus: 'idle',
    vulns: [
      {
        cve: 'CVE-2024-21626',
        title: 'runc 工作目录文件描述符泄露容器逃逸',
        cvss: 8.6,
        severity: 'key-vuln',
        component: 'Docker Engine 20.10.9',
        hasExp: true,
        description: 'runc 启动容器时未正确关闭宿主机 /sys/fs/cgroup 文件描述符，恶意镜像可借 WORKDIR 直接读写宿主机文件系统。',
        fixAdvice: '关闭 2375 非 TLS 端口或启用 mTLS，升级 runc >= 1.1.12',
      },
      {
        cve: 'CVE-2023-28840',
        title: 'Docker Swarm 加密覆盖网络数据包明文泄露',
        cvss: 8.1,
        severity: 'urgent',
        component: 'Docker Engine 20.10.9',
        description: 'Swarm overlay 网络在部分内核转发路径中未能强制 VXLAN 加密，同网段攻击者可嗅探并伪造节点控制流量。',
        fixAdvice: '升级 Docker Engine >= 20.10.24 并关闭公网 API 暴露',
      },
    ],
    dispatchLogs: [],
  },
  {
    id: 'EXP-03',
    externalIp: '203.0.113.45',
    externalPort: 443,
    internalIp: '172.16.8.14',
    internalPort: 8443,
    assetName: 'prod-api-gw-02',
    protocol: 'HTTPS / TLSv1.3',
    component: 'OpenSSL 3.0.7 + Nginx 1.20.1',
    isHighRiskPort: false,
    isHighRiskComponent: false,
    hasWeakPassword: false,
    source: 'easm',
    discoveredAt: '昨天 19:15',
    discoveredHoursAgo: 18,
    natBypass: true,
    probeTag: 'EASM-NTA-7704',
    severity: 'high',
    priorityBoosted: false,
    remediationStatus: 'monitor-dispatched',
    pentestStatus: 'idle',
    vulns: [
      {
        cve: 'CVE-2023-44487',
        title: 'HTTP/2 Rapid Reset 拒绝服务漏洞',
        cvss: 7.5,
        severity: 'high',
        component: 'Nginx 1.20.1',
        description: '攻击者通过高频发送 HEADERS 与 RST_STREAM 帧在不触及并发流上限的情况下耗尽网关 CPU 资源。',
        fixAdvice: '配置连接流并发限流并升级 Nginx >= 1.25.3',
      },
      {
        cve: 'CVE-2023-0286',
        title: 'OpenSSL X.400 地址类型混淆漏洞',
        cvss: 7.4,
        severity: 'high',
        component: 'OpenSSL 3.0.7',
        description: '解析证书吊销列表（CRL）中的 X.400 地址字段时发生指针类型混淆，可导致 TLS 握手线程崩溃或内存泄露。',
        fixAdvice: '升级 OpenSSL 至 >= 3.0.8',
      },
      {
        cve: 'CVE-2022-41741',
        title: 'Nginx mp4 模块越界内存读取漏洞',
        cvss: 5.5,
        severity: 'medium',
        component: 'Nginx 1.20.1',
        description: 'ngx_http_mp4_module 解析畸形音视频元数据时缺乏边界检查，可能触发 Worker 进程异常退出。',
        fixAdvice: '升级 Nginx 并关闭非必要媒体模块',
      },
    ],
    dispatchLogs: [
      {
        id: 'log-3',
        time: '昨天 19:22:08',
        actionType: 'monitor-dispatched',
        action: '下发专项监控规则',
        target: 'NDR Rule #4092',
        status: 'success',
        message: '已开启 HTTP/2 RST_STREAM 突发异常监测。',
      },
    ],
  },
  {
    id: 'EXP-04',
    internalIp: '10.24.12.6',
    internalPort: 22,
    assetName: 'bastion-jump-01',
    protocol: 'SSHv2',
    component: 'OpenSSH 9.3p1',
    isHighRiskPort: true,
    highRiskPortReason: 'SSH 管理端口对全网开放，存在爆破与提权攻击面',
    isHighRiskComponent: false,
    hasWeakPassword: true,
    weakPasswordVulnName: 'SSH 管理账号弱口令命中',
    weakPasswordNote: '公网 22 端口检测到弱口令字典认证命中，外部攻击者可直接登录跳板机获取交互式 Shell 权限。',
    weakPasswordCredential: 'admin / 123456',
    source: 'passive',
    discoveredAt: '2 天前',
    discoveredHoursAgo: 52,
    severity: 'urgent',
    priorityBoosted: true,
    remediationStatus: 'vuln-ticket',
    pentestStatus: 'idle',
    vulns: [
      {
        cve: 'CVE-2024-6387',
        title: 'OpenSSH regreSSHion 信号处理远程代码执行',
        cvss: 8.1,
        severity: 'urgent',
        component: 'OpenSSH 9.3p1',
        description: 'sshd 在 LoginGraceTime 超时信号处理函数内存在异步信号不安全调用竞争条件，可在未认证状态下以 root 权限执行代码。',
        fixAdvice: '限制仅办公出口 IP 访问 22 端口，升级 OpenSSH >= 9.8p1',
      },
      {
        cve: 'CVE-2023-48795',
        title: 'SSH Terrapin 前缀截断中间人降级攻击',
        cvss: 5.9,
        severity: 'medium',
        component: 'OpenSSH 9.3p1',
        description: '在 ChaCha20-Poly1305 或 Encrypt-then-MAC 握手中，中间人可篡改序列号实现扩展协商报文截断。',
        fixAdvice: '启用严格密钥交换扩展并升级 OpenSSH >= 9.6p1',
      },
    ],
    dispatchLogs: [
      {
        id: 'log-4',
        time: '2 天前 14:10',
        actionType: 'vuln-ticket',
        action: '推送漏洞修复工单 #VUL-9084',
        target: '漏洞治理中心',
        status: 'success',
        message: '已指派负责人林致远，SLA 剩余 18 小时。',
      },
    ],
  },
  {
    id: 'EXP-05',
    internalIp: '172.16.19.44',
    internalPort: 9200,
    assetName: 'es-audit-log-01',
    protocol: 'HTTP / REST',
    component: 'Elasticsearch 7.10.2',
    isHighRiskPort: true,
    highRiskPortReason: '检索端口暴露外网，存在审计索引泄露风险',
    isHighRiskComponent: true,
    hasWeakPassword: false,
    source: 'passive',
    discoveredAt: '5 天前',
    discoveredHoursAgo: 120,
    severity: 'medium',
    priorityBoosted: false,
    remediationStatus: 'pending',
    pentestStatus: 'idle',
    vulns: [
      {
        cve: 'CVE-2021-44228',
        title: 'Log4j2 JNDI 注入历史兼容风险',
        cvss: 6.4,
        severity: 'medium',
        component: 'Elasticsearch 7.10.2',
        description: '日志检索查询参数在特定插件配置下触发遗留 JNDI 解析路径，受沙箱限制仍存在外联探测信息泄露风险。',
        fixAdvice: '收回公网映射，仅允许内网日志节点访问',
      },
      {
        cve: 'CVE-2021-39153',
        title: 'XStream 反序列化信息泄露风险',
        cvss: 3.7,
        severity: 'low',
        component: 'Elasticsearch 7.10.2',
        description: '管理接口处理 XML 序列化请求时未完全禁止外部实体引用，可造成内网探测或非敏感配置读取。',
        fixAdvice: '升级依赖包并限制管理接口来源网段',
      },
    ],
    dispatchLogs: [],
  },
  {
    id: 'EXP-06',
    externalIp: '203.0.113.88',
    externalPort: 3389,
    internalIp: '192.168.40.25',
    internalPort: 3389,
    assetName: 'erp-win-app-04',
    protocol: 'RDP',
    component: 'Windows Server 2019 RDP',
    isHighRiskPort: true,
    highRiskPortReason: '远程桌面直接暴露互联网，易成为勒索入口',
    isHighRiskComponent: false,
    hasWeakPassword: true,
    weakPasswordVulnName: 'RDP 远程桌面账户弱口令风险',
    weakPasswordNote: 'RDP 账户策略未开启复杂口令与登录失败锁定阈值，持续遭受公网密码喷洒试探。',
    weakPasswordCredential: 'Administrator / Admin@123',
    source: 'easm',
    discoveredAt: '12 天前',
    discoveredHoursAgo: 288,
    natBypass: true,
    probeTag: 'EASM-NTA-6190',
    severity: 'low',
    priorityBoosted: false,
    remediationStatus: 'monitor-dispatched',
    pentestStatus: 'idle',
    vulns: [],
    dispatchLogs: [
      {
        id: 'log-6',
        time: '12 天前 11:05',
        actionType: 'monitor-dispatched',
        action: '下发 RDP 爆破专项监控',
        target: 'NDR Rule #3910',
        status: 'failed',
        message: '边缘探针连接中断导致规则同步失败，请重试。',
      },
    ],
  },
  {
    id: 'EXP-07',
    internalIp: '10.24.60.15',
    internalPort: 8080,
    assetName: 'docs-portal-edge',
    protocol: 'HTTP/1.1',
    component: 'Nginx 1.24.0',
    isHighRiskPort: false,
    isHighRiskComponent: false,
    hasWeakPassword: false,
    source: 'passive',
    discoveredAt: '14 天前',
    discoveredHoursAgo: 336,
    severity: 'low',
    priorityBoosted: false,
    remediationStatus: 'pending',
    pentestStatus: 'idle',
    vulns: [
      {
        cve: 'CVE-2023-49110',
        title: 'HTTP Server 响应头组件版本信息泄露',
        cvss: 3.1,
        severity: 'low',
        component: 'Nginx 1.24.0',
        description: '默认 Server 响应头直接返回完整 Nginx 版本号，便于攻击者指纹识别与针对性漏洞匹配。',
        fixAdvice: '配置 server_tokens off 并启用强制 HTTPS 重定向',
      },
    ],
    dispatchLogs: [],
  },
];
