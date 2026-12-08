export interface IngestTarget {
  kind: 'asset' | 'service';
  id: string;
  title: string;
  ip: string;
  hostname: string;
  os?: string;
  port?: number;
  protocol?: 'TCP' | 'UDP';
  service?: string;
  source?: string;
}

export interface FingerprintPortRow {
  id: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  fingerprint: string;
  version: string;
  /** 是否入库该端口服务 */
  ingest: boolean;
}

export interface FingerprintResult {
  confidence: number;
  ip: string;
  hostname: string;
  os: string;
  ports: FingerprintPortRow[];
}

export interface VulnScanFinding {
  id: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  cve: string;
  title: string;
  level: '紧急' | '高危' | '中危' | '低危';
  cvss: number;
  /** 是否入库该漏洞 */
  ingest: boolean;
}

export interface VulnScanResult {
  scannedPorts: number;
  durationSec: number;
  findings: VulnScanFinding[];
}

export const INGEST_BIZ_GROUPS = [
  { value: 'app-ops-1', label: '应用运维一组' },
  { value: 'billing', label: '计费研发' },
  { value: 'middleware', label: '中间件组' },
  { value: 'container', label: '容器平台' },
  { value: 'network', label: '网络组' },
  { value: 'sec-ops', label: '安全运营部' },
];

export const INGEST_TOKENS = [
  { value: 'tok-prod-aegis-2026', label: '生产注册令牌 · tok-prod-aegis-2026' },
  { value: 'tok-dmz-edge-88', label: 'DMZ 边缘令牌 · tok-dmz-edge-88' },
  { value: 'tok-lab-temp-31', label: '实验环境令牌 · tok-lab-temp-31' },
];

export const DEFAULT_INGEST_HOST = '10.70.70.120';

function portRow(
  port: number,
  protocol: 'TCP' | 'UDP',
  service: string,
  fingerprint: string,
  version: string,
  ingest = true,
): FingerprintPortRow {
  return {
    id: `${port}-${protocol}`,
    port,
    protocol,
    service,
    fingerprint,
    version,
    ingest,
  };
}

export function buildFingerprintResult(target: IngestTarget): FingerprintResult {
  if (target.kind === 'service') {
    const service = target.service ?? 'unknown';
    const version =
      service.includes('Redis')
        ? '6.2.14'
        : service.includes('Tomcat')
          ? '9.0.98'
          : service.includes('Elasticsearch')
            ? '7.17.21'
            : 'unknown';
    return {
      confidence: 0.93,
      ip: target.ip,
      hostname: target.hostname,
      os: target.os ?? 'Unknown',
      ports: [
        portRow(
          target.port ?? 0,
          target.protocol ?? 'TCP',
          service,
          `${service.toLowerCase().replace(/\s+/g, '-')}-banner`,
          version,
          true,
        ),
      ],
    };
  }

  if (target.id === 'na-1') {
    return {
      confidence: 0.91,
      ip: target.ip,
      hostname: target.hostname,
      os: target.os ?? 'Ubuntu 22.04',
      ports: [
        portRow(22, 'TCP', 'SSH', 'openssh', '8.9p1', true),
        portRow(10250, 'TCP', 'kubelet', 'kubernetes-kubelet', '1.28.4', true),
        portRow(3000, 'TCP', 'NodePort', 'http-nodeport', 'unknown', true),
        portRow(9100, 'TCP', 'node-exporter', 'prometheus-node-exporter', '1.7.0', true),
      ],
    };
  }

  if (target.id === 'na-2') {
    return {
      confidence: 0.94,
      ip: target.ip,
      hostname: target.hostname,
      os: target.os ?? 'CentOS 7.9',
      ports: [
        portRow(80, 'TCP', 'HTTP', 'nginx', '1.24.0', true),
        portRow(443, 'TCP', 'HTTPS', 'nginx-ssl', '1.24.0', true),
        portRow(22, 'TCP', 'SSH', 'openssh', '7.4p1', false),
      ],
    };
  }

  if (target.id === 'na-3') {
    return {
      confidence: 0.89,
      ip: target.ip,
      hostname: target.hostname,
      os: target.os ?? 'Rocky 9.3',
      ports: [
        portRow(8081, 'TCP', 'Flink UI', 'apache-flink', '1.18.1', true),
        portRow(6123, 'TCP', 'Flink RPC', 'flink-rpc', '1.18.1', true),
        portRow(22, 'TCP', 'SSH', 'openssh', '8.7p1', true),
      ],
    };
  }

  return {
    confidence: 0.9,
    ip: target.ip,
    hostname: target.hostname,
    os: target.os ?? 'Linux',
    ports: [
      portRow(22, 'TCP', 'SSH', 'openssh', '8.0p1', true),
      portRow(443, 'TCP', 'HTTPS', 'openssl-http', '1.1.1', true),
    ],
  };
}

export function buildVulnScanResult(
  target: IngestTarget,
  ports?: FingerprintPortRow[],
): VulnScanResult {
  const sourcePorts =
    ports && ports.length > 0
      ? ports
      : target.kind === 'service'
        ? [
            {
              id: `${target.port}-TCP`,
              port: target.port ?? 0,
              protocol: (target.protocol ?? 'TCP') as 'TCP' | 'UDP',
              service: target.service ?? 'unknown',
              fingerprint: '',
              version: '',
              ingest: true,
            },
          ]
        : buildFingerprintResult(target).ports;

  const findings: VulnScanFinding[] = [];
  sourcePorts.forEach((p) => {
    const svc = p.service.toLowerCase();
    if (svc.includes('redis') || p.port === 6379) {
      findings.push(
        {
          id: `${p.port}-CVE-2022-0543`,
          port: p.port,
          protocol: p.protocol,
          service: p.service,
          cve: 'CVE-2022-0543',
          title: 'Redis Lua Sandbox Escape',
          level: '紧急',
          cvss: 9.8,
          ingest: true,
        },
        {
          id: `${p.port}-CVE-2025-49844`,
          port: p.port,
          protocol: p.protocol,
          service: p.service,
          cve: 'CVE-2025-49844',
          title: 'Redis Auth Bypass',
          level: '高危',
          cvss: 8.1,
          ingest: true,
        },
      );
      return;
    }
    if (svc.includes('tomcat') || p.port === 8080) {
      findings.push({
        id: `${p.port}-CVE-2025-24813`,
        port: p.port,
        protocol: p.protocol,
        service: p.service,
        cve: 'CVE-2025-24813',
        title: 'Tomcat Partial PUT RCE',
        level: '紧急',
        cvss: 9.8,
        ingest: true,
      });
      return;
    }
    if (svc.includes('ssh') || p.port === 22) {
      findings.push(
        {
          id: `${p.port}-CVE-2024-6387`,
          port: p.port,
          protocol: p.protocol,
          service: p.service,
          cve: 'CVE-2024-6387',
          title: 'OpenSSH Race Condition',
          level: '高危',
          cvss: 8.1,
          ingest: true,
        },
        {
          id: `${p.port}-CVE-2023-38408`,
          port: p.port,
          protocol: p.protocol,
          service: p.service,
          cve: 'CVE-2023-38408',
          title: 'OpenSSH Agent Forwarding',
          level: '中危',
          cvss: 6.5,
          ingest: false,
        },
      );
      return;
    }
    if (p.port === 443 || svc.includes('https') || svc.includes('nginx')) {
      findings.push({
        id: `${p.port}-CVE-2023-44487`,
        port: p.port,
        protocol: p.protocol,
        service: p.service,
        cve: 'CVE-2023-44487',
        title: 'HTTP/2 Rapid Reset',
        level: '高危',
        cvss: 7.5,
        ingest: true,
      });
      return;
    }
    findings.push({
      id: `${p.port}-GENERIC-INFO`,
      port: p.port,
      protocol: p.protocol,
      service: p.service,
      cve: 'INFO-EXPOSURE',
      title: `${p.service} 信息暴露`,
      level: '低危',
      cvss: 3.1,
      ingest: false,
    });
  });

  return {
    scannedPorts: sourcePorts.length,
    durationSec: 18 + sourcePorts.length * 2,
    findings,
  };
}

export type AgentInstallPlatform = 'x86_64' | 'arm64' | 'msi';

/** 与工作台 / 微隔离安装指引一致的 AGENT 安装命令 */
export function buildAgentInstallCommand(opts: {
  host: string;
  name: string;
  group: string;
  token: string;
  platform?: AgentInstallPlatform;
}) {
  const platform = opts.platform ?? 'x86_64';
  if (platform === 'msi') {
    return `msiexec /i AegisAgent.msi /qn SERVER="${opts.host}" AGENT_NAME="${opts.name}" GROUP="${opts.group}" TOKEN="${opts.token}"`;
  }
  return `curl -fsSL https://${opts.host}/install.sh | sudo bash -s -- \\\n  --arch ${platform} --server "${opts.host}" \\\n  --name "${opts.name}" --group "${opts.group}" \\\n  --token "${opts.token}"`;
}
