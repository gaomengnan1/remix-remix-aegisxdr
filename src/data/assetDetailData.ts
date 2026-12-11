import { VulnLevel } from '../components/common/SecurityPrimitives';
import {
  AGENT_POLICY_ROWS,
  AgentPolicyAction,
  AgentPolicyDirection,
  AgentPolicyProtocol,
} from './agentPolicyData';
import { PORT_CONVERGE_TARGETS } from './assetAccessGraph';
import { AssetListRecord, AssetPortRecord } from './assetListData';
import { ExposureAssetRecord } from './exposureAssets';
import { AssetVulnRecord } from '../types/navigation';
import { RiskStatus, VulnerabilityRecord } from '../types/aegis';

export type PortConvergenceStatus = '已收敛' | '未收敛';
export type PortVulnRiskStatus = '未修复' | '修复中' | '已收敛' | '已修复' | '已忽略';

export interface AssetPortVulnerability {
  id: string;
  title: string;
  level: VulnLevel;
  cveId: string;
  vulnType: string;
  riskStatus: PortVulnRiskStatus;
  cvss?: number;
}

export interface AssetPortPolicy {
  id: string;
  ip: string;
  port: number;
  ruleId: string;
  protocol: AgentPolicyProtocol;
  direction: AgentPolicyDirection;
  action: AgentPolicyAction;
  hitCount?: number;
  updatedAt?: string;
}

export interface AssetPortDetailItem extends AssetPortRecord {
  version: string;
  fingerprint: string;
  serviceType: string;
  convergenceStatus: PortConvergenceStatus;
  isAlive: boolean;
  vulnerabilities: AssetPortVulnerability[];
  policies: AssetPortPolicy[];
  hasPolicy: boolean;
  exposures: ExposureAssetRecord[];
}

export interface AssetDetailBundle {
  ports: AssetPortDetailItem[];
  exposures: ExposureAssetRecord[];
  unmappedExposures: ExposureAssetRecord[];
  exposedPortsCount: number;
  totalVulns: number;
  highRiskVulns: number;
  policyCoveredPorts: number;
  totalPolicies: number;
  alivePorts: number;
  convergedPorts: number;
}

interface PortSpecPreset {
  serviceType: string;
  version: string;
  fingerprint: string;
  vulns: Array<{
    cveId: string;
    title: string;
    level: VulnLevel;
    vulnType: string;
    cvss: number;
  }>;
}

const PORT_SPEC_PRESETS: Record<number, PortSpecPreset> = {
  21: {
    serviceType: '文件传输服务',
    version: 'vsftpd 3.0.3',
    fingerprint: '220 (vsFTPd 3.0.3) Anonymous FTP',
    vulns: [
      {
        cveId: 'CVE-2025-44102',
        title: 'FTP 明文凭证传输与匿名目录遍历风险',
        level: 'high',
        vulnType: '信息泄露',
        cvss: 7.8,
      },
    ],
  },
  22: {
    serviceType: '远程管理服务',
    version: 'OpenSSH 9.6p1',
    fingerprint: 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13',
    vulns: [
      {
        cveId: 'CVE-2026-21904',
        title: 'OpenSSH 认证前条件竞争导致远程代码执行',
        level: 'key-vuln',
        vulnType: '远程代码执行',
        cvss: 9.5,
      },
      {
        cveId: 'CVE-2025-26465',
        title: 'OpenSSH 客户端与服务端中间人验证绕过',
        level: 'medium',
        vulnType: '认证绕过',
        cvss: 6.4,
      },
    ],
  },
  23: {
    serviceType: '远程管理服务',
    version: 'BusyBox telnetd 1.36.1',
    fingerprint: 'Telnet Login Prompt (Legacy Unencrypted)',
    vulns: [
      {
        cveId: 'CVE-2025-39110',
        title: 'Telnet 明文管理协议暴露与弱口令爆破面',
        level: 'urgent',
        vulnType: '明文传输 / 弱口令',
        cvss: 8.8,
      },
    ],
  },
  80: {
    serviceType: 'Web 应用服务',
    version: 'nginx 1.24.0',
    fingerprint: 'nginx/1.24.0 (Ubuntu) Server: HTTP/1.1',
    vulns: [
      {
        cveId: 'CVE-2025-23419',
        title: 'HTTP/2 与虚拟主机会话复用导致权限校验绕过',
        level: 'high',
        vulnType: '认证绕过',
        cvss: 7.5,
      },
    ],
  },
  443: {
    serviceType: 'Web 应用与 TLS 网关',
    version: 'nginx 1.24.0 / OpenSSL 3.0.13',
    fingerprint: 'nginx/1.24.0 TLSv1.3 ALPN h2',
    vulns: [
      {
        cveId: 'CVE-2026-21409',
        title: 'Ingress / TLS 网关请求头走私导致后端路由越权',
        level: 'key-vuln',
        vulnType: '权限提升',
        cvss: 9.3,
      },
      {
        cveId: 'CVE-2025-51088',
        title: 'OpenSSL X.509 证书链校验栈溢出风险',
        level: 'medium',
        vulnType: '拒绝服务',
        cvss: 5.9,
      },
    ],
  },
  445: {
    serviceType: '文件共享服务',
    version: 'Samba 4.19.5 / SMBv3',
    fingerprint: 'SMB 3.1.1 Dialects [0x0202..0x0311]',
    vulns: [
      {
        cveId: 'CVE-2025-48120',
        title: 'SMB 协议报文解析越界写入远程代码执行',
        level: 'urgent',
        vulnType: '远程代码执行',
        cvss: 8.9,
      },
    ],
  },
  1521: {
    serviceType: '关系型数据库服务',
    version: 'Oracle Database 19c (19.22)',
    fingerprint: 'TNS Listener Version 19.0.0.0.0',
    vulns: [
      {
        cveId: 'CVE-2025-30741',
        title: 'Oracle TNS Listener 远程注册劫持与权限提升',
        level: 'high',
        vulnType: '权限提升',
        cvss: 7.9,
      },
    ],
  },
  3306: {
    serviceType: '关系型数据库服务',
    version: 'MySQL 8.0.39',
    fingerprint: 'MySQL 8.0.39-0ubuntu0.22.04.1 (caching_sha2_password)',
    vulns: [
      {
        cveId: 'CVE-2025-21548',
        title: 'MySQL Optimizer 子查询解析空指针拒绝服务',
        level: 'medium',
        vulnType: '拒绝服务',
        cvss: 6.5,
      },
    ],
  },
  3389: {
    serviceType: '远程桌面服务',
    version: 'Microsoft RDP 10.0',
    fingerprint: 'MS-RDPBCGR CredSSP/NLA Enabled',
    vulns: [
      {
        cveId: 'CVE-2025-29842',
        title: 'Windows 远程桌面网关通道认证前信息泄露',
        level: 'high',
        vulnType: '信息泄露',
        cvss: 7.4,
      },
    ],
  },
  5432: {
    serviceType: '关系型数据库服务',
    version: 'PostgreSQL 16.3',
    fingerprint: 'PostgreSQL 16.3 SCRAM-SHA-256',
    vulns: [
      {
        cveId: 'CVE-2025-42071',
        title: 'PostgreSQL PL/pgSQL 参数校验绕过导致提权',
        level: 'high',
        vulnType: '权限提升',
        cvss: 7.6,
      },
    ],
  },
  6379: {
    serviceType: '缓存与内存数据库',
    version: 'Redis 7.2.4',
    fingerprint: 'redis_version:7.2.4 os:Linux x86_64',
    vulns: [
      {
        cveId: 'CVE-2026-18432',
        title: 'Redis Lua 沙箱逃逸与宿主机内存越界写入',
        level: 'key-vuln',
        vulnType: '远程代码执行',
        cvss: 9.2,
      },
      {
        cveId: 'CVE-2025-49112',
        title: 'Redis 未授权访问或弱口令导致持久化写入控制',
        level: 'urgent',
        vulnType: '未授权访问',
        cvss: 8.6,
      },
    ],
  },
  8080: {
    serviceType: 'Java / 应用容器服务',
    version: 'Apache Tomcat 10.1.28',
    fingerprint: 'Apache-Coyote/1.1 SpringBoot Embedded',
    vulns: [
      {
        cveId: 'CVE-2026-27741',
        title: 'Spring Cloud Gateway SpEL 表达式远程注入',
        level: 'urgent',
        vulnType: '表达式注入',
        cvss: 8.5,
      },
      {
        cveId: 'CVE-2026-19832',
        title: 'Tomcat AJP / HTTP 请求路径规范化绕过',
        level: 'high',
        vulnType: '路径穿越',
        cvss: 8.1,
      },
    ],
  },
  9090: {
    serviceType: '可观测性与监控服务',
    version: 'Prometheus 2.53.1',
    fingerprint: 'Prometheus-Server/2.53.1 (/metrics)',
    vulns: [
      {
        cveId: 'CVE-2025-38405',
        title: 'Prometheus 管理接口未鉴权暴露集群拓扑与凭据指标',
        level: 'medium',
        vulnType: '未授权访问',
        cvss: 6.2,
      },
    ],
  },
  9200: {
    serviceType: '检索与分析中间件',
    version: 'Elasticsearch 8.14.2',
    fingerprint: 'elasticsearch/8.14.2 (Lucene 9.10)',
    vulns: [
      {
        cveId: 'CVE-2025-37119',
        title: 'Elasticsearch Painless 脚本沙箱逃逸风险',
        level: 'high',
        vulnType: '远程代码执行',
        cvss: 8.0,
      },
    ],
  },
  11211: {
    serviceType: '缓存与内存数据库',
    version: 'Memcached 1.6.26',
    fingerprint: 'STAT version 1.6.26 (UDP/TCP)',
    vulns: [
      {
        cveId: 'CVE-2025-33018',
        title: 'Memcached 未开启 SASL 鉴权导致敏感缓存读取与放大攻击',
        level: 'high',
        vulnType: '未授权访问',
        cvss: 7.7,
      },
    ],
  },
  27017: {
    serviceType: '文档型数据库服务',
    version: 'MongoDB 7.0.12',
    fingerprint: 'MongoDB WireProtocol v17',
    vulns: [
      {
        cveId: 'CVE-2025-41908',
        title: 'MongoDB 聚合管道构造畸形 BSON 触发越界读取',
        level: 'medium',
        vulnType: '信息泄露',
        cvss: 6.8,
      },
    ],
  },
};

function hashText(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function mapVulnSeverityToLevel(
  severity: VulnerabilityRecord['severity'],
  priority?: VulnerabilityRecord['priority']
): VulnLevel {
  if (severity === 'critical' && priority === 'urgent') return 'key-vuln';
  if (severity === 'critical') return 'urgent';
  if (severity === 'high') return 'high';
  if (severity === 'medium') return 'medium';
  return 'low';
}

function mapRiskStatusToLabel(
  status: RiskStatus,
  converged: boolean
): PortVulnRiskStatus {
  if (status === 'fixed') return '已修复';
  if (status === 'contained') return '已收敛';
  if (status === 'ignored') return '已忽略';
  if (status === 'pending') return converged ? '已收敛' : '修复中';
  return converged ? '已收敛' : '未修复';
}

function inferVulnTypeFromTitle(title: string, cwe?: string): string {
  if (/远程代码执行|RCE|沙箱逃逸|命令执行/i.test(title)) return '远程代码执行';
  if (/注入|SpEL|SQL/i.test(title)) return '注入漏洞';
  if (/未授权|未鉴权/i.test(title)) return '未授权访问';
  if (/越权|权限提升|提权/i.test(title)) return '权限提升';
  if (/绕过/i.test(title)) return '认证绕过';
  if (/路径穿越|目录遍历/i.test(title)) return '路径穿越';
  if (/泄露/i.test(title)) return '信息泄露';
  if (/拒绝服务|溢出/i.test(title)) return '拒绝服务';
  if (cwe === 'CWE-362') return '条件竞争';
  if (cwe === 'CWE-787') return '内存越界';
  return '组件安全漏洞';
}

function derivePoliciesForPort(
  asset: AssetListRecord,
  portRec: AssetPortRecord
): AssetPortPolicy[] {
  const policies: AssetPortPolicy[] = [];
  const seenRuleIds = new Set<string>();

  // 1. 先匹配真实 AGENT_POLICY_ROWS 台账
  AGENT_POLICY_ROWS.forEach((row) => {
    const matchesAsset = row.dstIp === asset.ip || row.srcIp === asset.ip;
    const matchesPort = row.port === portRec.port;
    if (matchesAsset && matchesPort && !seenRuleIds.has(row.ruleId)) {
      seenRuleIds.add(row.ruleId);
      policies.push({
        id: row.id,
        ip: row.direction === '入站' ? row.srcIp : row.dstIp,
        port: row.port,
        ruleId: row.ruleId,
        protocol: row.protocol,
        direction: row.direction,
        action: row.action,
        hitCount: row.hitCount,
        updatedAt: `${row.updatedDay} ${row.updatedTime}`,
      });
    }
  });

  // 2. 匹配微隔离拓扑节点下发规则
  Object.values(PORT_CONVERGE_TARGETS).forEach((target) => {
    if (target.ip === asset.ip && target.port === portRec.port) {
      target.existingRules.forEach((rule, idx) => {
        const ruleId = `RULE-${portRec.port}0${idx + 1}`;
        if (!seenRuleIds.has(ruleId)) {
          seenRuleIds.add(ruleId);
          policies.push({
            id: `tc-${target.id}-${idx}`,
            ip: rule.src,
            port: portRec.port,
            ruleId,
            protocol: portRec.protocol,
            direction: '入站',
            action: rule.action === 'ALLOW' ? '允许' : '拒绝',
            updatedAt: rule.createdAt,
          });
        }
      });
    }
  });

  if (policies.length > 0) return policies;

  // 3. 若未在静态表命中，按资产 Agent 与端口收敛态势确定性生成下发策略（部分端口故意保持未下发，便于直观区分）
  const seedHash = hashText(`${asset.ip}:${portRec.port}:${portRec.service}`);
  const agentDeployed = asset.agentStatus !== '未部署';
  if (portRec.probeStatus === '已收敛') {
    const baseRuleNum = 20000 + (seedHash % 7900);
    const subnetPrefix = asset.ip.split('.').slice(0, 2).join('.');
    const allowSrcIp =
      portRec.exposure === '仅本地'
        ? '127.0.0.1/32'
        : portRec.port === 22 || portRec.port === 3389
        ? '10.16.8.0/24'
        : `${subnetPrefix}.0.0/16`;

    return [
      {
        id: `gen-${asset.id}-${portRec.port}-allow`,
        ip: allowSrcIp,
        port: portRec.port,
        ruleId: `RULE-${baseRuleNum}`,
        protocol: portRec.protocol,
        direction: '入站',
        action: '允许',
        hitCount: 120 + (seedHash % 1800),
        updatedAt: asset.updatedAt,
      },
      {
        id: `gen-${asset.id}-${portRec.port}-deny`,
        ip: '0.0.0.0/0',
        port: portRec.port,
        ruleId: `RULE-${baseRuleNum + 1}`,
        protocol: portRec.protocol,
        direction: '入站',
        action: '拒绝',
        hitCount: seedHash % 48,
        updatedAt: asset.updatedAt,
      },
    ];
  }

  // 未部署 Agent 且非已收敛端口 => 暂未下发策略（未收敛）
  if (!agentDeployed) {
    return [];
  }

  // 在线/已部署资产：仅部分端口已下发策略收敛，其余保持未收敛且无策略
  const shouldHavePolicy = seedHash % 10 < 5 || (asset.criticality === '核心' && seedHash % 3 !== 0);

  if (!shouldHavePolicy) {
    return [];
  }

  const baseRuleNum = 20000 + (seedHash % 7900);
  const subnetPrefix = asset.ip.split('.').slice(0, 2).join('.');
  const allowSrcIp =
    portRec.exposure === '仅本地'
      ? '127.0.0.1/32'
      : portRec.port === 22 || portRec.port === 3389
      ? '10.16.8.0/24'
      : `${subnetPrefix}.0.0/16`;

  policies.push({
    id: `gen-${asset.id}-${portRec.port}-allow`,
    ip: allowSrcIp,
    port: portRec.port,
    ruleId: `RULE-${baseRuleNum}`,
    protocol: portRec.protocol,
    direction: '入站',
    action: '允许',
    hitCount: 120 + (seedHash % 1800),
    updatedAt: asset.updatedAt,
  });

  if (portRec.exposure !== '公网暴露' || seedHash % 2 === 0) {
    policies.push({
      id: `gen-${asset.id}-${portRec.port}-deny`,
      ip: '0.0.0.0/0',
      port: portRec.port,
      ruleId: `RULE-${baseRuleNum + 1}`,
      protocol: portRec.protocol,
      direction: '入站',
      action: '拒绝',
      hitCount: seedHash % 48,
      updatedAt: asset.updatedAt,
    });
  }

  return policies;
}

function deriveConvergenceStatus(policies: AssetPortPolicy[]): PortConvergenceStatus {
  // 端口仅存在两种状态：有对应策略即「已收敛」，无策略即「未收敛」
  return policies.length > 0 ? '已收敛' : '未收敛';
}

function deriveVulnsForPort(
  asset: AssetListRecord,
  portRec: AssetPortRecord,
  convergenceStatus: PortConvergenceStatus,
  vulnRecords: VulnerabilityRecord[],
  assetVulns: AssetVulnRecord[],
  portExposures: ExposureAssetRecord[]
): AssetPortVulnerability[] {
  const result: AssetPortVulnerability[] = [];
  const seenCve = new Set<string>();
  const isConverged = convergenceStatus === '已收敛';

  // 1. 匹配全局 vulnRecords
  vulnRecords.forEach((v) => {
    const ipMatch = v.assetIp === asset.ip || v.assetName === asset.name;
    const portMatch = v.ports.includes(String(portRec.port));
    if (ipMatch && portMatch && !seenCve.has(v.cveId)) {
      seenCve.add(v.cveId);
      result.push({
        id: v.id,
        title: v.title,
        level: mapVulnSeverityToLevel(v.severity, v.priority),
        cveId: v.cveId,
        vulnType: inferVulnTypeFromTitle(v.title, v.cwe),
        riskStatus: mapRiskStatusToLabel(v.status, isConverged),
        cvss: v.cvss,
      });
    }
  });

  // 2. 匹配 ASSET_VULNS 补充包漏洞
  assetVulns.forEach((av) => {
    const ipMatch = av.ip === asset.ip || av.assetName === asset.name;
    const serviceMatch = av.package.toLowerCase().includes(portRec.service.toLowerCase());
    if (ipMatch && serviceMatch && !seenCve.has(av.cve)) {
      seenCve.add(av.cve);
      result.push({
        id: av.id,
        title: `${av.package} 组件已知高危安全漏洞`,
        level: av.severity === 'critical' ? 'urgent' : av.severity,
        cveId: av.cve,
        vulnType: '组件漏洞',
        riskStatus:
          av.patchStatus === '已下发补丁'
            ? '修复中'
            : isConverged
            ? '已收敛'
            : '未修复',
        cvss: av.cvss,
      });
    }
  });

  // 3. 合并来自暴露面记录的漏洞（若存在）
  portExposures.forEach((exp) => {
    exp.vulns.forEach((ev, idx) => {
      if (!seenCve.has(ev.cve)) {
        seenCve.add(ev.cve);
        result.push({
          id: `exp-v-${exp.id}-${idx}`,
          title: ev.title,
          level: ev.severity,
          cveId: ev.cve,
          vulnType: inferVulnTypeFromTitle(ev.title),
          riskStatus:
            isConverged || exp.remediationStatus === 'block-enforced'
              ? '已收敛'
              : exp.remediationStatus === 'vuln-ticket'
              ? '修复中'
              : '未修复',
          cvss: ev.cvss,
        });
      }
    });
  });

  if (result.length > 0) return result;

  // 3. 根据端口服务指纹确定性补充（已收敛且低暴露的部分端口保留 0 漏洞，确保展示真实分布）
  const preset = PORT_SPEC_PRESETS[portRec.port];
  const seedHash = hashText(`${asset.id}:${portRec.port}`);

  if (portRec.probeStatus === '失活' && seedHash % 3 === 0) {
    return [];
  }
  if (portRec.exposure === '仅本地' && convergenceStatus === '已收敛' && seedHash % 2 === 0) {
    return [];
  }

  if (preset) {
    const count =
      portRec.exposure === '公网暴露'
        ? preset.vulns.length
        : seedHash % 4 === 0
        ? 0
        : 1;
    preset.vulns.slice(0, count).forEach((item, idx) => {
      if (!seenCve.has(item.cveId)) {
        seenCve.add(item.cveId);
        let riskStatus: PortVulnRiskStatus = '未修复';
        if (isConverged) {
          riskStatus = '已收敛';
        } else if (asset.agentStatus === '在线' && idx === 1) {
          riskStatus = '修复中';
        } else if (seedHash % 7 === 0) {
          riskStatus = '已修复';
        }
        result.push({
          id: `pv-${asset.id}-${portRec.port}-${idx}`,
          title: item.title,
          level: item.level,
          cveId: item.cveId,
          vulnType: item.vulnType,
          riskStatus,
          cvss: item.cvss,
        });
      }
    });
    return result;
  }

  // 非标端口兜底
  if (portRec.exposure !== '仅本地' && seedHash % 2 === 0) {
    result.push({
      id: `pv-${asset.id}-${portRec.port}-custom`,
      title: `${portRec.service} 服务端口未授权访问与版本暴露风险`,
      level: portRec.exposure === '公网暴露' ? 'high' : 'medium',
      cveId: `CVE-2026-${11000 + (seedHash % 8000)}`,
      vulnType: '服务暴露',
      riskStatus: isConverged ? '已收敛' : '未修复',
      cvss: portRec.exposure === '公网暴露' ? 7.4 : 5.6,
    });
  }

  return result;
}

export function buildAssetDetailBundle(
  asset: AssetListRecord,
  vulnRecords: VulnerabilityRecord[] = [],
  assetVulns: AssetVulnRecord[] = [],
  exposureAssets: ExposureAssetRecord[] = []
): AssetDetailBundle {
  const matchedExposures = exposureAssets.filter(
    (exp) =>
      exp.internalIp === asset.ip ||
      exp.externalIp === asset.ip ||
      (Boolean(exp.assetName) && exp.assetName === asset.name)
  );

  const ports: AssetPortDetailItem[] = asset.ports.map((portRec) => {
    const preset = PORT_SPEC_PRESETS[portRec.port];
    const policies = derivePoliciesForPort(asset, portRec);
    const convergenceStatus = deriveConvergenceStatus(policies);
    const portExposures = matchedExposures.filter(
      (exp) => exp.internalPort === portRec.port || exp.externalPort === portRec.port
    );
    const vulnerabilities = deriveVulnsForPort(
      asset,
      portRec,
      convergenceStatus,
      vulnRecords,
      assetVulns,
      portExposures
    );
    const isAlive = portRec.probeStatus !== '失活';

    return {
      ...portRec,
      version: preset?.version ?? `${portRec.service} 1.0`,
      fingerprint:
        preset?.fingerprint ??
        `${portRec.service}/${portRec.protocol.toLowerCase()} (${asset.osHost})`,
      serviceType: preset?.serviceType ?? '通用网络服务',
      convergenceStatus,
      isAlive,
      vulnerabilities,
      policies,
      hasPolicy: policies.length > 0,
      exposures: portExposures,
    };
  });

  // 按风险优先排序：有漏洞 & 暴露面 & 公网暴露优先
  ports.sort((a, b) => {
    const vulnDiff = b.vulnerabilities.length - a.vulnerabilities.length;
    if (vulnDiff !== 0) return vulnDiff;
    const expMatchDiff = b.exposures.length - a.exposures.length;
    if (expMatchDiff !== 0) return expMatchDiff;
    const expRank = (e: AssetPortRecord['exposure']) =>
      e === '公网暴露' ? 0 : e === '内网可达' ? 1 : 2;
    const expDiff = expRank(a.exposure) - expRank(b.exposure);
    if (expDiff !== 0) return expDiff;
    return a.port - b.port;
  });

  const listedPortsSet = new Set(asset.ports.map((p) => p.port));
  const unmappedExposures = matchedExposures.filter(
    (exp) =>
      !listedPortsSet.has(exp.internalPort) &&
      !(typeof exp.externalPort === 'number' && listedPortsSet.has(exp.externalPort))
  );

  const exposedPortsCount = ports.filter((p) => p.exposures.length > 0).length;
  const totalVulns = ports.reduce((acc, p) => acc + p.vulnerabilities.length, 0);
  const highRiskVulns = ports.reduce(
    (acc, p) =>
      acc +
      p.vulnerabilities.filter(
        (v) => v.level === 'key-vuln' || v.level === 'urgent' || v.level === 'high'
      ).length,
    0
  );
  const policyCoveredPorts = ports.filter((p) => p.hasPolicy).length;
  const totalPolicies = ports.reduce((acc, p) => acc + p.policies.length, 0);
  const alivePorts = ports.filter((p) => p.isAlive).length;
  const convergedPorts = ports.filter((p) => p.convergenceStatus === '已收敛').length;

  return {
    ports,
    exposures: matchedExposures,
    unmappedExposures,
    exposedPortsCount,
    totalVulns,
    highRiskVulns,
    policyCoveredPorts,
    totalPolicies,
    alivePorts,
    convergedPorts,
  };
}
