import { buildInitialAttackSurfaceItems } from '../components/views/AttackSurfaceDetailDrawer';
import type {
  CreateIpIncidentPayload,
  IncidentPortRisk,
  IncidentVulnRisk,
  IncidentWeakPwdRisk,
} from '../context/IncidentContext';
import type { VulnerabilityRecord } from '../types/aegis';
import type { AssetVulnRecord } from '../types/navigation';
import {
  ASSET_LIST_RECORDS,
  matchAssetExposures,
  matchPortExposures,
} from './assetListData';
import { INITIAL_EXPOSURE_ASSETS, type ExposureAssetRecord, type ExposureVulnDetail } from './exposureAssets';
import { ASSET_VULNS, PORT_LIST } from './mockSecurityData';
import {
  ALL_SEED_ASSETS,
  type IpPortRisk,
  type IpRiskAsset,
  type IpVulnRisk,
  type IpWeakPwdRisk,
} from './twoHighOneWeakAssets';
import { INITIAL_VULNERABILITIES } from './vulnerabilities';
import { HIGH_RISK_PORTS, HIGH_RISK_VULNS, NEW_SERVICES, WEAK_PASSWORDS } from './workbenchData';

type IncidentAsset = Omit<
  CreateIpIncidentPayload,
  'sourceModule' | 'vulns' | 'ports' | 'weakPasswords'
> & {
  vulns: IncidentVulnRisk[];
  ports: IncidentPortRisk[];
  weakPasswords: IncidentWeakPwdRisk[];
};
type AssetDetails = Pick<IncidentAsset, 'assetIp' | 'hostname' | 'businessUnit' | 'owner'>;

const attackSurfaceItems = buildInitialAttackSurfaceItems();

export function getIncidentPortTransport(protocol: string) {
  const transports = protocol.toUpperCase().match(/\b(TCP|UDP|SCTP)\b/g);
  return transports ? [...new Set(transports)].sort().join('/') : 'TCP';
}

function mergePort(ports: Map<string, IncidentPortRisk>, port: IncidentPortRisk) {
  const key = `${getIncidentPortTransport(port.protocol)}:${port.port}`;
  const existing = ports.get(key);
  if (!existing) {
    ports.set(key, port);
    return;
  }
  ports.set(key, {
    ...existing,
    portType: existing.portType === '高危端口' ? '高危端口' : port.portType,
    version: existing.version || port.version,
    fingerprint: existing.fingerprint || port.fingerprint,
    reason: existing.reason || port.reason,
    remediation: existing.remediation || port.remediation,
    linkedVulnCves: [...new Set([...existing.linkedVulnCves, ...port.linkedVulnCves])],
  });
}

function addVuln(vulns: IncidentVulnRisk[], vuln: IncidentVulnRisk) {
  const identifier = (item: IncidentVulnRisk) =>
    (item.cve.match(/CVE-\d{4}-\d+/i)?.[0] || item.cve || item.title).toUpperCase();
  const cve = identifier(vuln);
  const component = vuln.component.trim().toLowerCase();
  const isDuplicate = vulns.some((existing) => {
    if (existing.id === vuln.id) return true;
    if (identifier(existing) !== cve) return false;
    const sameComponent = !component || !existing.component || existing.component.trim().toLowerCase() === component;
    const samePort = existing.linkedPort === undefined || vuln.linkedPort === undefined || existing.linkedPort === vuln.linkedPort;
    return sameComponent && samePort;
  });
  if (!isDuplicate) vulns.push(vuln);
}

function addWeakPassword(weakPasswords: IncidentWeakPwdRisk[], weak: IncidentWeakPwdRisk) {
  if (!weakPasswords.some((item) =>
    item.account === weak.account &&
    item.protocol.toLowerCase() === weak.protocol.toLowerCase() &&
    (item.port === undefined || weak.port === undefined || item.port === weak.port)
  )) {
    weakPasswords.push(weak);
  }
}

export function toIncidentVuln(vuln: IpVulnRisk): IncidentVulnRisk {
  const { id, cve, title, severity, cvss, hasExp, component, linkedPort, description, remediation } = vuln;
  return {
    id,
    dimension: 'vuln',
    cve,
    title,
    severity,
    cvss,
    hasExp,
    component,
    linkedPort,
    description,
    remediation,
    ruleAction: vuln.ruleAction ?? 'none',
    status: vuln.status === 'converged' || vuln.status === 'resolved'
      ? vuln.status
      : vuln.ruleAction ? 'ruled' : 'open',
    verifyResult: vuln.lastVerifyResult === 'fixed' ? 'not-exists'
      : vuln.lastVerifyResult === 'still-exists' ? 'exists' : undefined,
    verifiedAt: vuln.lastVerifyAt,
  };
}

export function toIncidentPort(asset: IpRiskAsset, port: IpPortRisk): IncidentPortRisk {
  const linkedIds = new Set(port.linkedVulnIds);
  const service = port.service ?? asset.component;
  return {
    id: port.id,
    dimension: 'port',
    port: port.port,
    protocol: port.protocol,
    service,
    version: port.version,
    fingerprint: service,
    portType: '高危端口',
    exposureLabel: port.exposureLabel,
    liveness: 'unknown',
    linkedVulnCves: asset.vulns.filter((vuln) => linkedIds.has(vuln.id)).map((vuln) => vuln.cve),
    reason: port.reason,
    remediation: port.remediation,
    status: port.status === 'converged' ? 'converged' : 'open',
  };
}

export function toIncidentWeakPassword(asset: IpRiskAsset, weak: IpWeakPwdRisk): IncidentWeakPwdRisk {
  const { id, title, account, protocol, maskedSecret, description, remediation, notified, status } = weak;
  const matchingPorts = asset.ports.filter((port) => port.protocol === protocol);
  const matchingPort = matchingPorts.length === 1 ? matchingPorts[0] : undefined;
  const port = matchingPort?.port;
  const protoToken = protocol.split('/')[0]?.trim().toUpperCase().replace(/\s+/g, '-') || 'AUTH';
  return {
    id,
    dimension: 'weak-password',
    title,
    cve: port != null ? `WEAK-${protoToken}-${port}` : `WEAK-${protoToken}`,
    account,
    protocol,
    port,
    service: matchingPort?.service,
    maskedSecret,
    description,
    remediation,
    notified,
    status,
  };
}

export function exposureVulnToIncident(asset: ExposureAssetRecord, vuln: ExposureVulnDetail): IncidentVulnRisk {
  return {
    id: `${asset.id}:${vuln.cve}`,
    dimension: 'vuln',
    cve: vuln.cve,
    title: vuln.title,
    severity: vuln.severity,
    cvss: vuln.cvss,
    hasExp: vuln.hasExp,
    component: vuln.component,
    linkedPort: asset.internalPort,
    description: vuln.description ?? '',
    remediation: vuln.fixAdvice,
    ruleAction: 'none',
    status: 'open',
  };
}

export function exposurePortToIncident(asset: ExposureAssetRecord): IncidentPortRisk {
  const exposed = Boolean(asset.externalIp && asset.externalPort);
  const versionMatch = asset.component.match(/(\d+(?:\.\d+)*(?:p\d+)?)$/i);
  return {
    id: `${asset.id}:port`,
    dimension: 'port',
    port: asset.internalPort,
    protocol: asset.protocol,
    service: asset.component,
    version: versionMatch?.[1],
    fingerprint: asset.component.replace(/\s+\d+(?:\.\d+)*(?:p\d+)?$/i, '').trim() || asset.component,
    portType: asset.isHighRiskPort ? '高危端口' : '常规端口',
    exposureLabel: exposed ? '公网映射' : '内网可达',
    liveness: 'unknown',
    linkedVulnCves: asset.vulns.map((vuln) => vuln.cve),
    reason: asset.highRiskPortReason ?? '',
    remediation: '核对必要访问源，限制非授权访问。',
    status: 'open',
  };
}

export function exposureWeakToIncident(asset: ExposureAssetRecord): IncidentWeakPwdRisk | undefined {
  if (!asset.hasWeakPassword) return undefined;
  const [account, secret] = (asset.weakPasswordCredential ?? '').split(' / ');
  const protoToken = asset.protocol.split('/')[0]?.trim().toUpperCase().replace(/\s+/g, '-') || 'AUTH';
  return {
    id: `${asset.id}:weak`,
    dimension: 'weak-password',
    title: asset.weakPasswordVulnName ?? '弱口令',
    cve: `WEAK-${protoToken}-${asset.internalPort}`,
    account: account?.trim() || '未记录',
    protocol: asset.protocol,
    port: asset.internalPort,
    service: asset.component,
    description: asset.weakPasswordNote,
    maskedSecret: secret === '<空密码>' ? secret : '••••••••',
    remediation: '更换为符合口令策略的凭据，并复测原凭据已失效。',
    notified: false,
    status: 'open',
  };
}

function inventoryPort(
  record: { port: number; protocol: string; service: string; exposure?: string },
  id: string,
  highRisk = false,
): IncidentPortRisk {
  return {
    id,
    dimension: 'port',
    port: record.port,
    protocol: record.protocol,
    service: record.service,
    portType: highRisk ? '高危端口' : '常规端口',
    exposureLabel: record.exposure ?? '',
    liveness: 'unknown',
    linkedVulnCves: [],
    reason: '',
    remediation: '',
    status: 'open',
  };
}

function collectAssetDetails(
  vulnRecords: readonly VulnerabilityRecord[],
  assetVulns: readonly AssetVulnRecord[],
) {
  const assets = new Map<string, AssetDetails>();
  const add = (assetIp: string, hostname: string, owner = '', businessUnit = '') => {
    const current = assets.get(assetIp);
    assets.set(assetIp, {
      assetIp,
      hostname: current?.hostname || hostname,
      owner: current?.owner || owner,
      businessUnit: current?.businessUnit || businessUnit,
    });
  };

  ALL_SEED_ASSETS.forEach((asset) => add(asset.ip, asset.hostname, asset.owner, asset.businessUnit));
  attackSurfaceItems.forEach((asset) => add(asset.ip, asset.hostname, asset.owner, asset.businessUnit));
  vulnRecords.forEach((asset) => add(asset.assetIp, asset.assetName, asset.owner, asset.businessUnit));
  HIGH_RISK_PORTS.forEach((asset) => add(asset.ip, asset.hostname, asset.owner, asset.businessUnit));
  HIGH_RISK_VULNS.forEach((asset) => add(asset.assetIp, asset.assetName, asset.owner, asset.businessUnit));
  WEAK_PASSWORDS.forEach((asset) => add(asset.assetIp, asset.hostname, asset.owner, asset.businessUnit));
  ASSET_LIST_RECORDS.forEach((asset) => add(asset.ip, asset.name, asset.owner));
  INITIAL_EXPOSURE_ASSETS.forEach((asset) => add(asset.internalIp, asset.assetName));
  NEW_SERVICES.forEach((asset) => add(asset.ip, asset.hostname));
  PORT_LIST.forEach((asset) => add(asset.ip, asset.host));
  assetVulns.forEach((asset) => add(asset.ip, asset.assetName));

  return assets;
}

export function getIncidentAssetOptions(
  vulnRecords: readonly VulnerabilityRecord[] = INITIAL_VULNERABILITIES,
  assetVulns: readonly AssetVulnRecord[] = ASSET_VULNS,
) {
  return [...collectAssetDetails(vulnRecords, assetVulns).values()].map(({ assetIp: ip, hostname }) => ({
    ip,
    label: hostname && hostname !== ip ? `${ip} · ${hostname}` : ip,
  }));
}

export function resolveIncidentAsset(
  ip: string,
  vulnRecords: readonly VulnerabilityRecord[] = INITIAL_VULNERABILITIES,
  assetVulns: readonly AssetVulnRecord[] = ASSET_VULNS,
  currentGovernanceAsset?: IpRiskAsset,
  exposureAssets: readonly ExposureAssetRecord[] = INITIAL_EXPOSURE_ASSETS,
): IncidentAsset | undefined {
  const exposedAssets = exposureAssets.filter((entry) => entry.internalIp === ip);
  const asset = collectAssetDetails(vulnRecords, assetVulns).get(ip) ?? (exposedAssets[0] && {
    assetIp: ip,
    hostname: exposedAssets[0].assetName,
    businessUnit: '',
    owner: '',
  });
  if (!asset) return undefined;

  const vulns: IncidentVulnRisk[] = [];
  const ports = new Map<string, IncidentPortRisk>();
  const weakPasswords: IncidentWeakPwdRisk[] = [];

  const governance = currentGovernanceAsset?.ip === ip
    ? currentGovernanceAsset
    : ALL_SEED_ASSETS.find((item) => item.ip === ip);
  if (governance) {
    governance.vulns.forEach((vuln) => addVuln(vulns, toIncidentVuln(vuln)));
    governance.ports.forEach((port) => mergePort(ports, toIncidentPort(governance, port)));
    governance.weakPasswords.forEach((weak) => addWeakPassword(weakPasswords, toIncidentWeakPassword(governance, weak)));
  }

  for (const item of attackSurfaceItems.filter((entry) => entry.ip === ip)) {
    mergePort(ports, {
      ...inventoryPort({ ...item, exposure: item.exposureLabel }, item.id, item.highRiskPort),
      linkedVulnCves: item.vulns.map((vuln) => vuln.cve),
      reason: item.reason,
      remediation: item.remediation,
      status: item.status === 'converged' ? 'converged' : 'open',
    });
    for (const vuln of item.vulns) {
      addVuln(vulns, {
        ...vuln,
        dimension: 'vuln',
        linkedPort: item.port,
        ruleAction: vuln.ruleLabel === '阻断' ? 'block' : vuln.ruleLabel === '告警' ? 'alert' : 'none',
        status: vuln.lifecycleState === '已修复' ? 'resolved'
          : vuln.lifecycleState === '暴露面已收敛' ? 'converged'
          : vuln.lifecycleState === '已下发规则' ? 'ruled' : 'open',
      });
    }
    for (const weak of item.weakPasswords) {
      const { id, title, account, protocol, maskedSecret, description, remediation, status } = weak;
      const protoToken = protocol.split('/')[0]?.trim().toUpperCase().replace(/\s+/g, '-') || 'AUTH';
      addWeakPassword(weakPasswords, {
        id, title, account, protocol, maskedSecret, description, remediation, status,
        cve: `WEAK-${protoToken}-${item.port}`,
        port: item.port,
        service: item.service,
        dimension: 'weak-password',
        notified: false,
      });
    }
  }

  for (const item of exposedAssets) {
    mergePort(ports, exposurePortToIncident(item));
    item.vulns.forEach((vuln) => addVuln(vulns, exposureVulnToIncident(item, vuln)));
    const weak = exposureWeakToIncident(item);
    if (weak) addWeakPassword(weakPasswords, weak);
  }

  for (const row of HIGH_RISK_PORTS.filter((entry) => entry.ip === ip)) {
    mergePort(ports, {
      ...inventoryPort(row, row.id, true),
      reason: row.reason,
      status: row.status === '暴露中' ? 'open' : 'converged',
    });
  }
  for (const row of HIGH_RISK_VULNS.filter((entry) => entry.assetIp === ip)) {
    addVuln(vulns, {
      ...row,
      dimension: 'vuln',
      severity: row.level,
      linkedPort: row.assetPort,
      description: '',
      remediation: '',
      ruleAction: row.ruleAction === '阻断' ? 'block' : row.ruleAction === '告警' ? 'alert' : 'none',
      status: row.status === '已修复' ? 'resolved'
        : row.lifecycleState === '暴露面已收敛' ? 'converged'
        : row.lifecycleState === '已下发规则' ? 'ruled' : 'open',
    });
  }
  for (const row of WEAK_PASSWORDS.filter((entry) => entry.assetIp === ip)) {
    const protoToken = row.protocol.split('/')[0]?.trim().toUpperCase().replace(/\s+/g, '-') || 'AUTH';
    const portMatch = row.protocol.match(/(\d+)\s*$/);
    const port = portMatch ? Number(portMatch[1]) : undefined;
    addWeakPassword(weakPasswords, {
      ...row,
      dimension: 'weak-password',
      port,
      cve: port != null ? `WEAK-${protoToken}-${port}` : `WEAK-${protoToken}`,
      remediation: '更换为符合口令策略的凭据，并复测原凭据已失效。',
      status: row.status === '已整改' ? 'resolved' : 'open',
    });
  }

  NEW_SERVICES.filter((entry) => entry.ip === ip)
    .forEach((row) => mergePort(ports, inventoryPort(row, row.id, row.highRiskPort)));
  PORT_LIST.filter((entry) => entry.ip === ip)
    .forEach((row) => mergePort(ports, inventoryPort(row, row.id)));
  for (const row of ASSET_LIST_RECORDS.filter((entry) => entry.ip === ip)) {
    const matchedExposures = matchAssetExposures(row, exposureAssets);
    row.ports.forEach((port) => {
      const isExposed = matchPortExposures(port.port, matchedExposures).length > 0;
      mergePort(
        ports,
        inventoryPort(
          { ...port, exposure: isExposed ? '已暴露' : '' },
          `${row.id}:${port.protocol}:${port.port}`,
        ),
      );
    });
  }

  for (const row of vulnRecords.filter((entry) => entry.assetIp === ip)) {
    const linkedPort = Number(row.ports[0]) || undefined;
    addVuln(vulns, {
      id: row.id,
      dimension: 'vuln',
      cve: row.cveId,
      title: row.title,
      severity: row.severity === 'critical' ? 'urgent' : row.severity,
      cvss: row.cvss,
      component: row.affectedPackage,
      linkedPort,
      description: row.summary,
      remediation: row.fixedVersion ? `升级至 ${row.fixedVersion}` : '按漏洞整改建议处理。',
      ruleAction: 'none',
      status: row.status === 'fixed' ? 'resolved' : row.status === 'contained' ? 'converged' : 'open',
    });
  }
  for (const row of assetVulns.filter((entry) => entry.ip === ip)) {
    addVuln(vulns, {
      id: row.id,
      dimension: 'vuln',
      cve: row.cve,
      title: row.cve,
      severity: row.severity === 'critical' ? 'urgent' : row.severity,
      cvss: row.cvss,
      component: row.package,
      description: '',
      remediation: '',
      ruleAction: 'none',
      status: 'open',
    });
  }

  return {
    ...asset,
    owner: asset.owner || '待分派',
    businessUnit: asset.businessUnit || '未登记',
    vulns,
    ports: [...ports.values()].sort((a, b) => a.port - b.port),
    weakPasswords,
  };
}
