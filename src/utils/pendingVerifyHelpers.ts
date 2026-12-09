import { PendingVerifyVuln } from '../data/workbenchData';
import { SeverityLevel, VulnerabilityRecord } from '../types/aegis';

export function getPendingDisplayName(row: PendingVerifyVuln): string {
  const title = row.title.trim();
  const cve = row.cve.trim();
  if (title && cve) return title;
  return title || cve || '未命名漏洞';
}

export function formatVerifyTimestamp(): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(
    now.getHours(),
  )}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

export function buildPocOutcome(row: PendingVerifyVuln): {
  result: 'exists' | 'not_exists';
  note: string;
} {
  const result: 'exists' | 'not_exists' =
    row.expectedVerifyResult ??
    (row.assetPort === 443 && row.cve === 'CVE-2023-44487' ? 'not_exists' : 'exists');

  if (result === 'exists') {
    const detailByCve: Record<string, string> = {
      'CVE-2025-24813':
        '定向 POC 探测命中 Partial PUT 写入响应特征，确认存在漏洞；不会自动入库，请点击「确认入库」。',
      'CVE-2024-3400':
        '定向 POC 探测返回 SESSID 命令注入特征标记，确认存在漏洞；不会自动入库，请点击「确认入库」。',
    };
    return {
      result: 'exists',
      note:
        detailByCve[row.cve] ??
        `定向 POC 对 ${row.assetIp}:${row.assetPort} 探测命中漏洞特征，已确认存在，请点击「确认入库」。`,
    };
  }

  const notExistsByCve: Record<string, string> = {
    'CVE-2021-44228':
      'JNDI 探针未触发回调响应（目标可能已升级或开启缓解配置），漏洞不存在，请直接「忽略误报」。',
    'CVE-2023-44487':
      'HTTP/2 RST_STREAM 限流保护已生效，未复现 DoS 漏洞特征，漏洞不存在，请直接「忽略误报」。',
  };
  return {
    result: 'not_exists',
    note:
      notExistsByCve[row.cve] ??
      `定向 POC 对 ${row.assetIp}:${row.assetPort} 未复现漏洞特征，判定不存在，请点击「忽略误报」。`,
  };
}

function mapVulnLevelToSeverity(level: PendingVerifyVuln['level']): SeverityLevel {
  if (level === 'key-vuln' || level === 'urgent') return 'critical';
  if (level === 'high') return 'high';
  if (level === 'medium') return 'medium';
  return 'low';
}

export function buildPendingIngestRecord(row: PendingVerifyVuln): VulnerabilityRecord {
  const isVerifiedExists = row.verifyResult === 'exists';
  const severity = mapVulnLevelToSeverity(row.level);
  const stamp = formatVerifyTimestamp().slice(0, 16);
  const cveId = row.cve.trim() || `FINGERPRINT-${row.id.toUpperCase()}`;

  return {
    id: `pv-ingested-${row.id}-${Date.now()}`,
    cveId,
    title: getPendingDisplayName(row),
    severity,
    cvss: severity === 'critical' ? 9.4 : severity === 'high' ? 8.1 : 6.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    status: isVerifiedExists ? 'unfixed' : 'pending',
    priority: severity === 'critical' ? 'urgent' : 'high',
    assetName: row.assetName,
    assetIp: row.assetIp,
    os: 'Linux',
    ports: [String(row.assetPort)],
    managed: true,
    businessUnit: '生产业务域',
    exposure:
      row.assetIp.startsWith('10.') || row.assetIp.startsWith('172.') ? '内网核心' : '公网暴露',
    owner: '安全运营',
    slaRemainingHours: severity === 'critical' ? 24 : 72,
    discoveredAt: row.discoveredAt,
    cwe: 'CWE-Other',
    affectedPackage: `${row.fingerprint} ${row.version}`.trim(),
    fixedVersion: '参考厂商安全通告升级',
    remediationCmd: `核查 ${row.assetIp}:${row.assetPort}（${row.fingerprint} ${row.version}）并升级至安全版本`,
    summary: isVerifiedExists
      ? '来自待处置漏洞：定向 POC 验证返回「存在」，由安全运营人工确认入库。'
      : `来自待处置漏洞：未执行 POC 验证（${row.hasPoc ? '跳过验证' : '无可用 POC'}），由安全运营直接入库跟踪。`,
    sourceType: 'intel-triage',
    sourceLabel: isVerifiedExists ? '待处置漏洞 · POC 验证确认' : '待处置漏洞 · 人工直接入库',
    verificationHint: isVerifiedExists
      ? `POC 验证结果：存在（${row.verifiedAt ?? stamp}）`
      : row.hasPoc
        ? '跳过 POC 验证 · 人工直接入库'
        : '无可用 POC · 人工直接入库',
    timeline: [
      {
        id: `tl-${row.id}-${Date.now()}`,
        timestamp: stamp,
        actor: '安全运营',
        role: isVerifiedExists ? 'POC 验证后确认入库' : '人工直接入库',
        action: isVerifiedExists
          ? 'POC 验证返回「存在」，人工确认入库'
          : '未执行 POC 验证，人工选择直接入库',
        detail: `${cveId} · ${row.assetIp}:${row.assetPort}（${row.fingerprint} ${row.version}）`,
        tone: isVerifiedExists ? 'warning' : 'neutral',
      },
    ],
  };
}
