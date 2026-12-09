import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Database,
  FileCode2,
  Fingerprint,
  FlaskConical,
  Loader2,
  RotateCcw,
  Search,
  Server,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { PendingVerifyVuln } from '../../../data/workbenchData';
import { useRiskDiscovery } from '../../../context/RiskDiscoveryContext';
import { VulnLevelText } from '../../common/SecurityPrimitives';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisDrawer } from '../../aegis/AegisDrawer';
import { AegisEmptyState } from '../../aegis/AegisEmptyState';
import { useAegisToast } from '../../aegis/AegisToast';
import { SeverityLevel, VulnerabilityRecord } from '../../../types/aegis';

export type VerifyFilterKey = 'all' | 'unverified' | 'verified' | 'exists' | 'not_exists' | 'no_poc';

export interface PendingVerifyVulnsTabProps {
  mode?: 'split' | 'standalone';
  keyword?: string;
  filterKey?: VerifyFilterKey;
}

export function computePendingFilterCounts(activeRows: PendingVerifyVuln[]) {
  let unverified = 0;
  let verified = 0;
  let exists = 0;
  let notExists = 0;
  let noPoc = 0;
  for (const v of activeRows) {
    if (!v.hasPoc) {
      noPoc += 1;
    } else if (v.verifyResult === 'exists') {
      exists += 1;
      verified += 1;
    } else if (v.verifyResult === 'not_exists') {
      notExists += 1;
      verified += 1;
    } else {
      unverified += 1;
    }
  }
  return {
    all: activeRows.length,
    unverified,
    verified,
    exists,
    not_exists: notExists,
    no_poc: noPoc,
  };
}

function displayName(row: PendingVerifyVuln) {
  const title = row.title.trim();
  const cve = row.cve.trim();
  if (title && cve) return title;
  return title || cve || '未命名漏洞';
}

function formatNowTime() {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(
    now.getHours()
  )}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

function buildPocOutcome(row: PendingVerifyVuln): {
  result: 'exists' | 'not_exists';
  note: string;
} {
  const result: 'exists' | 'not_exists' =
    row.expectedVerifyResult ?? (row.assetPort === 443 && row.cve === 'CVE-2023-44487' ? 'not_exists' : 'exists');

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

function buildIngestRecord(row: PendingVerifyVuln): VulnerabilityRecord {
  const isVerifiedExists = row.verifyResult === 'exists';
  const severity = mapVulnLevelToSeverity(row.level);
  const stamp = formatNowTime().slice(0, 16);
  const cveId = row.cve.trim() || `FINGERPRINT-${row.id.toUpperCase()}`;

  return {
    id: `pv-ingested-${row.id}-${Date.now()}`,
    cveId,
    title: displayName(row),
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
    exposure: row.assetIp.startsWith('10.') || row.assetIp.startsWith('172.') ? '内网核心' : '公网暴露',
    owner: '安全运营',
    slaRemainingHours: severity === 'critical' ? 24 : 72,
    discoveredAt: row.discoveredAt,
    cwe: 'CWE-Other',
    affectedPackage: `${row.fingerprint} ${row.version}`.trim(),
    fixedVersion: '参考厂商安全通告升级',
    remediationCmd: `核查 ${row.assetIp}:${row.assetPort}（${row.fingerprint} ${row.version}）并升级至安全版本`,
    summary: isVerifiedExists
      ? `来自待处置漏洞：定向 POC 验证返回「存在」，由安全运营人工确认入库。`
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
          ? `POC 验证返回「存在」，人工确认入库`
          : '未执行 POC 验证，人工选择直接入库',
        detail: `${cveId} · ${row.assetIp}:${row.assetPort}（${row.fingerprint} ${row.version}）`,
        tone: isVerifiedExists ? 'warning' : 'neutral',
      },
    ],
  };
}

function ImpactScope({ fingerprint, version }: { fingerprint: string; version: string }) {
  return (
    <div className="inline-flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0 rounded-lg border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/70 px-2.5 py-1">
      <span className="inline-flex items-center gap-1 text-[11px] text-[var(--c-text-muted)] shrink-0">
        <Fingerprint className="w-3 h-3" />
        影响范围
      </span>
      <span className="text-[12px] font-medium text-[var(--c-text)] truncate">
        {fingerprint || '—'}
      </span>
      <span className="text-[11px] text-[var(--c-text-muted)]">·</span>
      <span className="font-mono text-[12px] tabular-nums text-[var(--c-text-secondary)] truncate">
        {version || '—'}
      </span>
    </div>
  );
}

export function PendingVerifyVulnsTab({
  mode = 'standalone',
  keyword: controlledKeyword,
  filterKey: controlledFilterKey,
}: PendingVerifyVulnsTabProps = {}) {
  const isSplit = mode === 'split';
  const { pendingVerifyVulns, setPendingVerifyVulns, ingestVulnsFromIntel, intelList } =
    useRiskDiscovery();
  const { pushToast } = useAegisToast();
  const [internalKeyword, setInternalKeyword] = useState('');
  const [internalFilterKey, setInternalFilterKey] = useState<VerifyFilterKey>('all');
  const [verifyingIds, setVerifyingIds] = useState<string[]>([]);
  const [detailRowId, setDetailRowId] = useState<string | null>(null);
  const timersRef = useRef<number[]>([]);

  const keyword = controlledKeyword !== undefined ? controlledKeyword : internalKeyword;
  const setKeyword = setInternalKeyword;
  const filterKey = controlledFilterKey !== undefined ? controlledFilterKey : internalFilterKey;
  const setFilterKey = setInternalFilterKey;

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
      timersRef.current = [];
    };
  }, []);

  const activeRows = useMemo(
    () =>
      pendingVerifyVulns.filter(
        (v) => v.status === '待验证' || v.status === '验证中'
      ),
    [pendingVerifyVulns]
  );

  const filterCounts = useMemo(() => computePendingFilterCounts(activeRows), [activeRows]);

  const detailRow = useMemo(
    () => activeRows.find((r) => r.id === detailRowId) ?? null,
    [activeRows, detailRowId]
  );

  const detailIntel = useMemo(() => {
    if (!detailRow) return null;
    const cve = detailRow.cve.trim().toUpperCase();
    if (!cve) return null;
    return intelList.find((i) => i.cveId.trim().toUpperCase() === cve) ?? null;
  }, [detailRow, intelList]);

  const rows = useMemo(() => {
    const byStatus = activeRows.filter((v) => {
      if (filterKey === 'all') return true;
      if (filterKey === 'no_poc') return !v.hasPoc;
      if (filterKey === 'verified') {
        return v.hasPoc && (v.verifyResult === 'exists' || v.verifyResult === 'not_exists');
      }
      if (filterKey === 'exists') return v.hasPoc && v.verifyResult === 'exists';
      if (filterKey === 'not_exists') return v.hasPoc && v.verifyResult === 'not_exists';
      return v.hasPoc && !v.verifyResult;
    });

    const q = keyword.trim().toLowerCase();
    if (!q) return byStatus;
    return byStatus.filter((v) => {
      const blob =
        `${v.title} ${v.cve} ${v.assetName} ${v.assetIp} ${v.assetPort} ${v.fingerprint} ${v.version}`.toLowerCase();
      return blob.includes(q);
    });
  }, [activeRows, filterKey, keyword]);

  const handleVerify = (row: PendingVerifyVuln) => {
    if (!row.hasPoc) return;
    if (verifyingIds.includes(row.id) || row.status === '验证中') return;

    setVerifyingIds((prev) => [...prev, row.id]);
    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === row.id ? { ...item, status: '验证中' } : item))
    );
    pushToast({
      tone: 'info',
      title: '已启动定向 POC 验证',
      description: `${displayName(row)} · ${row.assetIp}:${row.assetPort}（验证后仅展示结果，不会自动入库）`,
    });

    const timer = window.setTimeout(() => {
      const outcome = buildPocOutcome(row);
      const verifiedAt = formatNowTime();
      setPendingVerifyVulns((prev) =>
        prev.map((item) =>
          item.id === row.id
            ? {
                ...item,
                status: '待验证',
                verifyResult: outcome.result,
                verifiedAt,
                verifyNote: outcome.note,
              }
            : item
        )
      );
      setVerifyingIds((prev) => prev.filter((id) => id !== row.id));
      pushToast({
        tone: outcome.result === 'exists' ? 'warning' : 'success',
        title:
          outcome.result === 'exists'
            ? 'POC 验证完成 · 结果：存在'
            : 'POC 验证完成 · 结果：不存在',
        description:
          outcome.result === 'exists'
            ? `${displayName(row)} 存在漏洞，未自动入库，请点击「确认入库」。`
            : `${displayName(row)} 判定不存在漏洞，可直接点击「忽略误报」。`,
      });
    }, 1200);

    timersRef.current.push(timer);
  };

  const handleIngest = (row: PendingVerifyVuln) => {
    if (row.verifyResult === 'not_exists') return;
    const record = buildIngestRecord(row);
    ingestVulnsFromIntel([record]);

    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === row.id ? { ...item, status: '已入库' } : item))
    );
    pushToast({
      tone: 'success',
      title: row.verifyResult === 'exists' ? '已确认入库' : '已直接入库',
      description:
        row.verifyResult === 'exists'
          ? `${displayName(row)} · ${row.assetIp}:${row.assetPort} 已写入资产漏洞列表。`
          : `${displayName(row)} · ${row.assetIp}:${row.assetPort} 未经 POC 验证，已按人工确认直接入库。`,
    });
  };

  const handleIgnoreFalsePositive = (row: PendingVerifyVuln) => {
    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === row.id ? { ...item, status: '误报' } : item))
    );
    pushToast({
      tone: 'info',
      title: '已忽略误报',
      description: `${displayName(row)} · ${row.assetIp}:${row.assetPort} 已标记为误报并移出待处置漏洞。`,
    });
  };

  const filterTabs: { key: VerifyFilterKey; label: string; count: number }[] = [
    { key: 'all', label: '全部', count: filterCounts.all },
    { key: 'unverified', label: '待验证', count: filterCounts.unverified },
    { key: 'verified', label: '已验证', count: filterCounts.verified },
    { key: 'exists', label: '验证存在', count: filterCounts.exists },
    { key: 'not_exists', label: '验证不存在', count: filterCounts.not_exists },
    { key: 'no_poc', label: '无 POC', count: filterCounts.no_poc },
  ];

  const renderRowActions = (row: PendingVerifyVuln) => {
    const busy = verifyingIds.includes(row.id) || row.status === '验证中';
    const verifyResult = row.verifyResult;
    const isExists = verifyResult === 'exists';
    const isNotExists = verifyResult === 'not_exists';

    return (
      <>
        {!row.hasPoc && (
          <AegisButton
            variant="primary"
            size="xs"
            leftIcon={<Database className="w-3 h-3" />}
            onClick={() => handleIngest(row)}
          >
            直接入库
          </AegisButton>
        )}

        {row.hasPoc && busy && (
          <AegisButton
            variant="outline"
            size="xs"
            disabled
            leftIcon={<Loader2 className="w-3 h-3 animate-spin" />}
          >
            验证中...
          </AegisButton>
        )}

        {row.hasPoc && !busy && !verifyResult && (
          <>
            <AegisButton
              variant="outline"
              size="xs"
              leftIcon={<FlaskConical className="w-3 h-3" />}
              onClick={() => handleVerify(row)}
            >
              验证
            </AegisButton>
            <AegisButton
              variant="primary"
              size="xs"
              leftIcon={<Database className="w-3 h-3" />}
              onClick={() => handleIngest(row)}
            >
              直接入库
            </AegisButton>
          </>
        )}

        {row.hasPoc && !busy && isExists && (
          <>
            <AegisButton
              variant="ghost"
              size="xs"
              leftIcon={<RotateCcw className="w-3 h-3" />}
              onClick={() => handleVerify(row)}
              title="已完成验证，如需复测可点击重新验证"
            >
              重新验证
            </AegisButton>
            <AegisButton
              variant="primary"
              size="xs"
              leftIcon={<Database className="w-3 h-3" />}
              onClick={() => handleIngest(row)}
            >
              确认入库
            </AegisButton>
          </>
        )}

        {row.hasPoc && !busy && isNotExists && (
          <>
            <AegisButton
              variant="ghost"
              size="xs"
              leftIcon={<RotateCcw className="w-3 h-3" />}
              onClick={() => handleVerify(row)}
              title="已完成验证，如需复测可点击重新验证"
            >
              重新验证
            </AegisButton>
            <AegisButton
              variant="outline"
              size="xs"
              className="border-amber-500/45 bg-amber-500/[0.08] text-amber-800 dark:text-amber-300 hover:bg-amber-500/15"
              leftIcon={<ShieldOff className="w-3 h-3" />}
              onClick={() => handleIgnoreFalsePositive(row)}
            >
              忽略误报
            </AegisButton>
          </>
        )}
      </>
    );
  };

  const listContent =
    rows.length === 0 ? (
      <div className="rounded-2xl border border-[var(--c-border)] bg-[var(--c-bg-card)]">
        <AegisEmptyState
          variant="no-results"
          size="md"
          title={
            keyword.trim() || filterKey !== 'all'
              ? '当前筛选条件下无匹配条目'
              : '暂无待处置漏洞'
          }
          description={
            keyword.trim() || filterKey !== 'all'
              ? '可清空搜索词或切换「全部」查看其余待处理项。'
              : '漏洞情报指纹匹配验证命中受影响资产后，将自动流转至此进行 POC 核验或直接入库。'
          }
        />
      </div>
    ) : (
      <div className="space-y-2.5 pb-1">
        {rows.map((row) => {
          const busy = verifyingIds.includes(row.id) || row.status === '验证中';
          const cve = row.cve.trim();
          const verifyResult = row.verifyResult;
          const isExists = verifyResult === 'exists';
          const isNotExists = verifyResult === 'not_exists';

          return (
            <article
              key={row.id}
              onClick={() => setDetailRowId(row.id)}
              className="group rounded-2xl border border-[var(--c-border)] bg-[var(--c-bg-card)] shadow-[var(--shadow-sm)] px-4 py-3.5 hover:border-violet-400/55 dark:hover:border-violet-400/40 hover:shadow-[0_8px_24px_-16px_rgba(15,23,42,0.2)] transition-all cursor-pointer"
            >
              <div className="flex flex-wrap items-center justify-between gap-4">
                {/* Left: Identity + Target Metadata + Verification Result */}
                <div className="min-w-0 flex-1 space-y-2.5">
                  {/* Row 1: CVE / Title / Level / Verify Status / PoC capability */}
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
                    {cve ? (
                      <span className="font-mono text-[12px] font-medium text-violet-600 dark:text-violet-300 shrink-0 tabular-nums">
                        {cve}
                      </span>
                    ) : (
                      <span className="inline-flex items-center rounded-md border border-dashed border-[var(--c-border)] px-1.5 py-0.5 text-[11px] font-mono text-[var(--c-text-muted)] shrink-0">
                        编号缺失
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setDetailRowId(row.id);
                      }}
                      className="text-left text-[14px] font-semibold text-[var(--c-text)] group-hover:text-violet-600 dark:group-hover:text-violet-300 truncate min-w-0 transition-colors cursor-pointer"
                    >
                      {displayName(row)}
                    </button>
                    <VulnLevelText level={row.level} showIcon={false} />
                    <span className="text-[12px] text-[var(--c-border-strong)]" aria-hidden="true">
                      |
                    </span>
                    {!row.hasPoc ? (
                      <span className="inline-flex items-center gap-1 rounded-md border border-[var(--c-border)] bg-[var(--c-bg-hover)] px-1.5 py-0.5 text-[11.5px] text-[var(--c-text-muted)] shrink-0">
                        无 POC · 不可验证
                      </span>
                    ) : busy ? (
                      <>
                        <span className="inline-flex items-center gap-1 rounded-md border border-violet-500/30 bg-violet-500/10 px-1.5 py-0.5 text-[11.5px] font-medium text-violet-700 dark:text-violet-300 shrink-0">
                          <Loader2 className="w-3 h-3 animate-spin" />
                          验证中
                        </span>
                        <span className="inline-flex items-center gap-1 text-[12px] text-emerald-700 dark:text-emerald-400 shrink-0">
                          <FlaskConical className="w-3.5 h-3.5" />
                          有 POC
                        </span>
                      </>
                    ) : verifyResult ? (
                      <>
                        <span
                          className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11.5px] font-medium shrink-0 ${
                            isExists
                              ? 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                          }`}
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          已验证
                        </span>
                        <span className="inline-flex items-center gap-1 text-[12px] text-[var(--c-text-muted)] shrink-0">
                          <FlaskConical className="w-3.5 h-3.5" />
                          有 POC
                        </span>
                      </>
                    ) : (
                      <>
                        <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[11.5px] font-medium text-amber-700 dark:text-amber-300 shrink-0">
                          <Clock className="w-3 h-3" />
                          待验证
                        </span>
                        <span className="inline-flex items-center gap-1 text-[12px] font-medium text-emerald-700 dark:text-emerald-400 shrink-0">
                          <FlaskConical className="w-3.5 h-3.5" />
                          有 POC · 支持验证
                        </span>
                      </>
                    )}
                  </div>

                  {/* Row 2: Asset + Impact Scope + Discovered Time */}
                  <div className="flex flex-wrap items-center gap-2 text-[12px] text-[var(--c-text-secondary)]">
                    <span className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--c-bg-hover)]/80 px-2 py-1">
                      <Server className="w-3 h-3 text-[var(--c-text-muted)]" />
                      <span className="font-mono tabular-nums text-[var(--c-text)]">
                        {row.assetIp}:{row.assetPort}
                      </span>
                      <span className="text-[var(--c-text-muted)]">·</span>
                      <span className="truncate max-w-[160px]">{row.assetName}</span>
                    </span>
                    <ImpactScope fingerprint={row.fingerprint} version={row.version} />
                    <span className="inline-flex items-center gap-1 text-[11.5px] text-[var(--c-text-muted)] px-1">
                      <Clock className="w-3 h-3" />
                      <span className="font-mono tabular-nums">{row.discoveredAt}</span>
                    </span>
                  </div>

                  {/* Row 3: Verification Progress / Result (only shown when verifying or verified) */}
                  {busy && (
                    <div className="flex items-center gap-2 rounded-xl border border-violet-500/20 bg-violet-500/[0.06] px-3 py-2 text-[12px] text-violet-700 dark:text-violet-300">
                      <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
                      <span>
                        正在对 <span className="font-mono tabular-nums">{row.assetIp}:{row.assetPort}</span> 执行定向 POC 验证，完成后将展示结果（不会自动入库）...
                      </span>
                    </div>
                  )}

                  {!busy && isExists && (
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-xl border border-rose-500/25 bg-rose-500/[0.06] px-3 py-2 text-[12px]">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-rose-700 dark:text-rose-400 shrink-0">
                        <AlertCircle className="w-3.5 h-3.5" />
                        验证结果：存在
                      </span>
                      {row.verifiedAt && (
                        <span className="font-mono text-[11px] tabular-nums text-rose-600/80 dark:text-rose-300/75 shrink-0">
                          {row.verifiedAt}
                        </span>
                      )}
                      <span className="text-[var(--c-text-secondary)]">
                        {row.verifyNote}
                      </span>
                    </div>
                  )}

                  {!busy && isNotExists && (
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-xl border border-emerald-500/25 bg-emerald-500/[0.06] px-3 py-2 text-[12px]">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-400 shrink-0">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        验证结果：不存在
                      </span>
                      {row.verifiedAt && (
                        <span className="font-mono text-[11px] tabular-nums text-emerald-700/75 dark:text-emerald-300/75 shrink-0">
                          {row.verifiedAt}
                        </span>
                      )}
                      <span className="text-[var(--c-text-secondary)]">
                        {row.verifyNote}
                      </span>
                    </div>
                  )}
                </div>

                {/* Right: Context-Aware Disposition Actions */}
                <div
                  className="flex items-center gap-2 shrink-0"
                  onClick={(e) => e.stopPropagation()}
                >
                  {renderRowActions(row)}
                </div>
              </div>
            </article>
          );
        })}
      </div>
    );

  const detailDrawer = (
    <AegisDrawer
      open={Boolean(detailRow)}
      onClose={() => setDetailRowId(null)}
      size="md"
      variant={isSplit ? 'docked' : 'floating'}
      title={detailRow ? displayName(detailRow) : ''}
      headerExtra={
        detailRow && (
          <>
            {detailRow.cve.trim() ? (
              <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)]">
                {detailRow.cve.trim()}
              </span>
            ) : (
              <span className="inline-flex items-center rounded-md border border-dashed border-[var(--c-border)] px-1.5 py-0.5 text-[11px] font-mono text-[var(--c-text-muted)]">
                编号缺失
              </span>
            )}
            <VulnLevelText level={detailRow.level} showIcon={false} />
          </>
        )
      }
      subtitle={
        detailRow
          ? `发现时间：${detailRow.discoveredAt} · 来源：${detailRow.scanner}`
          : ''
      }
      footer={
        detailRow && (
          <div className="flex items-center justify-end gap-2 w-full">
            {renderRowActions(detailRow)}
          </div>
        )
      }
    >
      {detailRow && (
        <div className="space-y-5 text-[13px]">
          {/* Asset & Fingerprint Summary */}
          <div className="grid grid-cols-[100px_1fr] gap-y-2.5 pb-4 border-b border-[var(--c-border-light)]">
            <span className="text-[12px] text-[var(--c-text-muted)]">命中资产</span>
            <span className="text-[var(--c-text)] font-medium">
              <span className="font-mono tabular-nums">
                {detailRow.assetIp}:{detailRow.assetPort}
              </span>{' '}
              <span className="text-[var(--c-text-muted)]">·</span> {detailRow.assetName}
            </span>

            <span className="text-[12px] text-[var(--c-text-muted)]">影响指纹</span>
            <span className="font-mono text-[12px] text-[var(--c-text-secondary)]">
              {detailRow.fingerprint || '—'} · {detailRow.version || '—'}
            </span>

            <span className="text-[12px] text-[var(--c-text-muted)]">POC 验证能力</span>
            <span className="text-[12px] text-[var(--c-text)]">
              {detailRow.hasPoc ? '有 POC · 支持定向验证' : '无 POC · 不可验证，可直接入库'}
            </span>

            <span className="text-[12px] text-[var(--c-text-muted)]">处置状态</span>
            <span className="text-[12px] text-[var(--c-text)]">
              {!detailRow.hasPoc
                ? '待直接入库'
                : verifyingIds.includes(detailRow.id) || detailRow.status === '验证中'
                  ? '定向 POC 验证中...'
                  : detailRow.verifyResult === 'exists'
                    ? '已验证 · 结果：存在漏洞'
                    : detailRow.verifyResult === 'not_exists'
                      ? '已验证 · 结果：不存在漏洞'
                      : '待验证（可先执行 POC 验证或直接入库）'}
            </span>
          </div>

          {/* Verification Progress / Result */}
          {detailRow.hasPoc && (
            <div className="space-y-2">
              <div className="text-[12px] font-semibold text-[var(--c-text-muted)]">
                定向 POC 验证详情
              </div>
              {verifyingIds.includes(detailRow.id) || detailRow.status === '验证中' ? (
                <div className="p-3 rounded-[12px] border border-violet-500/25 bg-violet-500/[0.06] text-[12px] text-violet-700 dark:text-violet-300 flex items-center gap-2">
                  <Loader2 className="w-4 h-4 animate-spin shrink-0" />
                  <span>
                    正在对 {detailRow.assetIp}:{detailRow.assetPort} 执行定向 POC 探测...
                  </span>
                </div>
              ) : detailRow.verifyResult === 'exists' ? (
                <div className="p-3.5 rounded-[12px] border border-rose-500/25 bg-rose-500/[0.06] space-y-1.5 text-[12px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-rose-700 dark:text-rose-400">
                      <AlertCircle className="w-3.5 h-3.5" />
                      验证结果：存在漏洞
                    </span>
                    {detailRow.verifiedAt && (
                      <span className="font-mono text-[11px] text-rose-600/80 dark:text-rose-300/75">
                        {detailRow.verifiedAt}
                      </span>
                    )}
                  </div>
                  <p className="text-[var(--c-text-secondary)] leading-relaxed">
                    {detailRow.verifyNote}
                  </p>
                </div>
              ) : detailRow.verifyResult === 'not_exists' ? (
                <div className="p-3.5 rounded-[12px] border border-emerald-500/25 bg-emerald-500/[0.06] space-y-1.5 text-[12px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-400">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      验证结果：不存在漏洞
                    </span>
                    {detailRow.verifiedAt && (
                      <span className="font-mono text-[11px] text-emerald-700/75 dark:text-emerald-300/75">
                        {detailRow.verifiedAt}
                      </span>
                    )}
                  </div>
                  <p className="text-[var(--c-text-secondary)] leading-relaxed">
                    {detailRow.verifyNote}
                  </p>
                </div>
              ) : (
                <div className="p-3 rounded-[12px] border border-dashed border-[var(--c-border)] bg-[var(--c-bg-hover)]/45 text-[12px] text-[var(--c-text-muted)]">
                  尚未执行定向 POC 验证，可点击下方「验证」探测目标端口是否真实存在漏洞，或直接点击「直接入库」。
                </div>
              )}
            </div>
          )}

          {/* Intel Description & Detection Rule (if linked in intelList) */}
          {detailIntel && (
            <>
              <div className="space-y-1.5">
                <div className="text-[12px] font-semibold text-[var(--c-text-muted)]">
                  漏洞描述
                </div>
                <p className="text-[var(--c-text-secondary)] leading-relaxed">
                  {detailIntel.description}
                </p>
              </div>

              <div className="p-3.5 rounded-[12px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/55 space-y-2">
                <div className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[var(--c-text)]">
                  <FileCode2 className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />
                  <span>匹配规则与修复建议</span>
                </div>
                <div className="font-mono text-[11.5px] text-[var(--c-primary-light)] bg-[var(--c-bg-card)] px-2.5 py-2 rounded-[8px] border border-[var(--c-border-light)] overflow-x-auto">
                  {detailIntel.detectionRule}
                </div>
                <p className="text-[12px] text-[var(--c-text-secondary)] leading-relaxed">
                  {detailIntel.remediation}
                </p>
              </div>
            </>
          )}

          {!detailIntel && (
            <div className="p-3.5 rounded-[12px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/55 space-y-1.5">
              <div className="text-[12px] font-semibold text-[var(--c-text)]">处置与核验建议</div>
              <p className="text-[12px] text-[var(--c-text-secondary)] leading-relaxed">
                请核查 {detailRow.assetIp}:{detailRow.assetPort}（{detailRow.fingerprint}{' '}
                {detailRow.version}）的实际组件版本与补丁状态，确认风险后入库跟踪或忽略误报。
              </p>
            </div>
          )}
        </div>
      )}
    </AegisDrawer>
  );

  if (isSplit) {
    return (
      <>
        {listContent}
        {detailDrawer}
      </>
    );
  }

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      {/* Toolbar: Search + Status Filter + Policy Hint */}
      <div className="shrink-0 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[280px]">
          <div className="relative min-w-[220px] flex-1 max-w-sm">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-[var(--c-text-muted)] pointer-events-none" />
            <input
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="搜索名称 / CVE / IP / 指纹 / 版本"
              className="w-full h-9 pl-9 pr-3 rounded-xl border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[12.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] outline-none focus:border-[var(--c-primary)]/55"
            />
          </div>

          <div
            role="tablist"
            aria-label="待验证状态筛选"
            className="inline-flex items-center p-0.5 rounded-xl bg-[var(--c-bg-hover)] border border-[var(--c-border-light)]"
          >
            {filterTabs.map((tab) => {
              const active = filterKey === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setFilterKey(tab.key)}
                  className={`h-7 px-2.5 rounded-[9px] text-[12px] inline-flex items-center gap-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'bg-[var(--c-bg-card)] text-[var(--c-primary)] font-semibold shadow-xs'
                      : 'text-[var(--c-text-secondary)] hover:text-[var(--c-text)]'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono text-[11px] tabular-nums opacity-75">
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <p className="text-[12px] text-[var(--c-text-muted)] whitespace-nowrap">
          共 <span className="font-mono tabular-nums text-[var(--c-text)] font-medium">{rows.length}</span> 条待处理
          · 有 POC 验证存在后确认入库，不存在可忽略误报 · 无 POC 不可验证，可直接入库
        </p>
      </div>

      {/* Pending List */}
      <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll pr-0.5">
        {listContent}
      </div>

      {detailDrawer}
    </div>
  );
}
