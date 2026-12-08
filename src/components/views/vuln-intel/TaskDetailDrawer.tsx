import React from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Crosshair,
  Database,
  Loader2,
  Network,
  Play,
  Radar,
  RotateCcw,
  Search,
  ShieldAlert,
  Square,
  X,
} from 'lucide-react';
import {
  BlindSpotAssetItem,
  MatchedAssetItem,
  TriageQueueTask,
  VulnIntelRecord,
} from '../../../data/vulnIntel';
import { ScanTabType } from '../../../types/aegis';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisSeverityBadge } from '../../aegis/AegisBadge';
import { AegisDrawer } from '../../aegis/AegisDrawer';
import { RiskUiEdition } from '../../../context/RiskDiscoveryContext';
import {
  BLIND_SPOT_BATCH_LIMIT,
  ConclusionBadge,
  EXCEPTION_META,
  ExceptionBadge,
  MainStatusIndicator,
} from './vulnIntelMeta';

export interface TaskDetailDrawerProps {
  edition?: RiskUiEdition;
  task: TriageQueueTask | null;
  intelList: VulnIntelRecord[];
  runningTask: TriageQueueTask | null;
  detailAssetTab: 'matched' | 'blind_spot';
  setDetailAssetTab: (tab: 'matched' | 'blind_spot') => void;
  selectedIngestAssetIds: string[];
  setSelectedIngestAssetIds: React.Dispatch<React.SetStateAction<string[]>>;
  selectedBlindSpotIds: string[];
  setSelectedBlindSpotIds: React.Dispatch<React.SetStateAction<string[]>>;
  expandedBlindSubnets: Record<string, boolean>;
  setExpandedBlindSubnets: React.Dispatch<React.SetStateAction<Record<string, boolean>>>;
  blindSpotSearch: string;
  setBlindSpotSearch: (v: string) => void;
  isAssetIngested: (cveId: string, asset: MatchedAssetItem) => boolean;
  getTaskIngestStats: (task: TriageQueueTask) => {
    total: number;
    ingested: number;
    pending: number;
    dismissed: number;
  };
  onClose: () => void;
  onExecuteSingleTask: (task: TriageQueueTask) => void;
  onAbortRunningTask: (task: TriageQueueTask) => void;
  onRetryTask: (task: TriageQueueTask) => void;
  onToggleIngestAsset: (assetId: string) => void;
  onToggleDismissFalsePositive: (taskId: string, assetId: string, dismiss: boolean) => void;
  onDismissAllNotDetected: (task: TriageQueueTask) => void;
  onTriggerPocVerification: (task: TriageQueueTask) => void;
  onIngestSelectedAssets: (task: TriageQueueTask) => void;
  onToggleBlindSpotAsset: (assetId: string) => void;
  onToggleBlindSpotSubnet: (subnetSelectableIds: string[], checked: boolean) => void;
  onDispatchBlindSpotScan: (task: TriageQueueTask) => void;
  onOpenIntelDetail: (id: string) => void;
  onNavigateToVulnList?: () => void;
  onNavigateToScanTasks?: (tab?: ScanTabType) => void;
}

export function TaskDetailDrawer({
  edition = 'classic',
  task,
  intelList,
  runningTask,
  detailAssetTab,
  setDetailAssetTab,
  selectedIngestAssetIds,
  setSelectedIngestAssetIds,
  selectedBlindSpotIds,
  setSelectedBlindSpotIds,
  expandedBlindSubnets,
  setExpandedBlindSubnets,
  blindSpotSearch,
  setBlindSpotSearch,
  isAssetIngested,
  getTaskIngestStats,
  onClose,
  onExecuteSingleTask,
  onAbortRunningTask,
  onRetryTask,
  onToggleIngestAsset,
  onToggleDismissFalsePositive,
  onDismissAllNotDetected,
  onTriggerPocVerification,
  onIngestSelectedAssets,
  onToggleBlindSpotAsset,
  onToggleBlindSpotSubnet,
  onDispatchBlindSpotScan,
  onOpenIntelDetail,
  onNavigateToVulnList,
  onNavigateToScanTasks,
}: TaskDetailDrawerProps) {
  const isRefined = edition === 'refined';
  const hasSuspectedMatchedAssets = Boolean(task && task.matchedAssets.length > 0);
  return (
    <AegisDrawer
      open={Boolean(task)}
      onClose={onClose}
      size={isRefined ? 'xl' : 'md'}
      widthClassName={hasSuspectedMatchedAssets ? 'max-w-[760px]' : undefined}
      variant={isRefined ? 'docked' : 'floating'}
      title={task?.vulnTitle ?? ''}
      headerExtra={
        task && (
          <>
            <AegisSeverityBadge severity={task.severity} size="sm" showIcon={false} />
            <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)]">
              {task.cveId}
            </span>
            <span className="text-[var(--c-border-strong)]">·</span>
            <MainStatusIndicator status={task.mainStatus} />
            {task.mainStatus === 'completed' && task.conclusion && (
              <ConclusionBadge conclusion={task.conclusion} square={isRefined} />
            )}
            {task.mainStatus === 'error' && task.exceptionSubStatus && (
              <ExceptionBadge subStatus={task.exceptionSubStatus} />
            )}
          </>
        )
      }
      subtitle={
        task
          ? `${
              task.entrySource === 'auto-sync' ? '授权后自动进入' : '条件排查手动下发'
            } · 入队时间：${task.enqueuedAt}`
          : ''
      }
      footer={
        task && (
          <>
            <AegisButton variant="outline" size="sm" onClick={onClose}>
              关闭
            </AegisButton>
            {task.mainStatus === 'pending' && (
              <AegisButton
                variant="primary"
                size="sm"
                disabled={Boolean(runningTask)}
                leftIcon={<Play className="w-3.5 h-3.5" />}
                onClick={() => onExecuteSingleTask(task)}
              >
                {runningTask ? '排队中' : '立即排查'}
              </AegisButton>
            )}
            {task.mainStatus === 'running' && (
              <AegisButton
                variant="outline"
                size="sm"
                leftIcon={<Square className="w-3.5 h-3.5" />}
                onClick={() => onAbortRunningTask(task)}
              >
                中止排查
              </AegisButton>
            )}
            {(task.mainStatus === 'completed' || task.mainStatus === 'error') && (
              <AegisButton
                variant={task.mainStatus === 'error' ? 'primary' : 'outline'}
                size="sm"
                leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                onClick={() => onRetryTask(task)}
              >
                {task.mainStatus === 'error' && task.exceptionSubStatus
                  ? EXCEPTION_META[task.exceptionSubStatus].actionLabel
                  : '重新排查'}
              </AegisButton>
            )}
          </>
        )
      }
    >
      {task && (
        <div className="space-y-5">
          {/* Section 1: 极简一行排查概览条 */}
          {task.mainStatus === 'completed' && (
            <section className="rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] grid grid-cols-3 divide-x divide-[var(--c-border-light)] tabular-nums">
              <div
                title="指纹匹配与受影响版本筛选命中的资产（含盲区 POC 扫描自动入库检出资产）"
                className="px-3.5 py-2.5 flex flex-col justify-center"
              >
                <span className="text-[11px] text-[var(--c-text-muted)]">命中受影响</span>
                <div className="mt-0.5 flex items-baseline gap-1">
                  <span
                    className={`font-mono text-[18px] font-bold leading-tight ${
                      task.matchedAssets.length > 0
                        ? 'text-[var(--c-danger)]'
                        : 'text-[var(--c-text)]'
                    }`}
                  >
                    {task.matchedAssets.length}
                  </span>
                  <span className="text-[11px] text-[var(--c-text-muted)]">台</span>
                </div>
              </div>

              <div
                title={`未命中资产总数 ${task.excludedTotalCount ?? 0} 台中已安装 Agent 确认不受影响的占比`}
                className="px-3.5 py-2.5 flex flex-col justify-center"
              >
                <span className="text-[11px] text-[var(--c-text-muted)]">
                  确认不受影响（已装 Agent）
                </span>
                <div className="mt-0.5 flex items-baseline gap-1.5 flex-wrap">
                  <span className="font-mono text-[18px] font-bold leading-tight text-[var(--c-success)]">
                    {task.unaffectedRatio ?? '—'}
                  </span>
                  <span className="font-mono text-[11px] text-[var(--c-text-muted)]">
                    ({task.unaffectedCount ?? 0}/{task.excludedTotalCount ?? 0})
                  </span>
                </div>
              </div>

              <div
                title="未安装 Agent 无法采集本地指纹的盲区主机，可在下方「未确认盲区」按网段勾选精准 IP 推至漏洞扫描"
                className="px-3.5 py-2.5 flex flex-col justify-center"
              >
                <span className="text-[11px] text-[var(--c-text-muted)]">
                  未确认盲区（未装 Agent）
                </span>
                <div className="mt-0.5 flex items-baseline gap-1">
                  <span
                    className={`font-mono text-[18px] font-bold leading-tight ${
                      (task.unconfirmedCount ?? 0) > 0
                        ? 'text-[var(--c-warn)]'
                        : 'text-[var(--c-text-muted)]'
                    }`}
                  >
                    {task.unconfirmedCount ?? 0}
                  </span>
                  <span className="text-[11px] text-[var(--c-text-muted)]">台</span>
                </div>
              </div>
            </section>
          )}

          {task.mainStatus === 'pending' && (
            <section className="px-3.5 py-3 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/45 flex items-center justify-between gap-3 text-[12px] text-[var(--c-text-secondary)]">
              <span>
                任务已入队等待排查，点击底部「立即排查」后将自动比对资产指纹与 Agent 覆盖情况。
              </span>
            </section>
          )}

          {task.mainStatus === 'running' && (
            <section className="px-3.5 py-3 rounded-[12px] border border-[var(--c-primary)]/35 bg-[var(--c-primary-bg)]/35 flex items-center gap-2.5 text-[12px] text-[var(--c-primary-light)]">
              <Loader2 className="w-4 h-4 animate-spin shrink-0" />
              <span>正在执行资产指纹匹配、版本范围筛选与未装 Agent 盲区统计...</span>
            </section>
          )}

          {task.mainStatus === 'error' && (
            <section className="p-3.5 rounded-[12px] border border-[var(--c-warn)]/35 bg-[var(--c-warn-bg)]/45 space-y-1.5">
              <div className="flex items-center gap-2 text-[12.5px] font-semibold text-[var(--c-warn)]">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>
                  排查异常 ·{' '}
                  {task.exceptionSubStatus
                    ? EXCEPTION_META[task.exceptionSubStatus].label
                    : '无法比对'}
                </span>
              </div>
              <p className="text-[12px] text-[var(--c-text-secondary)] leading-relaxed">
                {task.exceptionSubStatus === 'api_failed'
                  ? '资产查询服务返回异常，本次未能完成比对，系统未补估算数字，也不会默认判为安全，请点击底部「重试」。'
                  : task.exceptionSubStatus === 'ws_disconnected'
                    ? '排查连接意外中断或超时，未生成完整比对结果，请点击底部「重新排查」。'
                    : '已手动中止本次排查，未生成完整结论，如需继续请点击底部「重新排查」。'}
              </p>
            </section>
          )}

          {/* Section 3: 双 Tab 资产处置区 */}
          {(task.matchedAssets.length > 0 || (task.unconfirmedCount ?? 0) > 0) &&
            (() => {
              const intelRef = intelList.find((i) => i.id === task.intelId);
              const hasPoc = intelRef ? intelRef.hasPoc : true;
              const stats = getTaskIngestStats(task);
              const blindList = task.blindSpotAssets ?? [];
              const linkedScans = task.linkedBlindSpotScans ?? [];
              const hasAnyLinkedScan =
                linkedScans.length > 0 ||
                task.matchedAssets.some((a) => Boolean(a.pocScanTaskId));
              const anyVerifying = task.matchedAssets.some((a) => a.pocStatus === 'scanning');

              const selectableAssets = task.matchedAssets.filter(
                (a) =>
                  !a.dismissedAsFalsePositive &&
                  a.discoverySource !== 'blind_spot_scan' &&
                  a.pocStatus !== 'scanning' &&
                  !(isAssetIngested(task.cveId, a) && a.pocStatus === 'confirmed')
              );
              const undismissedNotDetectedAssets = task.matchedAssets.filter(
                (a) =>
                  a.pocStatus === 'not_detected' &&
                  !a.dismissedAsFalsePositive &&
                  !isAssetIngested(task.cveId, a)
              );
              const selectedSelectableCount = selectableAssets.filter((a) =>
                selectedIngestAssetIds.includes(a.id)
              ).length;
              const selectedUnIngestedAssets = task.matchedAssets.filter(
                (a) =>
                  !a.dismissedAsFalsePositive &&
                  a.discoverySource !== 'blind_spot_scan' &&
                  selectedIngestAssetIds.includes(a.id) &&
                  !isAssetIngested(task.cveId, a) &&
                  a.pocStatus !== 'scanning'
              );
              const selectedHasConfirmedReadyToIngest = selectedUnIngestedAssets.some(
                (a) => a.pocStatus === 'confirmed'
              );
              const allSelectableChecked =
                selectableAssets.length > 0 && selectedSelectableCount === selectableAssets.length;

              const bsQuery = blindSpotSearch.trim().toLowerCase();
              const filteredBlindAssets = bsQuery
                ? blindList.filter(
                    (b) =>
                      b.ip.toLowerCase().includes(bsQuery) ||
                      b.subnet.toLowerCase().includes(bsQuery) ||
                      b.assetName.toLowerCase().includes(bsQuery) ||
                      b.businessUnit.toLowerCase().includes(bsQuery)
                  )
                : blindList;

              const subnetGroupsMap = new Map<
                string,
                { subnet: string; businessUnit: string; items: BlindSpotAssetItem[] }
              >();
              filteredBlindAssets.forEach((item) => {
                const existing = subnetGroupsMap.get(item.subnet);
                if (existing) {
                  existing.items.push(item);
                } else {
                  subnetGroupsMap.set(item.subnet, {
                    subnet: item.subnet,
                    businessUnit: item.businessUnit,
                    items: [item],
                  });
                }
              });
              const subnetGroups = Array.from(subnetGroupsMap.values());

              const unscannedBlindAssets = blindList.filter(
                (b) => !b.scanStatus || b.scanStatus === 'unscanned'
              );
              const scannedNotDetectedBlindAssets = blindList.filter(
                (b) => b.scanStatus === 'not_detected'
              );
              const anyBlindScanning = blindList.some((b) => b.scanStatus === 'scanning');
              const selectedValidBlindAssets = blindList.filter(
                (b) =>
                  selectedBlindSpotIds.includes(b.id) &&
                  b.scanStatus !== 'scanning' &&
                  b.scanStatus !== 'vuln_found'
              );
              const selectedBlindCount = selectedValidBlindAssets.length;
              const selectedBlindSubnetCount = new Set(
                selectedValidBlindAssets.map((b) => b.subnet)
              ).size;
              const plannedBatchCount = Math.ceil(selectedBlindCount / BLIND_SPOT_BATCH_LIMIT);
              const blindFoundTotal = blindList.filter((b) => b.scanStatus === 'vuln_found').length;
              const blindNotDetectedTotal = scannedNotDetectedBlindAssets.length;

              return (
                <section className="space-y-3">
                  {/* Unified Two-Tab Header + Cross-Module Jump Links */}
                  <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[var(--c-border-light)] pb-2.5">
                    <div
                      role="tablist"
                      aria-label="资产处置分组"
                      className="inline-flex items-center p-0.5 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/75"
                    >
                      <button
                        type="button"
                        role="tab"
                        aria-selected={detailAssetTab === 'matched'}
                        onClick={() => setDetailAssetTab('matched')}
                        className={`h-7 px-3 rounded-[8px] inline-flex items-center gap-1.5 text-[12px] font-medium transition-all cursor-pointer whitespace-nowrap ${
                          detailAssetTab === 'matched'
                            ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] shadow-[var(--shadow-sm)]'
                            : 'text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)]'
                        }`}
                      >
                        <ShieldAlert
                          className={`w-3.5 h-3.5 ${
                            task.matchedAssets.length > 0
                              ? 'text-[var(--c-danger)]'
                              : 'text-[var(--c-text-muted)]'
                          }`}
                        />
                        <span>疑似命中资产</span>
                        <span className="font-mono text-[11px] px-1.5 py-0.5 rounded-[5px] bg-[var(--c-bg-hover)] text-[var(--c-text-secondary)] tabular-nums">
                          {task.matchedAssets.length}
                        </span>
                      </button>

                      {(task.unconfirmedCount ?? 0) > 0 && (
                        <button
                          type="button"
                          role="tab"
                          aria-selected={detailAssetTab === 'blind_spot'}
                          onClick={() => setDetailAssetTab('blind_spot')}
                          className={`h-7 px-3 rounded-[8px] inline-flex items-center gap-1.5 text-[12px] font-medium transition-all cursor-pointer whitespace-nowrap ${
                            detailAssetTab === 'blind_spot'
                              ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] shadow-[var(--shadow-sm)]'
                              : 'text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)]'
                          }`}
                        >
                          <Radar className="w-3.5 h-3.5 text-[var(--c-warn)]" />
                          <span>未确认盲区</span>
                          <span className="font-mono text-[11px] px-1.5 py-0.5 rounded-[5px] bg-[var(--c-warn-bg)] text-[var(--c-warn)] tabular-nums">
                            {blindList.length || task.unconfirmedCount}
                          </span>
                        </button>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {hasAnyLinkedScan && onNavigateToScanTasks && (
                        <AegisButton
                          variant="outline"
                          size="xs"
                          rightIcon={<ArrowUpRight className="w-3 h-3" />}
                          onClick={() => {
                            onClose();
                            onNavigateToScanTasks('critical_vuln');
                          }}
                        >
                          查看扫描任务
                        </AegisButton>
                      )}
                      {stats.ingested > 0 && onNavigateToVulnList && (
                        <AegisButton
                          variant="outline"
                          size="xs"
                          rightIcon={<ArrowUpRight className="w-3 h-3" />}
                          onClick={() => {
                            onClose();
                            onNavigateToVulnList();
                          }}
                        >
                          查看漏洞列表 ({stats.ingested})
                        </AegisButton>
                      )}
                    </div>
                  </div>

                  {/* TAB 1: 疑似命中资产 */}
                  {detailAssetTab === 'matched' && (
                    <div className="space-y-2.5">
                      {task.matchedAssets.length === 0 ? (
                        <div className="rounded-[12px] border border-dashed border-[var(--c-border)] bg-[var(--c-bg-hover)]/35 px-4 py-6 text-center space-y-2">
                          <p className="text-[12.5px] font-medium text-[var(--c-text-secondary)]">
                            指纹与版本比对暂未命中受影响资产
                          </p>
                          <p className="text-[11.5px] text-[var(--c-text-muted)] max-w-md mx-auto leading-relaxed">
                            若在「未确认盲区」中勾选未装 Agent 主机下发至漏洞扫描并检出真实漏洞，扫描模块将自动入库并同步回显至此。
                          </p>
                          {(task.unconfirmedCount ?? 0) > 0 && (
                            <div className="pt-1">
                              <AegisButton
                                variant="outline"
                                size="xs"
                                leftIcon={<Radar className="w-3.5 h-3.5" />}
                                onClick={() => setDetailAssetTab('blind_spot')}
                              >
                                前往未确认盲区（{blindList.length || task.unconfirmedCount} 台）
                              </AegisButton>
                            </div>
                          )}
                        </div>
                      ) : (
                        <>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="text-[11.5px] text-[var(--c-text-muted)] leading-relaxed">
                              {hasPoc
                                ? '「定向 POC 验证」为轻量探测接口，仅返回存在/不存在结果、不自动入库；确认后请点击「确认入库」。由盲区扫描检出的资产已自动入库，无需二次验证。'
                                : '当前情报暂无可用远程 POC，请人工核实后勾选并点击「确认入库」（标为待验证 · 仅指纹命中）。'}
                            </p>
                            <span
                              className="px-2 py-0.5 rounded-[6px] text-[10.5px] font-medium shrink-0 tabular-nums"
                              style={{
                                color:
                                  stats.pending === 0
                                    ? 'var(--c-success)'
                                    : 'var(--c-primary-light)',
                                backgroundColor:
                                  stats.pending === 0
                                    ? 'var(--c-success-bg)'
                                    : 'var(--c-primary-bg)',
                              }}
                            >
                              {stats.total === 0 && stats.dismissed > 0
                                ? `已全部排除误报 (${stats.dismissed})`
                                : `已入漏洞列表 ${stats.ingested}/${stats.total}${
                                    stats.dismissed > 0 ? ` · 排除误报 ${stats.dismissed}` : ''
                                  }`}
                            </span>
                          </div>

                          {(selectableAssets.length > 0 || undismissedNotDetectedAssets.length > 0) && (
                            <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/55">
                              <span className="text-[11.5px] text-[var(--c-text-secondary)]">
                                已勾选{' '}
                                <strong className="font-mono text-[var(--c-text)]">
                                  {selectedSelectableCount}
                                </strong>{' '}
                                台疑似资产
                                {anyVerifying ? ' · 正在执行定向 POC 验证...' : ''}
                              </span>
                              <div className="flex flex-wrap items-center gap-2">
                                {undismissedNotDetectedAssets.length > 0 && (
                                  <AegisButton
                                    variant="outline"
                                    size="xs"
                                    onClick={() => onDismissAllNotDetected(task)}
                                  >
                                    一键排除误报 ({undismissedNotDetectedAssets.length})
                                  </AegisButton>
                                )}
                                {hasPoc && (
                                  <AegisButton
                                    variant={selectedHasConfirmedReadyToIngest ? 'outline' : 'primary'}
                                    size="xs"
                                    leftIcon={
                                      anyVerifying ? (
                                        <Loader2 className="w-3 h-3 animate-spin" />
                                      ) : (
                                        <Crosshair className="w-3 h-3" />
                                      )
                                    }
                                    disabled={selectedSelectableCount === 0 || anyVerifying}
                                    onClick={() => onTriggerPocVerification(task)}
                                  >
                                    定向 POC 验证 ({selectedSelectableCount})
                                  </AegisButton>
                                )}
                                <AegisButton
                                  variant={
                                    !hasPoc || selectedHasConfirmedReadyToIngest
                                      ? 'primary'
                                      : 'outline'
                                  }
                                  size="xs"
                                  leftIcon={<Database className="w-3 h-3" />}
                                  disabled={selectedUnIngestedAssets.length === 0 || anyVerifying}
                                  onClick={() => onIngestSelectedAssets(task)}
                                >
                                  确认入库 ({selectedUnIngestedAssets.length})
                                </AegisButton>
                              </div>
                            </div>
                          )}

                          <div className="rounded-[12px] border border-[var(--c-border)] overflow-x-auto">
                            <table className="w-full text-left border-collapse text-[12px]">
                              <thead>
                                <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[var(--c-text-muted)]">
                                  <th className="pl-3.5 pr-2 py-2.5 w-9">
                                    <input
                                      type="checkbox"
                                      aria-label="全选可处置的疑似资产"
                                      disabled={selectableAssets.length === 0}
                                      checked={allSelectableChecked}
                                      onChange={(e) => {
                                        if (e.target.checked) {
                                          setSelectedIngestAssetIds(
                                            selectableAssets.map((a) => a.id)
                                          );
                                        } else {
                                          setSelectedIngestAssetIds([]);
                                        }
                                      }}
                                      className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-40"
                                    />
                                  </th>
                                  <th className="px-3 py-2.5">资产 ID / IP:端口</th>
                                  <th className="px-3 py-2.5">服务 / 版本</th>
                                  <th className="px-3 py-2.5">比对与验证说明</th>
                                  <th className="px-3 py-2.5 whitespace-nowrap">验证结果</th>
                                  <th className="px-3 py-2.5 text-right whitespace-nowrap">处置 / 入库</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-[var(--c-border-light)]">
                                {task.matchedAssets.map((asset) => {
                                  const isFromBlindScan =
                                    asset.discoverySource === 'blind_spot_scan';
                                  const isDismissed = Boolean(asset.dismissedAsFalsePositive);
                                  const ingested =
                                    isFromBlindScan || isAssetIngested(task.cveId, asset);
                                  const isScanning = asset.pocStatus === 'scanning';
                                  const isLocked =
                                    isDismissed ||
                                    isFromBlindScan ||
                                    isScanning ||
                                    (ingested && asset.pocStatus === 'confirmed');
                                  const checked =
                                    !isLocked && selectedIngestAssetIds.includes(asset.id);

                                  return (
                                    <tr
                                      key={asset.id}
                                      onClick={() => {
                                        if (!isLocked) onToggleIngestAsset(asset.id);
                                      }}
                                      className={`transition-colors ${
                                        isDismissed
                                          ? 'bg-[var(--c-bg-hover)]/25 opacity-70'
                                          : isLocked
                                            ? 'bg-[var(--c-bg-hover)]/35'
                                            : checked
                                              ? 'bg-[var(--c-primary-bg)]/25 cursor-pointer'
                                              : 'bg-[var(--c-bg-card)] hover:bg-[var(--c-bg-hover)]/60 cursor-pointer'
                                      }`}
                                    >
                                      <td
                                        className="pl-3.5 pr-2 py-2.5 align-middle"
                                        onClick={(e) => e.stopPropagation()}
                                      >
                                        <input
                                          type="checkbox"
                                          aria-label={`选择 ${asset.ip}:${asset.port}`}
                                          disabled={isLocked}
                                          checked={
                                            !isDismissed && ingested && asset.pocStatus === 'confirmed'
                                              ? true
                                              : checked
                                          }
                                          onChange={() => onToggleIngestAsset(asset.id)}
                                          className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                                        />
                                      </td>
                                      <td className="px-3 py-2.5 whitespace-nowrap">
                                        <div
                                          className={`font-mono font-semibold ${
                                            isDismissed
                                              ? 'line-through text-[var(--c-text-muted)]'
                                              : 'text-[var(--c-text)]'
                                          }`}
                                        >
                                          {asset.ip}:{asset.port}
                                        </div>
                                        <div className="font-mono text-[10.5px] text-[var(--c-text-muted)]">
                                          {asset.id}
                                        </div>
                                      </td>
                                      <td className="px-3 py-2.5 whitespace-nowrap">
                                        <div className="font-medium text-[var(--c-text)]">
                                          {asset.version}
                                        </div>
                                        <div className="font-mono text-[10.5px] text-[var(--c-primary-light)]">
                                          {asset.fingerprint}
                                        </div>
                                      </td>
                                      <td className="px-3 py-2.5 text-[11.5px] text-[var(--c-text-secondary)]">
                                        <div>{asset.versionCheckNote}</div>
                                        {asset.pocNote && (
                                          <div
                                            className={`mt-0.5 text-[10.5px] ${
                                              asset.pocStatus === 'confirmed'
                                                ? 'text-[var(--c-danger)] font-medium'
                                                : asset.pocStatus === 'not_detected'
                                                  ? 'text-[var(--c-text-muted)]'
                                                  : 'text-[var(--c-primary-light)]'
                                            }`}
                                          >
                                            {asset.pocNote}
                                          </div>
                                        )}
                                      </td>
                                      <td className="px-3 py-2.5 whitespace-nowrap">
                                        {isFromBlindScan ? (
                                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-danger-bg)] text-[var(--c-danger)]">
                                            <Radar className="w-3 h-3" />
                                            盲区扫描检出
                                          </span>
                                        ) : asset.pocStatus === 'scanning' ? (
                                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-primary-bg)] text-[var(--c-primary-light)]">
                                            <Loader2 className="w-3 h-3 animate-spin" />
                                            验证中
                                          </span>
                                        ) : asset.pocStatus === 'confirmed' ? (
                                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-danger-bg)] text-[var(--c-danger)]">
                                            <ShieldAlert className="w-3 h-3" />
                                            存在漏洞
                                          </span>
                                        ) : asset.pocStatus === 'not_detected' ? (
                                          <span className="inline-flex items-center px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-warn-bg)] text-[var(--c-warn)]">
                                            不存在
                                          </span>
                                        ) : (
                                          <span className="inline-flex items-center px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-neutral-bg)] text-[var(--c-text-muted)]">
                                            未验证
                                          </span>
                                        )}
                                      </td>
                                      <td
                                        className="px-3 py-2.5 text-right whitespace-nowrap"
                                        onClick={(e) => e.stopPropagation()}
                                      >
                                        {isFromBlindScan ? (
                                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-success-bg)] text-[var(--c-success)]">
                                            <CheckCircle2 className="w-3 h-3" />
                                            扫描自动入库
                                          </span>
                                        ) : isDismissed ? (
                                          <div className="inline-flex items-center gap-1.5">
                                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-neutral-bg)] text-[var(--c-text-secondary)]">
                                              已排除误报
                                            </span>
                                            <button
                                              type="button"
                                              onClick={() =>
                                                onToggleDismissFalsePositive(
                                                  task.id,
                                                  asset.id,
                                                  false
                                                )
                                              }
                                              className="text-[11px] text-[var(--c-primary-light)] hover:underline cursor-pointer"
                                            >
                                              恢复
                                            </button>
                                          </div>
                                        ) : ingested ? (
                                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-success-bg)] text-[var(--c-success)]">
                                            <CheckCircle2 className="w-3 h-3" />
                                            已确认入库
                                          </span>
                                        ) : asset.pocStatus === 'not_detected' ? (
                                          <button
                                            type="button"
                                            onClick={() =>
                                              onToggleDismissFalsePositive(
                                                task.id,
                                                asset.id,
                                                true
                                              )
                                            }
                                            className="px-2 py-0.5 rounded-[6px] text-[11px] font-medium border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:border-[var(--c-border-strong)] transition-colors cursor-pointer"
                                          >
                                            忽略误报
                                          </button>
                                        ) : (
                                          <span className="inline-flex items-center px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-neutral-bg)] text-[var(--c-text-muted)]">
                                            未入库
                                          </span>
                                        )}
                                      </td>
                                    </tr>
                                  );
                                })}
                              </tbody>
                            </table>
                          </div>
                        </>
                      )}
                    </div>
                  )}

                  {/* TAB 2: 未确认盲区 */}
                  {detailAssetTab === 'blind_spot' && (
                    <div className="space-y-3">
                      <div className="rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/45 px-3 py-2.5 text-[11.5px] text-[var(--c-text-secondary)] leading-relaxed space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[var(--c-text)]">
                            未安装 Agent 盲区清单（共 {blindList.length} 台 · 分布于{' '}
                            {new Set(blindList.map((b) => b.subnet)).size} 个 /24 网段）
                          </span>
                          {(blindFoundTotal > 0 || blindNotDetectedTotal > 0) && (
                            <span className="font-mono text-[11px] text-[var(--c-text-muted)] tabular-nums">
                              扫描检出{' '}
                              <strong className="text-[var(--c-danger)]">{blindFoundTotal}</strong>
                              {' · '}远程未检出{' '}
                              <strong className="text-[var(--c-text-secondary)]">
                                {blindNotDetectedTotal}
                              </strong>
                            </span>
                          )}
                        </div>
                        <p className="text-[var(--c-text-muted)]">
                          {hasPoc
                            ? `按 /24 网段分组仅用于快捷筛选勾选，实际下发至「漏洞扫描」严格传精准 IP 清单（每批上限 ${BLIND_SPOT_BATCH_LIMIT} 台、超出自动分批，绝不扩扫同网段已装 Agent 主机）；检出漏洞将直接自动入库并同步至「疑似命中资产」。`
                            : `当前情报（${task.cveId}）暂无可用远程 POC，不支持发起盲区 POC 补扫，建议优先为以下未装 Agent 主机补装 Agent 后复核。`}
                        </p>
                      </div>

                      {linkedScans.length > 0 && (
                        <div className="rounded-[11px] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-2.5 space-y-2">
                          <div className="flex items-center justify-between gap-2 px-0.5">
                            <span className="text-[11.5px] font-semibold text-[var(--c-text)]">
                              已关联漏洞扫描批次 ({linkedScans.length})
                            </span>
                            {onNavigateToScanTasks && (
                              <button
                                type="button"
                                onClick={() => {
                                  onClose();
                                  onNavigateToScanTasks('critical_vuln');
                                }}
                                className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--c-primary-light)] hover:underline cursor-pointer"
                              >
                                <span>前往漏洞扫描查看</span>
                                <ArrowUpRight className="w-3 h-3" />
                              </button>
                            )}
                          </div>
                          <div className="space-y-1.5">
                            {linkedScans.map((batch) => (
                              <div
                                key={batch.id}
                                className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-[8px] bg-[var(--c-bg-hover)]/65 border border-[var(--c-border-light)] text-[11.5px]"
                              >
                                <div className="flex flex-wrap items-center gap-2 min-w-0">
                                  <span className="font-mono text-[11px] font-semibold text-[var(--c-primary-light)]">
                                    {batch.id}
                                  </span>
                                  <span className="text-[var(--c-text)] font-medium">
                                    {batch.batchLabel}
                                  </span>
                                  <span className="text-[var(--c-text-muted)]">
                                    {batch.subnetSummary}
                                  </span>
                                </div>
                                <div className="shrink-0">
                                  {batch.status === 'running' ? (
                                    <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[var(--c-primary-light)]">
                                      <Loader2 className="w-3 h-3 animate-spin" />
                                      扫描执行中...
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center gap-2 text-[11px] tabular-nums">
                                      {batch.foundCount > 0 && (
                                        <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--c-danger-bg)] text-[var(--c-danger)] font-medium">
                                          检出 {batch.foundCount} 台 · 已自动入库
                                        </span>
                                      )}
                                      <span className="text-[var(--c-text-muted)]">
                                        远程未检出 {batch.notDetectedCount} 台
                                      </span>
                                    </span>
                                  )}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Blind Spot Search + Batch Dispatch Toolbar */}
                      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/55">
                        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[200px]">
                          <div className="relative flex-1 min-w-[160px] max-w-[220px]">
                            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                            <input
                              type="text"
                              value={blindSpotSearch}
                              onChange={(e) => setBlindSpotSearch(e.target.value)}
                              placeholder="搜索盲区 IP / 网段 / 业务区..."
                              className="w-full h-7 pl-7 pr-6 rounded-[8px] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[11.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
                            />
                            {blindSpotSearch && (
                              <button
                                type="button"
                                onClick={() => setBlindSpotSearch('')}
                                className="absolute right-1.5 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                              >
                                <X className="w-3 h-3" />
                              </button>
                            )}
                          </div>

                          <button
                            type="button"
                            disabled={!hasPoc || unscannedBlindAssets.length === 0}
                            onClick={() =>
                              setSelectedBlindSpotIds(unscannedBlindAssets.map((b) => b.id))
                            }
                            title="默认仅勾选尚未扫描过的盲区主机，避免重复扫描已扫未检出资产"
                            className="text-[11.5px] font-medium text-[var(--c-primary-light)] hover:underline disabled:opacity-40 disabled:no-underline cursor-pointer disabled:cursor-not-allowed"
                          >
                            全选未扫描 ({unscannedBlindAssets.length})
                          </button>
                          {scannedNotDetectedBlindAssets.length > 0 && (
                            <button
                              type="button"
                              disabled={!hasPoc}
                              onClick={() =>
                                setSelectedBlindSpotIds((prev) =>
                                  Array.from(
                                    new Set([
                                      ...prev,
                                      ...scannedNotDetectedBlindAssets.map((b) => b.id),
                                    ])
                                  )
                                )
                              }
                              title="默认不自动勾选已扫未检出资产；如需复扫可点击此处手动勾选"
                              className="text-[11px] text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:underline cursor-pointer disabled:opacity-40"
                            >
                              复扫未检出 ({scannedNotDetectedBlindAssets.length})
                            </button>
                          )}
                          {selectedBlindCount > 0 && (
                            <button
                              type="button"
                              onClick={() => setSelectedBlindSpotIds([])}
                              className="text-[11.5px] text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
                            >
                              清空
                            </button>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          {selectedBlindCount > 0 && (
                            <span className="text-[11px] text-[var(--c-text-secondary)] tabular-nums">
                              已选 <strong className="font-mono text-[var(--c-text)]">{selectedBlindCount}</strong> 台
                              （{selectedBlindSubnetCount} 个网段
                              {plannedBatchCount > 1 ? ` · 自动拆 ${plannedBatchCount} 批` : ''}）
                            </span>
                          )}
                          <AegisButton
                            variant="primary"
                            size="xs"
                            leftIcon={
                              anyBlindScanning ? (
                                <Loader2 className="w-3 h-3 animate-spin" />
                              ) : (
                                <Radar className="w-3 h-3" />
                              )
                            }
                            disabled={!hasPoc || selectedBlindCount === 0 || anyBlindScanning}
                            onClick={() => onDispatchBlindSpotScan(task)}
                          >
                            {hasPoc ? `下发至漏洞扫描 (${selectedBlindCount})` : '暂无可用远程 POC'}
                          </AegisButton>
                        </div>
                      </div>

                      {/* Collapsible /24 Subnet Groups */}
                      <div className="space-y-2">
                        {subnetGroups.length === 0 ? (
                          <div className="py-8 text-center text-[12px] text-[var(--c-text-muted)] rounded-[12px] border border-dashed border-[var(--c-border)]">
                            未匹配到符合条件的盲区主机
                          </div>
                        ) : (
                          subnetGroups.map((group) => {
                            const isExpanded = Boolean(expandedBlindSubnets[group.subnet]);
                            const unscannedInGroup = group.items.filter(
                              (b) => !b.scanStatus || b.scanStatus === 'unscanned'
                            );
                            const selectableInGroup = group.items.filter(
                              (b) => b.scanStatus !== 'scanning' && b.scanStatus !== 'vuln_found'
                            );
                            const headerToggleTargets =
                              unscannedInGroup.length > 0 ? unscannedInGroup : selectableInGroup;
                            const selectedInHeaderTargetsCount = headerToggleTargets.filter((b) =>
                              selectedBlindSpotIds.includes(b.id)
                            ).length;
                            const selectedInGroupCount = selectableInGroup.filter((b) =>
                              selectedBlindSpotIds.includes(b.id)
                            ).length;
                            const allGroupChecked =
                              headerToggleTargets.length > 0 &&
                              selectedInHeaderTargetsCount === headerToggleTargets.length;
                            const someGroupChecked =
                              selectedInHeaderTargetsCount > 0 && !allGroupChecked;
                            const groupFound = group.items.filter(
                              (b) => b.scanStatus === 'vuln_found'
                            ).length;
                            const groupNotDetected = group.items.filter(
                              (b) => b.scanStatus === 'not_detected'
                            ).length;
                            const groupScanning = group.items.filter(
                              (b) => b.scanStatus === 'scanning'
                            ).length;

                            return (
                              <div
                                key={group.subnet}
                                className="rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden"
                              >
                                <div
                                  onClick={() =>
                                    setExpandedBlindSubnets((prev) => ({
                                      ...prev,
                                      [group.subnet]: !prev[group.subnet],
                                    }))
                                  }
                                  className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 bg-[var(--c-bg-hover)]/45 hover:bg-[var(--c-bg-hover)]/80 transition-colors cursor-pointer select-none"
                                >
                                  <div className="flex items-center gap-2.5 min-w-0">
                                    <input
                                      type="checkbox"
                                      aria-label={`选择网段 ${group.subnet} 下的待扫主机`}
                                      title={
                                        unscannedInGroup.length > 0
                                          ? `勾选该网段内 ${unscannedInGroup.length} 台未扫描盲区主机`
                                          : '该网段均已扫描过；勾选可对未检出主机发起复扫'
                                      }
                                      disabled={!hasPoc || headerToggleTargets.length === 0}
                                      checked={allGroupChecked}
                                      ref={(el) => {
                                        if (el) el.indeterminate = someGroupChecked;
                                      }}
                                      onClick={(e) => e.stopPropagation()}
                                      onChange={(e) =>
                                        onToggleBlindSpotSubnet(
                                          headerToggleTargets.map((i) => i.id),
                                          e.target.checked
                                        )
                                      }
                                      className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-40"
                                    />
                                    <span className="text-[var(--c-text-muted)]">
                                      {isExpanded ? (
                                        <ChevronDown className="w-4 h-4" />
                                      ) : (
                                        <ChevronRight className="w-4 h-4" />
                                      )}
                                    </span>
                                    <Network className="w-3.5 h-3.5 text-[var(--c-primary-light)] shrink-0" />
                                    <span className="font-mono text-[12.5px] font-semibold text-[var(--c-text)]">
                                      {group.subnet}
                                    </span>
                                    <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--c-bg-card)] border border-[var(--c-border-light)] text-[11px] text-[var(--c-text-secondary)]">
                                      {group.businessUnit}
                                    </span>
                                  </div>

                                  <div className="flex flex-wrap items-center gap-2 text-[11px] tabular-nums shrink-0">
                                    {selectedInGroupCount > 0 && (
                                      <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-medium">
                                        已选 {selectedInGroupCount} 台
                                      </span>
                                    )}
                                    {groupScanning > 0 && (
                                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[5px] bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-medium">
                                        <Loader2 className="w-3 h-3 animate-spin" />
                                        扫描中 {groupScanning}
                                      </span>
                                    )}
                                    {groupFound > 0 && (
                                      <span className="px-1.5 py-0.5 rounded-[5px] bg-[var(--c-danger-bg)] text-[var(--c-danger)] font-medium">
                                        检出 {groupFound}（已入库）
                                      </span>
                                    )}
                                    {groupNotDetected > 0 && (
                                      <span className="text-[var(--c-text-muted)]">
                                        已扫未检出 {groupNotDetected}
                                      </span>
                                    )}
                                    <span className="text-[var(--c-text-muted)]">
                                      {unscannedInGroup.length > 0 ? (
                                        <>
                                          待扫{' '}
                                          <strong className="font-mono text-[var(--c-text-secondary)]">
                                            {unscannedInGroup.length}
                                          </strong>{' '}
                                          / {group.items.length} 台
                                        </>
                                      ) : (
                                        <span>共 {group.items.length} 台（已全量补扫）</span>
                                      )}
                                    </span>
                                  </div>
                                </div>

                                {isExpanded && (
                                  <div className="border-t border-[var(--c-border-light)] max-h-[220px] overflow-y-auto divide-y divide-[var(--c-border-light)]">
                                    {group.items.map((host) => {
                                      const isLocked =
                                        !hasPoc ||
                                        host.scanStatus === 'scanning' ||
                                        host.scanStatus === 'vuln_found';
                                      const isChecked =
                                        !isLocked && selectedBlindSpotIds.includes(host.id);

                                      return (
                                        <div
                                          key={host.id}
                                          onClick={() => {
                                            if (!isLocked) onToggleBlindSpotAsset(host.id);
                                          }}
                                          className={`flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 text-[12px] transition-colors ${
                                            isLocked
                                              ? 'bg-[var(--c-bg-hover)]/25'
                                              : isChecked
                                                ? 'bg-[var(--c-primary-bg)]/20 cursor-pointer'
                                                : 'hover:bg-[var(--c-bg-hover)]/50 cursor-pointer'
                                          }`}
                                        >
                                          <div className="flex items-center gap-2.5 min-w-0">
                                            <input
                                              type="checkbox"
                                              aria-label={`选择盲区主机 ${host.ip}`}
                                              disabled={isLocked}
                                              checked={
                                                host.scanStatus === 'vuln_found' ? true : isChecked
                                              }
                                              onClick={(e) => e.stopPropagation()}
                                              onChange={() => onToggleBlindSpotAsset(host.id)}
                                              className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                                            />
                                            <span className="font-mono font-semibold text-[var(--c-text)]">
                                              {host.ip}
                                            </span>
                                            <span className="text-[11.5px] text-[var(--c-text-muted)] truncate">
                                              {host.assetName}
                                            </span>
                                          </div>

                                          <div className="shrink-0">
                                            {host.scanStatus === 'scanning' ? (
                                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-primary-bg)] text-[var(--c-primary-light)]">
                                                <Loader2 className="w-3 h-3 animate-spin" />
                                                漏洞扫描中
                                              </span>
                                            ) : host.scanStatus === 'vuln_found' ? (
                                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-danger-bg)] text-[var(--c-danger)]">
                                                <CheckCircle2 className="w-3 h-3" />
                                                检出漏洞 · 已自动入库
                                              </span>
                                            ) : host.scanStatus === 'not_detected' ? (
                                              <span
                                                title="远程 POC 未检出，因未安装 Agent 仍建议补装 Agent 消除本地盲区"
                                                className="inline-flex items-center px-2 py-0.5 rounded-[6px] text-[11px] font-medium bg-[var(--c-warn-bg)] text-[var(--c-warn)]"
                                              >
                                                远程 POC 未检出（仍建议补装 Agent）
                                              </span>
                                            ) : (
                                              <span className="inline-flex items-center px-2 py-0.5 rounded-[6px] text-[11px] bg-[var(--c-neutral-bg)] text-[var(--c-text-muted)]">
                                                未扫描
                                              </span>
                                            )}
                                          </div>
                                        </div>
                                      );
                                    })}
                                  </div>
                                )}
                              </div>
                            );
                          })
                        )}
                      </div>
                    </div>
                  )}
                </section>
              );
            })()}

          {/* Section 4: 权威漏洞情报参考与修复建议 */}
          {(() => {
            const intelRef = intelList.find((i) => i.id === task.intelId);
            if (!intelRef) return null;
            return (
              <section className="rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/35 p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[12.5px] font-semibold text-[var(--c-text)]">
                    漏洞情报参考与修复建议
                  </span>
                  <button
                    type="button"
                    onClick={() => onOpenIntelDetail(intelRef.id)}
                    className="inline-flex items-center gap-1 text-[11.5px] font-medium text-[var(--c-primary-light)] hover:underline cursor-pointer"
                  >
                    <span>查看完整情报</span>
                    <ArrowUpRight className="w-3 h-3" />
                  </button>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11.5px]">
                  <div className="rounded-[9px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)] px-3 py-2 space-y-0.5">
                    <div className="text-[11px] text-[var(--c-text-muted)]">受影响组件与版本</div>
                    <div className="text-[var(--c-text)] font-medium leading-relaxed">
                      {intelRef.impact}
                    </div>
                  </div>
                  <div className="rounded-[9px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)] px-3 py-2 space-y-0.5">
                    <div className="text-[11px] text-[var(--c-text-muted)]">官方修复与缓解建议</div>
                    <div className="text-[var(--c-text-secondary)] leading-relaxed">
                      {intelRef.remediation}
                    </div>
                  </div>
                </div>
              </section>
            );
          })()}
        </div>
      )}
    </AegisDrawer>
  );
}
