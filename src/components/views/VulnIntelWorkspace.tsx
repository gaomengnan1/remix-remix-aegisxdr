import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  FileText,
  RefreshCw,
  Settings2,
} from 'lucide-react';
import {
  buildBlindSpotAssets,
  BlindSpotAssetItem,
  CLOUD_INCOMING_POOL,
  IntelVerificationEntry,
  LinkedBlindSpotScanBatch,
  MatchedAssetItem,
  NextActionItem,
  SyncLogStatus,
  TriageConclusion,
  TriageEntrySource,
  TriageMainStatus,
  TriageQueueTask,
  VulnIntelRecord,
} from '../../data/vulnIntel';
import { PendingVerifyVuln, VulnLevel } from '../../data/workbenchData';
import {
  PriorityLevel,
  ScanTabType,
  ScanTaskRecord,
  SeverityLevel,
  VulnerabilityRecord,
} from '../../types/aegis';
import { RiskUiEdition, useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisButton } from '../aegis/AegisButton';
import { AegisTabs } from '../aegis/AegisTabs';
import { AegisButton as HostAegisButton } from '../ui/AegisButton';
import { AegisTabs as HostAegisTabs } from '../ui/AegisTabs';
import { AegisUploadFile } from '../aegis/AegisUpload';
import { useAegisToast } from '../aegis/AegisToast';
import {
  BLIND_SPOT_BATCH_LIMIT,
  buildVulnDedupKey,
  CONCLUSION_META,
  formatNow,
  WorkspaceTabId,
} from './vuln-intel/vulnIntelMeta';
import { IntelLibraryTab } from './vuln-intel/IntelLibraryTab';
import { PendingVerifyVulnsTab } from './vuln-intel/PendingVerifyVulnsTab';
import { SyncSettingsDrawer } from './vuln-intel/SyncSettingsDrawer';
import { IntelDetailDrawer } from './vuln-intel/IntelDetailDrawer';
import { TaskDetailDrawer } from './vuln-intel/TaskDetailDrawer';
import { SpecManualDrawer } from './vuln-intel/SpecManualDrawer';
import { VulnIntelModals } from './vuln-intel/VulnIntelModals';
import { VulnIntelSplitWorkspace } from './vuln-intel/VulnIntelSplitWorkspace';

export interface VulnIntelWorkspaceProps {
  edition?: RiskUiEdition;
  pageTitle?: string;
  pageSubtitle?: string;
  existingVulns?: VulnerabilityRecord[];
  onIngestVulns?: (
    records: VulnerabilityRecord[]
  ) => { addedCount: number; skippedCount: number; upgradedCount?: number };
  onUpsertScanTask?: (task: ScanTaskRecord) => void;
  onNavigateToVulnList?: () => void;
  onNavigateToScanTasks?: (tab?: ScanTabType) => void;
}

export function VulnIntelWorkspace({
  edition = 'classic',
  pageTitle,
  pageSubtitle,
  existingVulns,
  onIngestVulns,
  onUpsertScanTask,
  onNavigateToVulnList,
  onNavigateToScanTasks,
}: VulnIntelWorkspaceProps = {}) {
  const isRefined = edition === 'refined';
  const { pushToast } = useAegisToast();
  const {
    vulnIntelLayoutMode,
    setVulnIntelLayoutMode,
    intelList,
    setIntelList,
    queueTasks,
    setQueueTasks,
    syncLogs,
    setSyncLogs,
    syncCursor,
    setSyncCursor,
    lastSuccessSyncAt,
    setLastSuccessSyncAt,
    consecutiveFailures,
    setConsecutiveFailures,
    cloudPoolIndex,
    setCloudPoolIndex,
    autoTriageEnabled,
    setAutoTriageEnabled,
    localIngestedKeys,
    setLocalIngestedKeys,
    vulnRecords,
    ingestVulnsFromIntel,
    upsertScanTask,
    vulnIntelTargetTab,
    setVulnIntelTargetTab,
    pendingVerifyVulns,
    setPendingVerifyVulns,
  } = useRiskDiscovery();

  const resolvedExistingVulns = existingVulns ?? vulnRecords;
  const resolvedOnIngestVulns = onIngestVulns ?? ingestVulnsFromIntel;
  const resolvedOnUpsertScanTask = onUpsertScanTask ?? upsertScanTask;

  const [activeTab, setActiveTab] = useState<WorkspaceTabId>('intel-db');

  useEffect(() => {
    if (!vulnIntelTargetTab) return;
    setActiveTab(vulnIntelTargetTab);
    setVulnIntelTargetTab(undefined);
  }, [vulnIntelTargetTab, setVulnIntelTargetTab]);
  const [selectedIngestAssetIds, setSelectedIngestAssetIds] = useState<string[]>([]);

  // Sync runtime & schedule config (1.1.4)
  const [syncRunning, setSyncRunning] = useState(false);
  const [scheduleEnabled, setScheduleEnabled] = useState(true);
  const [schedulePreset, setSchedulePreset] = useState<
    '1h' | '6h' | '12h' | '24h' | '72h' | '168h' | 'custom'
  >('24h');
  const [customHours, setCustomHours] = useState('24');

  // Offline upload inside Sync Drawer (powered by unified AegisUpload)
  const [offlineFiles, setOfflineFiles] = useState<AegisUploadFile[]>([]);
  const [offlineImporting, setOfflineImporting] = useState(false);

  // ==================== Tab 1: 漏洞情报库 Filters & View Mode ====================
  const [intelViewMode, setIntelViewMode] = useState<'card' | 'severity-group' | 'table'>('card');
  const [intelKeyword, setIntelKeyword] = useState('');
  const [intelSeverity, setIntelSeverity] = useState<'all' | SeverityLevel>('all');
  const [intelLifecycleFilter, setIntelLifecycleFilter] = useState<'all' | 'active' | 'offline'>(
    'all'
  );
  const [selectedIntelIds, setSelectedIntelIds] = useState<string[]>([]);
  const [intelPage, setIntelPage] = useState(1);
  const [intelPageSizeClassic, setIntelPageSizeClassic] = useState(20);
  const [intelPageSizeRefined, setIntelPageSizeRefined] = useState(9);
  const intelPageSize = isRefined ? intelPageSizeRefined : intelPageSizeClassic;
  const setIntelPageSize = isRefined ? setIntelPageSizeRefined : setIntelPageSizeClassic;

  // ==================== Tab 2: 待排查列表 Filters & View Mode ====================
  const [queueViewMode, setQueueViewMode] = useState<'kanban' | 'table'>('kanban');
  const [queueKeyword, setQueueKeyword] = useState('');
  const [queueMainFilter, setQueueMainFilter] = useState<'all' | TriageMainStatus>('all');
  const [queueConclusionFilter, setQueueConclusionFilter] = useState<'all' | TriageConclusion>(
    'all'
  );
  const [queueSourceFilter, setQueueSourceFilter] = useState<'all' | TriageEntrySource>('all');
  const [completedColFilter, setCompletedColFilter] = useState<'all' | TriageConclusion>('all');
  const [collapsedCols, setCollapsedCols] = useState<Record<TriageMainStatus, boolean>>({
    pending: false,
    running: false,
    completed: false,
    error: false,
  });
  const prevQueueViewModeRef = useRef<'kanban' | 'table'>('kanban');

  // ==================== Drawers & Dialogs (Strict Mutex) ====================
  const [syncDrawerOpen, setSyncDrawerOpen] = useState(false);
  const [specDrawerOpen, setSpecDrawerOpen] = useState(false);
  const [detailIntelId, setDetailIntelId] = useState<string | null>(null);
  const [detailTaskId, setDetailTaskId] = useState<string | null>(null);
  const [detailAssetTab, setDetailAssetTab] = useState<'matched' | 'blind_spot'>('matched');
  const [selectedBlindSpotIds, setSelectedBlindSpotIds] = useState<string[]>([]);
  const [expandedBlindSubnets, setExpandedBlindSubnets] = useState<Record<string, boolean>>({});
  const [blindSpotSearch, setBlindSpotSearch] = useState('');

  // Condition-based Triage Modal (1.1.7 入口二)
  const [condModalOpen, setCondModalOpen] = useState(false);
  const [condKeyword, setCondKeyword] = useState('');
  const [condComponent, setCondComponent] = useState('all');
  const [condFingerprint, setCondFingerprint] = useState('');
  const [condTriggerNowIfOff, setCondTriggerNowIfOff] = useState(true);

  // Feedback Modal
  const [feedbackTarget, setFeedbackTarget] = useState<VulnIntelRecord | null>(null);
  const [feedbackType, setFeedbackType] = useState<
    'false-positive' | 'severity-adjust' | 'version-fix' | 'mitigated'
  >('false-positive');
  const [feedbackComment, setFeedbackComment] = useState('');
  const [feedbackUpstream, setFeedbackUpstream] = useState(true);

  // Re-triage Confirmation Modal (when task already has POC verify / dismissal / blind-spot scan history)
  const [rerunConfirmTask, setRerunConfirmTask] = useState<TriageQueueTask | null>(null);

  // Manual queue run flag (allows triggering sequential execution even when autoTriageEnabled is false)
  const [manualRunActive, setManualRunActive] = useState(false);
  const [verifyingIntelIds, setVerifyingIntelIds] = useState<string[]>([]);
  const pendingVerifyVulnsRef = useRef(pendingVerifyVulns);
  pendingVerifyVulnsRef.current = pendingVerifyVulns;
  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  const scheduleTimeout = useCallback((fn: () => void, ms: number) => {
    const id = window.setTimeout(fn, ms);
    timersRef.current.push(id);
    return id;
  }, []);

  // ==================== Mutex Helpers ====================
  const closeAllOverlays = () => {
    setSyncDrawerOpen(false);
    setSpecDrawerOpen(false);
    setDetailIntelId(null);
    setDetailTaskId(null);
    setCondModalOpen(false);
    setFeedbackTarget(null);
    setRerunConfirmTask(null);
  };

  const openSyncDrawer = () => {
    closeAllOverlays();
    setSyncDrawerOpen(true);
  };

  const openSpecDrawer = () => {
    closeAllOverlays();
    setSpecDrawerOpen(true);
  };

  const openIntelDetail = (id: string) => {
    closeAllOverlays();
    setDetailIntelId(id);
  };

  const openTaskDetail = (id: string, assetTab?: 'matched' | 'blind_spot') => {
    setSyncDrawerOpen(false);
    setSpecDrawerOpen(false);
    setDetailIntelId(null);
    setCondModalOpen(false);
    setFeedbackTarget(null);
    setRerunConfirmTask(null);
    if (assetTab) {
      setDetailAssetTab(assetTab);
    }
    setDetailTaskId(id);
  };

  const closeTaskDetailDrawer = () => {
    setDetailTaskId(null);
  };

  const openConditionModal = () => {
    closeAllOverlays();
    setCondKeyword('');
    setCondComponent('all');
    setCondFingerprint('');
    setCondTriggerNowIfOff(true);
    setCondModalOpen(true);
  };

  const openFeedbackModal = (record: VulnIntelRecord) => {
    closeAllOverlays();
    setFeedbackTarget(record);
    setFeedbackType('false-positive');
    setFeedbackComment('');
    setFeedbackUpstream(true);
  };

  // ==================== supervisorAgent WebSocket 两步查询引擎 ====================
  const runningTask = useMemo(
    () => queueTasks.find((t) => t.mainStatus === 'running') ?? null,
    [queueTasks]
  );

  // Track aborted task IDs so in-flight timeouts stop cleanly when user manually aborts
  const abortedTaskIdsRef = useRef<Set<string>>(new Set());

  // Ordered pending tasks (by enqueuedAt ascending)
  const orderedPendingIds = useMemo(
    () =>
      queueTasks
        .filter((t) => t.mainStatus === 'pending')
        .sort((a, b) => a.enqueuedAt.localeCompare(b.enqueuedAt))
        .map((t) => t.id),
    [queueTasks]
  );

  const executeSingleTask = useCallback(
    (task: TriageQueueTask) => {
      abortedTaskIdsRef.current.delete(task.id);
      const targetIntel = intelList.find((i) => i.id === task.intelId);
      const nowTime = () => formatNow(true).slice(11);
      const sessionId = `sess-${task.cveId.toLowerCase()}-${Date.now().toString().slice(-4)}`;
      const queryText = `${task.cveId} ${task.vulnTitle}，影响范围：${targetIntel?.impact ?? task.component}，产品指纹：${task.fingerprint}`;
      const rec1Id = `tr-finger-${Date.now()}`;

      setQueueTasks((prev) =>
        prev.map((t) =>
          t.id === task.id
            ? {
                ...t,
                sessionId,
                mainStatus: 'running',
                conclusion: undefined,
                exceptionSubStatus: undefined,
                exceptionDetail: undefined,
                matchedAssets: [],
                unaffectedCount: null,
                unaffectedRatio: null,
                unconfirmedCount: null,
                excludedTotalCount: null,
                liveNextActions: [],
                summary: `已建立 supervisorAgent 连接并派发 dispatch_vuln_intel，正在执行第 1 步：query_assets_by_finger("${task.fingerprint}")...`,
                toolRecords: [
                  {
                    id: rec1Id,
                    tool: 'query_assets_by_finger',
                    toolLabel: '按指纹找资产',
                    endpoint: 'POST /api/assets/manage/assetsByFinger',
                    status: 'running',
                    resultTag: '查询中',
                    requestSummary: `finger="${t.fingerprint}"（忽略大小写包含匹配）`,
                    responseSummary: '正在请求 xgre-dma 端口指纹库并由模型筛查受影响版本范围...',
                    duration: '-',
                    executedAt: nowTime(),
                  },
                ],
                messages: [
                  {
                    id: `msg-u-${Date.now()}`,
                    role: 'user',
                    content: queryText,
                    createdAt: nowTime(),
                  },
                ],
              }
            : t
        )
      );

      // Step 1 completes -> Step 2: query_agent_install_exclude_ids
      scheduleTimeout(() => {
        if (abortedTaskIdsRef.current.has(task.id)) return;

        const isCriticalOrHigh = task.severity === 'critical' || task.severity === 'high';
        const matchedAssets: MatchedAssetItem[] = isCriticalOrHigh
          ? [
              {
                id: `ast-${task.id.slice(-3)}1`,
                ip: task.severity === 'critical' ? '10.42.14.22' : '10.42.26.15',
                port: task.component.toLowerCase().includes('nginx') ? 443 : 8080,
                service: task.component.toLowerCase().includes('nginx') ? 'https' : 'http',
                version:
                  task.severity === 'critical'
                    ? `${task.component} 6.3.0`
                    : `${task.component} 1.10.2`,
                fingerprint: `${task.fingerprint}/prod-edge`,
                versionCheckNote: '模型比对：版本落入情报受影响范围',
              },
              ...(task.severity === 'critical'
                ? [
                    {
                      id: `ast-${task.id.slice(-3)}2`,
                      ip: '10.42.14.29',
                      port: 8080,
                      service: 'http',
                      version: `${task.component} 6.2.1`,
                      fingerprint: `${task.fingerprint}/api-gateway`,
                      versionCheckNote: '模型比对：版本落入情报受影响范围',
                    },
                  ]
                : []),
            ]
          : [];

        const matchedIds = matchedAssets.map((a) => a.id);
        const rec2Id = `tr-agent-${Date.now()}`;

        setQueueTasks((prev) =>
          prev.map((t) =>
            t.id === task.id
              ? {
                  ...t,
                  matchedAssets,
                  summary: `指纹比对完成（筛出 ${matchedAssets.length} 台疑似受影响资产），正在统计未命中资产 Agent 覆盖率...`,
                  toolRecords: [
                    ...t.toolRecords.map((r) =>
                      r.id === rec1Id
                        ? {
                            ...r,
                            status: 'done' as const,
                            resultTag: `命中 ${matchedAssets.length} 台`,
                            duration: '0.8s',
                            responseSummary:
                              matchedAssets.length > 0
                                ? `端口指纹匹配并经模型筛查受影响版本区间后，留下 ${matchedAssets.length} 台受影响资产。`
                                : '未筛选出处于受影响版本区间的资产（命中 ID 为空）。',
                          }
                        : r
                    ),
                    {
                      id: rec2Id,
                      tool: 'query_agent_install_exclude_ids',
                      toolLabel: '未命中资产 Agent 统计',
                      endpoint: 'POST /api/assets/manage/agentInstallExclude',
                      status: 'running',
                      resultTag: '统计中',
                      requestSummary: `exclude_ids=${JSON.stringify(matchedIds)}`,
                      responseSummary: '正在统计未命中资产中已装 Agent 与未装 Agent 数量...',
                      duration: '-',
                      executedAt: nowTime(),
                    },
                  ],
                }
              : t
          )
        );

        // Step 2 completes -> deterministic conclusion + persisted assistant summary + live ephemeral next_actions
        scheduleTimeout(() => {
          if (abortedTaskIdsRef.current.has(task.id)) return;

          const excludedTotal = 332 - matchedAssets.length;
          const unconfirmedCount = task.severity === 'low' ? 0 : 19;
          const unaffectedCount = Math.max(0, excludedTotal - unconfirmedCount);
          const unaffectedRatio =
            excludedTotal > 0 ? `${((unaffectedCount / excludedTotal) * 100).toFixed(1)}%` : '0%';

          const finalConclusion: TriageConclusion =
            matchedAssets.length > 0
              ? 'affected'
              : unconfirmedCount > 0
                ? 'blind_spot'
                : 'unaffected';

          const nextActions: NextActionItem[] = [];
          if (matchedAssets.length > 0) {
            const ipList = matchedAssets.map((a) => a.ip).join('、');
            nextActions.push(
              {
                label: '对命中 IP 做风险分析',
                ask: `请针对 ${task.cveId} 命中的资产（${ipList}）结合端口与版本做深入风险与暴露面分析。`,
              },
              {
                label: '生成修复与治理方案',
                ask: `请为 ${task.cveId}（${task.component}）命中的 ${matchedAssets.length} 台资产输出分阶段升级与临时缓解治理方案。`,
              }
            );
          }
          if (unconfirmedCount > 0) {
            nextActions.push({
              label: '建议安装 Agent 后再查',
              ask: `目前仍有 ${unconfirmedCount} 台未命中资产未安装 Agent 导致无法确认 ${task.cveId} 风险，请给出 Agent 优先补装策略与复查建议。`,
            });
          }
          if (nextActions.length === 0) {
            nextActions.push({
              label: '查看漏洞缓解与基线建议',
              ask: `请总结 ${task.cveId} 的安全基线与持续防回退监测建议。`,
            });
          }

          const assistantText =
            `已完成两步比对（结论：${CONCLUSION_META[finalConclusion].label}）：\n` +
            `1. 命中受影响资产：${matchedAssets.length} 台${
              matchedAssets.length > 0
                ? `（${matchedAssets.map((a) => `${a.ip}:${a.port} ${a.version}`).join('、')}）`
                : ''
            }；\n` +
            `2. 未命中资产中确认不受影响：${unaffectedCount} 台，占比 ${unaffectedRatio}（已安装 Agent）；\n` +
            `3. 无法确认数量：${unconfirmedCount} 台（未安装 Agent，存在覆盖盲区）。`;

          setQueueTasks((prev) =>
            prev.map((t) =>
              t.id === task.id
                ? {
                    ...t,
                    mainStatus: 'completed',
                    conclusion: finalConclusion,
                    unaffectedCount,
                    unaffectedRatio,
                    unconfirmedCount,
                    blindSpotAssets:
                      unconfirmedCount > 0
                        ? buildBlindSpotAssets(task.id.replace(/[^a-zA-Z0-9]/g, ''), [
                            {
                              prefix: '10.45.20',
                              businessUnit: '核心业务区',
                              namePrefix: 'app-unmanaged',
                              count: Math.ceil(unconfirmedCount / 2),
                              startOctet: 15,
                            },
                            {
                              prefix: '10.45.21',
                              businessUnit: '边缘节点区',
                              namePrefix: 'edge-unmanaged',
                              count: Math.floor(unconfirmedCount / 2),
                              startOctet: 22,
                            },
                          ])
                        : [],
                    linkedBlindSpotScans: [],
                    excludedTotalCount: excludedTotal,
                    summary:
                      matchedAssets.length > 0
                        ? `命中受影响资产 ${matchedAssets.length} 台；未命中 ${excludedTotal} 台中 ${unaffectedCount} 台（${unaffectedRatio}）确认不受影响，${unconfirmedCount} 台未装 Agent 无法确认。`
                        : unconfirmedCount > 0
                          ? `命中受影响资产 0 台；未命中 ${excludedTotal} 台中 ${unaffectedCount} 台（${unaffectedRatio}）确认不受影响，仍有 ${unconfirmedCount} 台未装 Agent 无法确认。`
                          : `命中受影响资产 0 台，全部 ${unaffectedCount} 台资产均已安装 Agent（100% 确认不受影响）。`,
                    toolRecords: t.toolRecords.map((r) =>
                      r.id === rec2Id
                        ? {
                            ...r,
                            status: 'done' as const,
                            resultTag: `已装 ${unaffectedRatio} · 未装 ${unconfirmedCount} 台`,
                            duration: '0.5s',
                            responseSummary: `排除命中 ID 后共 ${excludedTotal} 台：已安装 Agent ${unaffectedCount} 台（${unaffectedRatio}，确认不受影响），未安装 ${unconfirmedCount} 台（无法确认）。`,
                          }
                        : r
                    ),
                    messages: [
                      ...t.messages,
                      {
                        id: `msg-a-${Date.now()}`,
                        role: 'assistant',
                        content: assistantText,
                        createdAt: nowTime(),
                      },
                    ],
                    liveNextActions: nextActions,
                  }
                : t
            )
          );

          pushToast({
            tone: finalConclusion === 'unaffected' ? 'success' : 'warning',
            title: `${task.cveId} 排查已完成：${CONCLUSION_META[finalConclusion].label}`,
            description:
              '点开详情可对疑似命中资产执行定向 POC 验证/入库，或对未装 Agent 盲区发起精准补扫。',
          });
        }, 950);
      }, 850);
    },
    [intelList, pushToast, scheduleTimeout, setQueueTasks]
  );

  // Queue Runner: when autoTriageEnabled OR manualRunActive, run earliest pending task sequentially
  useEffect(() => {
    if (runningTask) return;
    if (orderedPendingIds.length === 0) {
      if (manualRunActive) setManualRunActive(false);
      return;
    }
    if (!autoTriageEnabled && !manualRunActive) return;

    const nextTask = queueTasks.find((t) => t.id === orderedPendingIds[0]);
    if (!nextTask) return;
    executeSingleTask(nextTask);
  }, [
    autoTriageEnabled,
    manualRunActive,
    runningTask,
    orderedPendingIds,
    queueTasks,
    executeSingleTask,
  ]);

  const handleAbortRunningTask = (task: TriageQueueTask) => {
    abortedTaskIdsRef.current.add(task.id);
    setManualRunActive(false);
    setQueueTasks((prev) =>
      prev.map((t) =>
        t.id === task.id
          ? {
              ...t,
              mainStatus: 'error',
              conclusion: undefined,
              exceptionSubStatus: 'user_aborted',
              exceptionDetail:
                '运营人员在比对完成前手动中止了本次排查，未生成完整结论且未补写任何统计数字。',
              summary: '用户手动中止排查，无法比对，可随时点击「重新排查」。',
              unaffectedCount: null,
              unaffectedRatio: null,
              unconfirmedCount: null,
              excludedTotalCount: null,
              liveNextActions: [],
              toolRecords: t.toolRecords.map((r) =>
                r.status === 'running'
                  ? {
                      ...r,
                      status: 'failed',
                      resultTag: '已中止',
                      responseSummary: '排查已由用户手动中止。',
                    }
                  : r
              ),
            }
          : t
      )
    );
    pushToast({
      tone: 'info',
      title: `已中止 ${task.cveId} 排查任务`,
      description: '已归入「排查异常 · 用户中止」，未补写数字。',
    });
  };

  const hasTaskDisposalHistory = (task: TriageQueueTask) => {
    const hasPocHistory = task.matchedAssets.some(
      (a) =>
        (a.pocStatus && a.pocStatus !== 'unverified') ||
        a.dismissedAsFalsePositive ||
        a.discoverySource === 'blind_spot_scan'
    );
    const hasBlindScanHistory =
      (task.linkedBlindSpotScans?.length ?? 0) > 0 ||
      (task.blindSpotAssets ?? []).some((b) => b.scanStatus && b.scanStatus !== 'unscanned');
    return hasPocHistory || hasBlindScanHistory;
  };

  const handleRetryTask = (task: TriageQueueTask, bypassConfirm = false) => {
    if (runningTask) {
      pushToast({
        tone: 'warning',
        title: '当前已有任务正在排查中',
        description: '请等待当前任务完成或中止后再发起重试。',
      });
      return;
    }
    if (!bypassConfirm && task.mainStatus === 'completed' && hasTaskDisposalHistory(task)) {
      setRerunConfirmTask(task);
      return;
    }
    executeSingleTask(task);
  };

  // ==================== 1-Step Fingerprint Match -> 验证记录 + 待处置漏洞 ====================
  const mapIntelSeverityToLevel = (severity: SeverityLevel): VulnLevel => {
    if (severity === 'critical') return 'urgent';
    if (severity === 'high') return 'high';
    if (severity === 'medium') return 'medium';
    return 'low';
  };

  const matchAssetsByFingerprint = useCallback(
    (
      record: VulnIntelRecord
    ): Array<{
      assetIp: string;
      assetPort: number;
      assetName: string;
      fingerprint: string;
      version: string;
      expectedVerifyResult?: 'exists' | 'not_exists';
    }> => {
      const fp = record.fingerprint.trim().toLowerCase();
      const cve = record.cveId.trim().toUpperCase();

      if (cve === 'CVE-2026-2148' || fp === 'openssh') {
        return [
          {
            assetIp: '10.18.4.21',
            assetPort: 22,
            assetName: 'ops-bastion-02',
            fingerprint: 'OpenSSH',
            version: '8.9p1',
            expectedVerifyResult: 'exists' as const,
          },
          {
            assetIp: '47.104.88.192',
            assetPort: 22,
            assetName: 'jumpbox-bj-01',
            fingerprint: 'OpenSSH',
            version: '9.6p1',
            expectedVerifyResult: 'not_exists' as const,
          },
        ];
      }
      if (cve === 'CVE-2026-1982' || fp === 'struts2') {
        return [
          {
            assetIp: '10.41.2.15',
            assetPort: 8443,
            assetName: 'erp-struts-gw-01',
            fingerprint: 'Apache Struts2',
            version: '2.5.30',
            expectedVerifyResult: 'exists' as const,
          },
        ];
      }
      if (cve === 'CVE-2026-1635' || fp === 'redis') {
        return [
          {
            assetIp: '10.24.66.21',
            assetPort: 6379,
            assetName: 'redis-cache-prod-03',
            fingerprint: 'Redis',
            version: '7.2.4',
            expectedVerifyResult: 'exists' as const,
          },
          {
            assetIp: '10.24.66.22',
            assetPort: 6379,
            assetName: 'redis-cache-prod-04',
            fingerprint: 'Redis',
            version: '7.2.4',
            expectedVerifyResult: 'not_exists' as const,
          },
        ];
      }
      if (cve === 'CVE-2026-1522' || fp === 'ingress-nginx') {
        return [
          {
            assetIp: '10.24.31.109',
            assetPort: 443,
            assetName: 'k8s-worker-node-09',
            fingerprint: 'ingress-nginx',
            version: '1.10.2',
          },
        ];
      }
      if (cve === 'CVE-2025-9841' || fp === 'spring') {
        return [
          {
            assetIp: '10.28.11.64',
            assetPort: 8080,
            assetName: 'order-spring-api-04',
            fingerprint: 'Spring Framework',
            version: '6.1.8',
            expectedVerifyResult: 'exists' as const,
          },
        ];
      }
      if (cve === 'CVE-2026-2319' || fp === 'tomcat') {
        return [
          {
            assetIp: '10.16.22.41',
            assetPort: 8080,
            assetName: 'web-tomcat-prod-03',
            fingerprint: 'Apache Tomcat',
            version: '9.0.92',
            expectedVerifyResult: 'exists' as const,
          },
        ];
      }

      // Nginx (CVE-2026-1844), PostgreSQL (CVE-2026-1710), Grafana (CVE-2026-1290), Keycloak (CVE-2026-2354) 等未命中任何受影响资产
      return [];
    },
    []
  );

  const applyFingerprintMatchResult = useCallback(
    (records: VulnIntelRecord[], triggerSource: IntelVerificationEntry['triggerSource']) => {
      const eligible = records.filter((r) => r.lifecycleStatus === 'active');
      if (eligible.length === 0) {
        return { eligibleCount: 0, matchedTotal: 0, addedCount: 0, alreadyExistsCount: 0 };
      }

      const buildPendingKey = (cveOrTitle: string, ip: string, port: number) =>
        `${cveOrTitle.trim().toUpperCase()}::${ip}::${port}`;

      const existingKeys = new Set(
        pendingVerifyVulnsRef.current.map((v) =>
          buildPendingKey(v.cve || v.title, v.assetIp, v.assetPort)
        )
      );

      const now = formatNow(false);
      const nowFull = formatNow(true);
      const toAdd: PendingVerifyVuln[] = [];
      const historyByIntelId = new Map<string, IntelVerificationEntry>();
      let matchedTotal = 0;
      let alreadyExistsCount = 0;

      eligible.forEach((rec) => {
        const hits = matchAssetsByFingerprint(rec);
        matchedTotal += hits.length;

        const targetPreview = hits
          .slice(0, 3)
          .map((h) => `${h.assetIp}:${h.assetPort}`)
          .join('、');
        historyByIntelId.set(rec.id, {
          id: `ver-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          verifiedAt: nowFull,
          triggerSource,
          matched: hits.length > 0,
          matchedCount: hits.length,
          summary:
            hits.length > 0
              ? `命中 ${hits.length} 台资产（${targetPreview}${hits.length > 3 ? ' 等' : ''}）`
              : '未命中受影响资产',
        });

        hits.forEach((hit, idx) => {
          const key = buildPendingKey(rec.cveId || rec.title, hit.assetIp, hit.assetPort);
          if (existingKeys.has(key)) {
            alreadyExistsCount += 1;
            return;
          }
          existingKeys.add(key);
          toAdd.push({
            id: `pv-intel-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
            cve: rec.cveId,
            title: rec.title,
            assetIp: hit.assetIp,
            assetPort: hit.assetPort,
            assetName: hit.assetName,
            fingerprint: hit.fingerprint,
            version: hit.version,
            hasPoc: rec.hasPoc,
            level: mapIntelSeverityToLevel(rec.severity),
            discoveredAt: now,
            scanner: '一步指纹匹配',
            status: '待验证',
            expectedVerifyResult: hit.expectedVerifyResult,
          });
        });
      });

      if (toAdd.length > 0) {
        const nextPending = [...toAdd, ...pendingVerifyVulnsRef.current];
        pendingVerifyVulnsRef.current = nextPending;
        setPendingVerifyVulns(nextPending);
      }

      setIntelList((prev) =>
        prev.map((item) => {
          const entry = historyByIntelId.get(item.id);
          if (!entry) return item;
          return {
            ...item,
            verificationHistory: [entry, ...(item.verificationHistory ?? [])],
          };
        })
      );

      return {
        eligibleCount: eligible.length,
        matchedTotal,
        addedCount: toAdd.length,
        alreadyExistsCount,
      };
    },
    [matchAssetsByFingerprint, setIntelList, setPendingVerifyVulns]
  );

  const executeFingerprintVerification = useCallback(
    (
      records: VulnIntelRecord[],
      triggerSource: IntelVerificationEntry['triggerSource'],
      switchToTabOnMatch = false
    ) => {
      const eligible = records.filter((r) => r.lifecycleStatus === 'active');
      if (eligible.length === 0) {
        pushToast({ tone: 'warning', title: '所选情报均已下线，不支持发起验证' });
        return;
      }

      const targetRecords = eligible.filter((r) => !verifyingIntelIds.includes(r.id));
      if (targetRecords.length === 0) {
        pushToast({ tone: 'info', title: '所选情报正在验证中，请稍候' });
        return;
      }

      const targetIds = targetRecords.map((r) => r.id);
      const targetIdSet = new Set(targetIds);
      const isSingle = targetRecords.length === 1;

      setVerifyingIntelIds((prev) => Array.from(new Set([...prev, ...targetIds])));
      pushToast({
        tone: 'info',
        title: isSingle
          ? `正在对 ${targetRecords[0].cveId} 发起指纹匹配验证...`
          : `正在对 ${targetRecords.length} 条漏洞情报发起指纹匹配验证...`,
        description: '验证完成后若命中受影响资产，将流转至「待处置漏洞」。',
      });

      scheduleTimeout(() => {
        const result = applyFingerprintMatchResult(targetRecords, triggerSource);
        setVerifyingIntelIds((prev) => prev.filter((id) => !targetIdSet.has(id)));

        const prefix = isSingle ? `${targetRecords[0].cveId} ` : '';
        if (result.addedCount > 0) {
          if (switchToTabOnMatch) {
            setActiveTab('triage-queue');
          }
          pushToast({
            tone: 'success',
            title: `${prefix}验证完成：指纹命中 ${result.addedCount} 台资产`,
            description: '已加入「待处置漏洞」（详情中已记录为「有」），可前往执行 POC 核验或直接入库。',
          });
        } else if (result.alreadyExistsCount > 0) {
          if (switchToTabOnMatch) {
            setActiveTab('triage-queue');
          }
          pushToast({
            tone: 'info',
            title: `${prefix}验证完成：指纹命中 ${result.alreadyExistsCount} 台资产`,
            description: '命中资产已在「待处置漏洞」中（详情中已记录为「有」），无需重复加入。',
          });
        } else {
          pushToast({
            tone: 'info',
            title: `${prefix}验证完成：未命中受影响资产`,
            description: '当前资产指纹与版本均未匹配到该漏洞，未加入「待处置漏洞」（详情中已记录为「没有」）。',
          });
        }
      }, 750);
    },
    [applyFingerprintMatchResult, pushToast, scheduleTimeout, verifyingIntelIds]
  );

  const handleTriggerSingleFromIntel = (record: VulnIntelRecord) => {
    if (record.lifecycleStatus === 'offline') {
      pushToast({ tone: 'warning', title: `${record.cveId} 已在云端下线，不支持发起验证` });
      return;
    }
    executeFingerprintVerification([record], '单条发起', false);
  };

  // ==================== Sync Handlers (PRD 1.1.4) ====================
  const handleManualSync = (
    simulateMode: 'normal' | 'failed-5xx' | 'partial' | 'empty' = 'normal'
  ) => {
    if (syncRunning) {
      pushToast({
        tone: 'warning',
        title: '同步进行中',
        description: '当前已有云端情报同步任务在执行，系统已拦截重复创建请求。',
      });
      return;
    }

    setSyncRunning(true);
    const runningLogId = `slog-run-${Date.now()}`;
    const startedAt = formatNow(true);
    const prevCursor = syncCursor;

    setSyncLogs((prev) => [
      {
        id: runningLogId,
        mode: 'manual',
        status: 'syncing',
        cursorBefore: prevCursor,
        cursorAfter: '拉取中...',
        addedCount: 0,
        updatedCount: 0,
        offlinedCount: 0,
        skippedErrorCount: 0,
        duration: '-',
        syncedAt: startedAt,
        operator: '周明轩',
        message: `正在基于增量游标 ${prevCursor} 从云端漏洞情报平台拉取最新情报...`,
      },
      ...prev,
    ]);

    scheduleTimeout(() => {
      const doneAt = formatNow(true);

      if (simulateMode === 'failed-5xx') {
        const nextFails = consecutiveFailures + 1;
        setConsecutiveFailures(nextFails);
        setSyncRunning(false);
        setSyncLogs((prev) =>
          prev.map((l) =>
            l.id === runningLogId
              ? {
                  ...l,
                  status: 'failed',
                  cursorAfter: prevCursor,
                  duration: '12s',
                  syncedAt: doneAt,
                  message: `云端接口返回 502 Bad Gateway，本次同步失败；已保留游标 ${prevCursor}，下次将继续增量拉取（当前连续失败 ${nextFails} 次）。`,
                }
              : l
          )
        );
        pushToast({
          tone: 'danger',
          title:
            nextFails > 5
              ? `同步连续失败 ${nextFails} 次，已触发阈值告警`
              : '云端情报同步失败 (5xx)',
          description:
            nextFails > 5
              ? '已通知安全运维负责人，游标已安全保留在最后一次成功同步点。'
              : `已保留游标 ${prevCursor}，下次将从断点继续增量拉取。`,
        });
        return;
      }

      const nextCursor = `20261130T${doneAt.slice(11).replace(/:/g, '')}Z_${9843 + cloudPoolIndex}`;
      setConsecutiveFailures(0);
      setSyncCursor(nextCursor);
      setLastSuccessSyncAt(doneAt);
      setSyncRunning(false);

      if (simulateMode === 'empty') {
        setSyncLogs((prev) =>
          prev.map((l) =>
            l.id === runningLogId
              ? {
                  ...l,
                  status: 'success',
                  cursorAfter: nextCursor,
                  duration: '3s',
                  syncedAt: doneAt,
                  message: '云端无新增增量情报，视为同步成功并已更新最后成功时间。',
                }
              : l
          )
        );
        pushToast({
          tone: 'success',
          title: '同步成功（云端暂无新增情报）',
          description: `已更新最后成功同步时间：${doneAt}`,
        });
        return;
      }

      const incomingTemplate = CLOUD_INCOMING_POOL[cloudPoolIndex % CLOUD_INCOMING_POOL.length];
      const alreadyHas = intelList.some((i) => i.cveId === incomingTemplate.cveId);
      let added = 0;
      let matchedIntoPending = 0;

      if (!alreadyHas) {
        const newIntel: VulnIntelRecord = {
          ...incomingTemplate,
          id: `intel-sync-${Date.now()}`,
          updatedAt: doneAt.slice(0, 16),
          feedbackHistory: [],
          verificationHistory: [],
        };
        setIntelList((prev) => [newIntel, ...prev]);
        matchedIntoPending = applyFingerprintMatchResult([newIntel], '同步触发').addedCount;
        added = 1;
        setCloudPoolIndex((i) => i + 1);
      }

      const skippedErr = simulateMode === 'partial' ? 2 : 0;
      const status: SyncLogStatus = simulateMode === 'partial' ? 'partial' : 'success';

      setSyncLogs((prev) =>
        prev.map((l) =>
          l.id === runningLogId
            ? {
                ...l,
                status,
                cursorAfter: nextCursor,
                addedCount: added,
                updatedCount: 3,
                offlinedCount: 0,
                skippedErrorCount: skippedErr,
                duration: '7s',
                syncedAt: doneAt,
                message:
                  simulateMode === 'partial'
                    ? `跳过 ${skippedErr} 条格式缺失记录并记入异常日志，其余增量情报已写入情报库。`
                    : added > 0
                      ? matchedIntoPending > 0
                        ? `增量同步新增 ${added} 条（${incomingTemplate.cveId}）、更新 3 条；一步指纹匹配命中 ${matchedIntoPending} 台资产并已进入待处置漏洞。`
                        : `增量同步新增 ${added} 条（${incomingTemplate.cveId}）、更新 3 条；一步指纹匹配未命中受影响资产。`
                      : '增量更新 3 条既有情报的 POC 与检测规则，游标已推进。',
              }
            : l
        )
      );

      pushToast({
        tone: simulateMode === 'partial' ? 'warning' : 'success',
        title:
          simulateMode === 'partial'
            ? `同步部分成功（跳过 ${skippedErr} 条格式异常）`
            : added > 0
              ? matchedIntoPending > 0
                ? `增量同步成功：+${added} 条新情报，命中 ${matchedIntoPending} 台资产`
                : `增量同步成功：+${added} 条新情报（未命中资产）`
              : '云端情报增量同步成功',
        description:
          added > 0
            ? matchedIntoPending > 0
              ? `验证完成，已将 ${matchedIntoPending} 条命中记录加入「待处置漏洞」。`
              : `已写入「漏洞情报库」，指纹匹配未命中受影响资产。`
            : `同步游标已更新至 ${nextCursor}`,
      });
    }, 1100);
  };

  const handleImportOffline = () => {
    const file = offlineFiles[0];
    if (!file || offlineImporting) return;
    setOfflineImporting(true);
    scheduleTimeout(() => {
      const doneAt = formatNow(true);
      const nextCursor = `OFFLINE_${doneAt.slice(11).replace(/:/g, '')}`;
      setSyncCursor(nextCursor);
      setLastSuccessSyncAt(doneAt);
      setConsecutiveFailures(0);
      setSyncLogs((prev) => [
        {
          id: `slog-off-${Date.now()}`,
          mode: 'offline',
          status: 'success',
          cursorBefore: syncCursor,
          cursorAfter: nextCursor,
          addedCount: 4,
          updatedCount: 9,
          offlinedCount: 0,
          skippedErrorCount: 0,
          duration: '5s',
          syncedAt: doneAt,
          operator: '周明轩',
          message: `离线签名包 ${file.name} (${file.sizeLabel}) 校验通过并写入情报库。`,
        },
        ...prev,
      ]);
      setOfflineImporting(false);
      setOfflineFiles([]);
      pushToast({
        tone: 'success',
        title: `离线情报包导入成功：${file.name}`,
        description: 'SHA-256 签名校验通过，增量情报已写入漏洞情报库。',
      });
    }, 850);
  };

  const handleSaveSchedule = () => {
    const hours =
      schedulePreset === 'custom' ? Number(customHours) : Number(schedulePreset.replace('h', ''));
    if (!Number.isFinite(hours) || hours < 1 || hours > 168) {
      pushToast({
        tone: 'danger',
        title: '定时周期超出允许范围',
        description: '同步周期须在 1 小时（1h）至 7 天（168h）之间，默认 24 小时。',
      });
      return;
    }
    pushToast({
      tone: 'success',
      title: scheduleEnabled ? `定时同步策略已生效（每 ${hours} 小时）` : '已暂停定时自动同步',
      description: '下次将严格基于当前游标执行增量拉取。',
    });
  };

  // ==================== Filtered Lists & Derived Counts ====================
  const componentOptions = useMemo(() => {
    const uniq = Array.from(new Set(intelList.map((i) => i.component)));
    return [{ value: 'all', label: '全部组件' }, ...uniq.map((c) => ({ value: c, label: c }))];
  }, [intelList]);

  const filteredIntel = useMemo(() => {
    const q = intelKeyword.trim().toLowerCase();
    return intelList.filter((item) => {
      const mQ =
        !q ||
        item.title.toLowerCase().includes(q) ||
        item.cveId.toLowerCase().includes(q) ||
        item.component.toLowerCase().includes(q) ||
        item.fingerprint.toLowerCase().includes(q) ||
        item.impact.toLowerCase().includes(q);
      const mSev = intelSeverity === 'all' || item.severity === intelSeverity;
      const mLife = intelLifecycleFilter === 'all' || item.lifecycleStatus === intelLifecycleFilter;
      return mQ && mSev && mLife;
    });
  }, [intelList, intelKeyword, intelSeverity, intelLifecycleFilter]);

  const pagedIntel = useMemo(() => {
    const start = (intelPage - 1) * intelPageSize;
    return filteredIntel.slice(start, start + intelPageSize);
  }, [filteredIntel, intelPage, intelPageSize]);

  const condMatchedIntel = useMemo(() => {
    const kw = condKeyword.trim().toLowerCase();
    const fp = condFingerprint.trim().toLowerCase();
    return intelList.filter((item) => {
      if (item.lifecycleStatus === 'offline') return false;
      const mKw =
        !kw || item.title.toLowerCase().includes(kw) || item.cveId.toLowerCase().includes(kw);
      const mComp = condComponent === 'all' || item.component === condComponent;
      const mFp = !fp || item.fingerprint.toLowerCase().includes(fp);
      return mKw && mComp && mFp;
    });
  }, [intelList, condKeyword, condComponent, condFingerprint]);

  const filteredQueue = useMemo(() => {
    const q = queueKeyword.trim().toLowerCase();
    const statusWeight: Record<TriageQueueTask['mainStatus'], number> = {
      running: 0,
      error: 1,
      pending: 2,
      completed: 3,
    };
    const conclusionWeight: Record<TriageConclusion, number> = {
      affected: 0,
      blind_spot: 1,
      unaffected: 2,
    };
    return [...queueTasks]
      .filter((t) => {
        const mQ =
          !q ||
          t.vulnTitle.toLowerCase().includes(q) ||
          t.cveId.toLowerCase().includes(q) ||
          t.component.toLowerCase().includes(q);
        const mMain = queueMainFilter === 'all' || t.mainStatus === queueMainFilter;
        const mConc =
          queueConclusionFilter === 'all' ||
          (t.mainStatus === 'completed' && t.conclusion === queueConclusionFilter);
        const mSrc = queueSourceFilter === 'all' || t.entrySource === queueSourceFilter;
        return mQ && mMain && mConc && mSrc;
      })
      .sort((a, b) => {
        const w = statusWeight[a.mainStatus] - statusWeight[b.mainStatus];
        if (w !== 0) return w;
        if (a.mainStatus === 'completed' && b.mainStatus === 'completed') {
          const cwA = a.conclusion ? conclusionWeight[a.conclusion] : 9;
          const cwB = b.conclusion ? conclusionWeight[b.conclusion] : 9;
          if (cwA !== cwB) return cwA - cwB;
        }
        return a.mainStatus === 'pending'
          ? a.enqueuedAt.localeCompare(b.enqueuedAt)
          : b.enqueuedAt.localeCompare(a.enqueuedAt);
      });
  }, [queueTasks, queueKeyword, queueMainFilter, queueConclusionFilter, queueSourceFilter]);

  const queueCounts = useMemo(() => {
    let pending = 0;
    let running = 0;
    let completed = 0;
    let error = 0;
    let affected = 0;
    let blindSpot = 0;
    let unaffected = 0;
    for (const t of queueTasks) {
      if (t.mainStatus === 'pending') pending++;
      else if (t.mainStatus === 'running') running++;
      else if (t.mainStatus === 'completed') {
        completed++;
        if (t.conclusion === 'affected') affected++;
        else if (t.conclusion === 'blind_spot') blindSpot++;
        else if (t.conclusion === 'unaffected') unaffected++;
      } else if (t.mainStatus === 'error') error++;
    }
    return { pending, running, completed, error, affected, blindSpot, unaffected };
  }, [queueTasks]);

  // Auto-expand any collapsed Kanban column whenever new tasks enter that status
  const prevQueueCountsRef = useRef<Record<TriageMainStatus, number>>({
    pending: queueCounts.pending,
    running: queueCounts.running,
    completed: queueCounts.completed,
    error: queueCounts.error,
  });

  useEffect(() => {
    const prev = prevQueueCountsRef.current;
    const keys: TriageMainStatus[] = ['pending', 'running', 'completed', 'error'];
    const increasedKeys = keys.filter((k) => queueCounts[k] > prev[k]);
    prevQueueCountsRef.current = {
      pending: queueCounts.pending,
      running: queueCounts.running,
      completed: queueCounts.completed,
      error: queueCounts.error,
    };
    if (increasedKeys.length > 0) {
      setCollapsedCols((curr) => {
        if (!increasedKeys.some((k) => curr[k])) return curr;
        const next = { ...curr };
        increasedKeys.forEach((k) => {
          next[k] = false;
        });
        return next;
      });
    }
  }, [queueCounts.pending, queueCounts.running, queueCounts.completed, queueCounts.error]);

  const filteredColCounts = useMemo<Record<TriageMainStatus, number>>(() => {
    const counts: Record<TriageMainStatus, number> = {
      pending: 0,
      running: 0,
      completed: 0,
      error: 0,
    };
    for (const t of filteredQueue) {
      counts[t.mainStatus] += 1;
    }
    return counts;
  }, [filteredQueue]);

  const kanbanStatusKeys: TriageMainStatus[] = ['pending', 'running', 'completed', 'error'];
  const collapsedColCount = kanbanStatusKeys.filter((k) => collapsedCols[k]).length;
  const expandedColCount = 4 - collapsedColCount;
  const expandedEmptyColKeys = kanbanStatusKeys.filter(
    (k) => !collapsedCols[k] && filteredColCounts[k] === 0
  );
  const collapsibleEmptyColKeys =
    expandedEmptyColKeys.length >= expandedColCount
      ? expandedEmptyColKeys.filter((k, idx) =>
          expandedEmptyColKeys.includes('completed') ? k !== 'completed' : idx > 0
        )
      : expandedEmptyColKeys;

  const toggleCollapseCol = useCallback((key: TriageMainStatus) => {
    setCollapsedCols((prev) => {
      if (!prev[key]) {
        const currentExpanded = (
          ['pending', 'running', 'completed', 'error'] as TriageMainStatus[]
        ).filter((k) => !prev[k]).length;
        if (currentExpanded <= 1) return prev;
      }
      return { ...prev, [key]: !prev[key] };
    });
  }, []);

  const handleCollapseEmptyCols = useCallback(() => {
    if (collapsibleEmptyColKeys.length === 0) return;
    setCollapsedCols((prev) => {
      const next = { ...prev };
      collapsibleEmptyColKeys.forEach((k) => {
        next[k] = true;
      });
      return next;
    });
  }, [collapsibleEmptyColKeys]);

  const handleExpandAllCols = useCallback(() => {
    setCollapsedCols({ pending: false, running: false, completed: false, error: false });
  }, []);

  const activeDetailIntel = useMemo(
    () => intelList.find((i) => i.id === detailIntelId) ?? null,
    [intelList, detailIntelId]
  );

  const activeDetailTask = useMemo(
    () => queueTasks.find((t) => t.id === detailTaskId) ?? null,
    [queueTasks, detailTaskId]
  );

  // Deduplication set across live 资产 -> 漏洞列表 + local fallback keys (key = CVE + IP + port)
  const ingestedVulnKeySet = useMemo(() => {
    const keys = new Set<string>(localIngestedKeys);
    resolvedExistingVulns.forEach((v) => {
      if (v.ports.length === 0) {
        keys.add(buildVulnDedupKey(v.cveId, v.assetIp, ''));
      } else {
        v.ports.forEach((p) => {
          keys.add(buildVulnDedupKey(v.cveId, v.assetIp, p));
        });
      }
    });
    return keys;
  }, [resolvedExistingVulns, localIngestedKeys]);

  const isAssetIngested = useCallback(
    (cveId: string, asset: MatchedAssetItem) =>
      ingestedVulnKeySet.has(buildVulnDedupKey(cveId, asset.ip, asset.port)),
    [ingestedVulnKeySet]
  );

  const getTaskIngestStats = useCallback(
    (task: TriageQueueTask) => {
      const dismissed = task.matchedAssets.filter((a) => a.dismissedAsFalsePositive).length;
      const activeAssets = task.matchedAssets.filter((a) => !a.dismissedAsFalsePositive);
      const total = activeAssets.length;
      if (total === 0) return { total: 0, ingested: 0, pending: 0, dismissed };
      const ingested = activeAssets.filter(
        (a) => a.discoverySource === 'blind_spot_scan' || isAssetIngested(task.cveId, a)
      ).length;
      return { total, ingested, pending: total - ingested, dismissed };
    },
    [isAssetIngested]
  );

  const getTaskBlindSpotStats = useCallback((task: TriageQueueTask) => {
    const list = task.blindSpotAssets ?? [];
    const total = list.length || (task.unconfirmedCount ?? 0);
    if (list.length === 0) {
      return {
        total,
        unscanned: total,
        scanning: 0,
        found: 0,
        notDetected: 0,
        allScannedNotDetected: false,
      };
    }
    const unscanned = list.filter((b) => !b.scanStatus || b.scanStatus === 'unscanned').length;
    const scanning = list.filter((b) => b.scanStatus === 'scanning').length;
    const found = list.filter((b) => b.scanStatus === 'vuln_found').length;
    const notDetected = list.filter((b) => b.scanStatus === 'not_detected').length;
    return {
      total,
      unscanned,
      scanning,
      found,
      notDetected,
      allScannedNotDetected: total > 0 && unscanned === 0 && scanning === 0 && notDetected > 0,
    };
  }, []);

  const pendingIngestAssetsTotal = useMemo(() => {
    let count = 0;
    queueTasks.forEach((t) => {
      if (t.mainStatus === 'completed' && t.conclusion === 'affected') {
        count += getTaskIngestStats(t).pending;
      }
    });
    return count;
  }, [queueTasks, getTaskIngestStats]);

  const isAffectedFocused = queueConclusionFilter === 'affected';

  const handleToggleFocusAffected = () => {
    if (isAffectedFocused) {
      setQueueMainFilter('all');
      setQueueConclusionFilter('all');
      setCompletedColFilter('all');
    } else {
      setQueueMainFilter('completed');
      setQueueConclusionFilter('affected');
      setCompletedColFilter('affected');
      setCollapsedCols((prev) => (prev.completed ? { ...prev, completed: false } : prev));
    }
  };

  const handleSwitchQueueViewMode = (mode: 'kanban' | 'table') => {
    if (mode === queueViewMode) return;
    if (mode === 'table' && completedColFilter !== 'all' && queueConclusionFilter === 'all') {
      setQueueMainFilter('completed');
      setQueueConclusionFilter(completedColFilter);
    } else if (mode === 'kanban' && queueConclusionFilter !== 'all') {
      setCompletedColFilter(queueConclusionFilter);
    }
    setQueueViewMode(mode);
  };

  const lastInitTaskIdRef = useRef<string>('');
  const lastInitTaskKeyRef = useRef<string>('');
  useEffect(() => {
    if (!activeDetailTask) {
      lastInitTaskIdRef.current = '';
      lastInitTaskKeyRef.current = '';
      setSelectedIngestAssetIds([]);
      setSelectedBlindSpotIds([]);
      setExpandedBlindSubnets({});
      setBlindSpotSearch('');
      return;
    }

    if (lastInitTaskIdRef.current !== activeDetailTask.id) {
      lastInitTaskIdRef.current = activeDetailTask.id;
      const hasMatched = activeDetailTask.matchedAssets.length > 0;
      const hasBlindSpot = (activeDetailTask.unconfirmedCount ?? 0) > 0;
      setDetailAssetTab(hasMatched ? 'matched' : hasBlindSpot ? 'blind_spot' : 'matched');
      setSelectedBlindSpotIds([]);
      setBlindSpotSearch('');

      const subnets = Array.from(
        new Set((activeDetailTask.blindSpotAssets ?? []).map((b) => b.subnet))
      );
      const initialExpanded: Record<string, boolean> = {};
      if (subnets.length === 1) {
        initialExpanded[subnets[0]] = true;
      }
      setExpandedBlindSubnets(initialExpanded);
    }

    const taskKey = `${activeDetailTask.id}::${activeDetailTask.matchedAssets.length}`;
    if (lastInitTaskKeyRef.current !== taskKey) {
      lastInitTaskKeyRef.current = taskKey;
      const selectableIds = activeDetailTask.matchedAssets
        .filter(
          (a) =>
            !a.dismissedAsFalsePositive &&
            a.discoverySource !== 'blind_spot_scan' &&
            a.pocStatus !== 'scanning' &&
            !isAssetIngested(activeDetailTask.cveId, a) &&
            a.pocStatus !== 'not_detected'
        )
        .map((a) => a.id);
      setSelectedIngestAssetIds(selectableIds);
    } else {
      setSelectedIngestAssetIds((prev) =>
        prev.filter((id) => {
          const item = activeDetailTask.matchedAssets.find((a) => a.id === id);
          if (!item) return false;
          if (item.dismissedAsFalsePositive) return false;
          if (item.discoverySource === 'blind_spot_scan') return false;
          if (item.pocStatus === 'scanning') return false;
          if (isAssetIngested(activeDetailTask.cveId, item) && item.pocStatus === 'confirmed') {
            return false;
          }
          return true;
        })
      );
    }
  }, [activeDetailTask, isAssetIngested]);

  const handleToggleIngestAsset = (assetId: string) => {
    setSelectedIngestAssetIds((prev) =>
      prev.includes(assetId) ? prev.filter((id) => id !== assetId) : [...prev, assetId]
    );
  };

  const handleToggleDismissFalsePositive = (
    taskId: string,
    assetId: string,
    dismiss: boolean
  ) => {
    setQueueTasks((prev) =>
      prev.map((t) =>
        t.id !== taskId
          ? t
          : {
              ...t,
              matchedAssets: t.matchedAssets.map((a) =>
                a.id === assetId
                  ? {
                      ...a,
                      dismissedAsFalsePositive: dismiss,
                      pocNote: dismiss
                        ? '定向 POC 验证返回不存在，已由运营标记排除误报（不计入待入库）'
                        : '定向验证返回：不存在漏洞（可能已打发行版补丁或配置未触发）',
                    }
                  : a
              ),
            }
      )
    );
    if (dismiss) {
      setSelectedIngestAssetIds((prev) => prev.filter((id) => id !== assetId));
      pushToast({
        tone: 'success',
        title: '已标记为排除误报',
        description: '该资产已从「待确认入库」分母中剔除，任务可正常闭环。',
      });
    } else {
      pushToast({
        tone: 'info',
        title: '已恢复该资产至疑似命中列表',
      });
    }
  };

  const handleDismissAllNotDetected = (task: TriageQueueTask) => {
    const targets = task.matchedAssets.filter(
      (a) =>
        a.pocStatus === 'not_detected' &&
        !a.dismissedAsFalsePositive &&
        !isAssetIngested(task.cveId, a)
    );
    if (targets.length === 0) return;
    const targetIds = new Set(targets.map((a) => a.id));
    setQueueTasks((prev) =>
      prev.map((t) =>
        t.id !== task.id
          ? t
          : {
              ...t,
              matchedAssets: t.matchedAssets.map((a) =>
                targetIds.has(a.id)
                  ? {
                      ...a,
                      dismissedAsFalsePositive: true,
                      pocNote: '定向 POC 验证返回不存在，已由运营批量标记排除误报（不计入待入库）',
                    }
                  : a
              ),
            }
      )
    );
    setSelectedIngestAssetIds((prev) => prev.filter((id) => !targetIds.has(id)));
    pushToast({
      tone: 'success',
      title: `已批量排除 ${targets.length} 台误报资产`,
      description: '已从「待确认入库」分母中剔除，外部卡片与统计已同步更新。',
    });
  };

  const handleToggleBlindSpotAsset = (assetId: string) => {
    setSelectedBlindSpotIds((prev) =>
      prev.includes(assetId) ? prev.filter((id) => id !== assetId) : [...prev, assetId]
    );
  };

  const handleToggleBlindSpotSubnet = (subnetSelectableIds: string[], checked: boolean) => {
    const idSet = new Set(subnetSelectableIds);
    setSelectedBlindSpotIds((prev) => {
      const remaining = prev.filter((id) => !idSet.has(id));
      return checked ? [...remaining, ...subnetSelectableIds] : remaining;
    });
  };

  const buildVulnRecordFromAsset = (
    task: TriageQueueTask,
    asset: MatchedAssetItem,
    idx: number,
    mode: 'poc-verified-manual' | 'fingerprint-only' | 'blind-spot-scan-auto',
    pocScanTaskId?: string
  ): VulnerabilityRecord => {
    const intelRef = intelList.find((i) => i.id === task.intelId);
    const nowText = formatNow(false);
    const cvssMap: Record<SeverityLevel, number> = {
      critical: 9.4,
      high: 8.1,
      medium: 6.5,
      low: 3.7,
    };
    const priorityMap: Record<SeverityLevel, PriorityLevel> = {
      critical: 'urgent',
      high: 'high',
      medium: 'track',
      low: 'track',
    };
    const slaMap: Record<SeverityLevel, number> = {
      critical: 24,
      high: 72,
      medium: 168,
      low: 336,
    };

    const isConfirmedPoc = mode === 'poc-verified-manual' || mode === 'blind-spot-scan-auto';
    const isBlindSpotScan = mode === 'blind-spot-scan-auto';
    return {
      id: `vul-intel-${Date.now()}-${idx}-${asset.id}`,
      cveId: task.cveId,
      title: task.vulnTitle,
      severity: task.severity,
      cvss: cvssMap[task.severity],
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      status: isConfirmedPoc ? 'unfixed' : 'pending',
      priority: priorityMap[task.severity],
      assetName: `${asset.service}-node-${asset.id.replace(/[^0-9]/g, '').slice(-2) || '01'}`,
      assetIp: asset.ip,
      os: asset.fingerprint.includes('Ubuntu')
        ? 'Ubuntu 22.04'
        : asset.fingerprint.includes('Debian')
          ? 'Debian 12'
          : asset.fingerprint.includes('Alpine')
            ? 'Alpine Linux'
            : 'Linux Server',
      ports: [String(asset.port)],
      managed: !isBlindSpotScan,
      businessUnit: '待分派业务线',
      exposure: '内网核心',
      owner: '待分派',
      slaRemainingHours: slaMap[task.severity],
      discoveredAt: nowText,
      cwe: isBlindSpotScan
        ? '盲区 POC 扫描检出'
        : isConfirmedPoc
          ? '定向 POC 验证证实'
          : '情报指纹命中',
      affectedPackage: asset.version,
      fixedVersion: intelRef?.remediation
        ? `参考治理方案：${intelRef.component} 安全版本`
        : `${task.component} 最新安全版本`,
      remediationCmd:
        intelRef?.remediation ??
        `# 请根据 ${task.cveId} 官方安全通告升级 ${asset.version} 并复测端口 ${asset.port}`,
      summary: isBlindSpotScan
        ? `来源：漏洞情报盲区补扫 → 漏洞扫描任务（${pocScanTaskId ?? 'SCAN-BS'}）自动入库。对未装 Agent 主机 ${asset.ip}:${asset.port} 执行 ${task.cveId} 精准 POC 扫描并检出真实漏洞。`
        : isConfirmedPoc
          ? `来源：漏洞情报排查 → 轻量定向 POC 验证证实后人工确认入库（任务 ${task.id}）。已对 ${asset.ip}:${asset.port} 执行 ${task.cveId} 定向验证返回存在漏洞，并由运营人员确认入库。`
          : `来源：漏洞情报排查人工确认直接入库（任务 ${task.id}）。命中指纹 ${asset.fingerprint}，${asset.versionCheckNote}。当前未执行 POC 验证，状态置为「待验证」，建议核实补丁或后续复测。`,
      sourceType: 'intel-triage',
      sourceLabel: isBlindSpotScan
        ? '漏洞扫描 · 盲区自动入库'
        : isConfirmedPoc
          ? '情报排查 · POC 验证确认'
          : '漏洞情报排查',
      verificationHint: isBlindSpotScan
        ? `漏洞扫描任务 ${pocScanTaskId ?? ''} 检出并自动入库`
        : isConfirmedPoc
          ? '定向 POC 验证返回存在 · 人工确认入库'
          : '指纹与版本匹配（未跑 POC · 待验证）',
      sourceIntelId: task.intelId,
      sourceTaskId: task.id,
      timeline: [
        {
          id: `tl-${Date.now()}-${idx}`,
          timestamp: nowText,
          actor: isBlindSpotScan ? 'Aegis 漏洞扫描引擎' : '安全运营人员',
          role: isBlindSpotScan
            ? '盲区 POC 扫描自动入库'
            : isConfirmedPoc
              ? '定向 POC 验证后确认入库'
              : '漏洞情报排查',
          action: isBlindSpotScan
            ? `盲区专项 POC 扫描检出（${task.cveId}），由扫描模块自动写入资产漏洞列表`
            : isConfirmedPoc
              ? `定向 POC 验证返回「存在漏洞」，运营人员手动确认入库`
              : '跳过 POC，手动勾选直接加入资产漏洞列表',
          detail: isBlindSpotScan
            ? `未装 Agent 盲区目标 ${asset.ip}:${asset.port} 在扫描任务 ${pocScanTaskId ?? ''} 中命中 ${task.cveId} POC 规则，已自动入库并置为「未修复」（免二次验证）。`
            : isConfirmedPoc
              ? `指定目标 ${asset.ip}:${asset.port} 经轻量 POC 验证返回存在漏洞，已手动确认入库并置为「未修复」。`
              : `命中 ${asset.ip}:${asset.port}（${asset.fingerprint}），${asset.versionCheckNote}。状态置为「待验证」，等待进一步核实与修复。`,
          tone: isConfirmedPoc ? 'danger' : 'warning',
        },
      ],
    };
  };

  const handleTriggerPocVerification = (task: TriageQueueTask) => {
    const candidates = task.matchedAssets.filter(
      (a) =>
        selectedIngestAssetIds.includes(a.id) &&
        a.pocStatus !== 'scanning' &&
        a.discoverySource !== 'blind_spot_scan'
    );
    if (candidates.length === 0) {
      pushToast({
        tone: 'info',
        title: '请先勾选需要执行定向 POC 验证的疑似资产',
      });
      return;
    }

    const targetSummary = candidates.map((a) => `${a.ip}:${a.port}`).join(', ');
    const candidateIds = new Set(candidates.map((c) => c.id));

    setQueueTasks((prev) =>
      prev.map((t) =>
        t.id !== task.id
          ? t
          : {
              ...t,
              matchedAssets: t.matchedAssets.map((a) =>
                candidateIds.has(a.id)
                  ? {
                      ...a,
                      pocStatus: 'scanning',
                      pocNote: `正在调用定向 POC 验证接口探测 ${task.cveId}...`,
                    }
                  : a
              ),
            }
      )
    );
    setSelectedIngestAssetIds((prev) => prev.filter((id) => !candidateIds.has(id)));

    pushToast({
      tone: 'info',
      title: `已发起定向 POC 验证（${candidates.length} 台）`,
      description: `指定目标 ${targetSummary} · 规则 ${task.cveId}。验证接口仅返回存在/不存在结果，不会自动入库。`,
    });

    scheduleTimeout(() => {
      const confirmedAssets: MatchedAssetItem[] = [];
      const notDetectedAssets: MatchedAssetItem[] = [];

      candidates.forEach((asset, idx) => {
        const isConfirmed = candidates.length === 1 || idx < candidates.length - 1;
        if (isConfirmed) confirmedAssets.push(asset);
        else notDetectedAssets.push(asset);
      });

      const confirmedIdSet = new Set(confirmedAssets.map((a) => a.id));
      const notDetectedIdSet = new Set(notDetectedAssets.map((a) => a.id));

      setQueueTasks((prev) =>
        prev.map((t) =>
          t.id !== task.id
            ? t
            : {
                ...t,
                matchedAssets: t.matchedAssets.map((a) => {
                  if (confirmedIdSet.has(a.id)) {
                    return {
                      ...a,
                      pocStatus: 'confirmed',
                      pocNote: `${task.cveId} 定向验证返回：存在漏洞（请手动点击「确认入库」）`,
                    };
                  }
                  if (notDetectedIdSet.has(a.id)) {
                    return {
                      ...a,
                      pocStatus: 'not_detected',
                      pocNote: '定向验证返回：不存在漏洞（可能已打发行版补丁或配置未触发）',
                    };
                  }
                  return a;
                }),
              }
        )
      );

      const readyToIngestIds = confirmedAssets
        .filter((a) => !isAssetIngested(task.cveId, a))
        .map((a) => a.id);
      if (readyToIngestIds.length > 0) {
        setSelectedIngestAssetIds((prev) => Array.from(new Set([...prev, ...readyToIngestIds])));
      }

      if (confirmedAssets.length > 0) {
        pushToast({
          tone: 'success',
          title: `定向 POC 验证完成：存在漏洞 ${confirmedAssets.length} 台，不存在 ${notDetectedAssets.length} 台`,
          description:
            readyToIngestIds.length > 0
              ? `验证接口仅返回结果、不自动入库；已自动勾选 ${readyToIngestIds.length} 台证实主机，请点击「确认入库」写入漏洞列表。`
              : `已证实主机均已在漏洞列表中，无需重复入库。`,
        });
      } else {
        pushToast({
          tone: 'info',
          title: `定向 POC 验证完成：${candidates.length} 台均返回不存在漏洞`,
          description: '已标记为「不存在」，可作为排误报依据；如需人工挂账核查仍可单独勾选后「确认入库」。',
        });
      }
    }, 1300);
  };

  const handleIngestSelectedAssets = (task: TriageQueueTask) => {
    const candidates = task.matchedAssets.filter(
      (a) =>
        selectedIngestAssetIds.includes(a.id) &&
        !isAssetIngested(task.cveId, a) &&
        a.pocStatus !== 'scanning' &&
        a.discoverySource !== 'blind_spot_scan'
    );
    if (candidates.length === 0) {
      pushToast({
        tone: 'info',
        title: '请先勾选尚未入库的资产',
      });
      return;
    }

    const newRecords = candidates.map((asset, idx) =>
      buildVulnRecordFromAsset(
        task,
        asset,
        idx,
        asset.pocStatus === 'confirmed' ? 'poc-verified-manual' : 'fingerprint-only'
      )
    );

    const pocConfirmedCount = candidates.filter((c) => c.pocStatus === 'confirmed').length;
    const result = resolvedOnIngestVulns(newRecords);

    setLocalIngestedKeys((prev) => {
      const next = new Set(prev);
      candidates.forEach((a) => next.add(buildVulnDedupKey(task.cveId, a.ip, a.port)));
      return Array.from(next);
    });
    setSelectedIngestAssetIds((prev) =>
      prev.filter((id) => !candidates.some((c) => c.id === id))
    );

    pushToast({
      tone: 'success',
      title: `已确认写入「资产 → 漏洞列表」（新增 ${result.addedCount} 条）`,
      description:
        pocConfirmedCount > 0
          ? `其中 ${pocConfirmedCount} 台已通过 POC 验证（标为「未修复」），${
              candidates.length - pocConfirmedCount
            } 台仅指纹命中（标为「待验证」）；已按「CVE + IP + 端口」自动去重。`
          : result.skippedCount > 0
            ? `按「CVE + 资产 + 端口」1 台 1 条入库，已自动跳过 ${result.skippedCount} 条重复记录。`
            : `未执行 POC 验证，来源已标为「漏洞情报排查 · 待验证（仅指纹命中）」。`,
    });
  };

  const handleDispatchBlindSpotScan = (task: TriageQueueTask) => {
    const intelRef = intelList.find((i) => i.id === task.intelId);
    if (intelRef && !intelRef.hasPoc) {
      pushToast({
        tone: 'warning',
        title: `${task.cveId} 暂无可用远程 POC`,
        description: '无法对未装 Agent 盲区发起远程 POC 补扫，建议优先补装 Agent 后复核。',
      });
      return;
    }

    const blindList = task.blindSpotAssets ?? [];
    const candidates = blindList.filter(
      (b) =>
        selectedBlindSpotIds.includes(b.id) &&
        b.scanStatus !== 'scanning' &&
        b.scanStatus !== 'vuln_found'
    );
    if (candidates.length === 0) {
      pushToast({
        tone: 'info',
        title: '请先按网段或单机勾选待补扫的盲区主机',
      });
      return;
    }

    const batches: BlindSpotAssetItem[][] = [];
    for (let i = 0; i < candidates.length; i += BLIND_SPOT_BATCH_LIMIT) {
      batches.push(candidates.slice(i, i + BLIND_SPOT_BATCH_LIMIT));
    }

    const nowText = formatNow(false);
    const baseStamp = Date.now().toString().slice(-5);
    const createdBatches: {
      batchRecord: LinkedBlindSpotScanBatch;
      scanTask: ScanTaskRecord;
      items: BlindSpotAssetItem[];
    }[] = [];

    batches.forEach((batchItems, bIdx) => {
      const scanTaskId = `scan-bs-${baseStamp}-${bIdx + 1}`;
      const batchSubnets = Array.from(new Set(batchItems.map((i) => i.subnet)));
      const subnetSummary =
        batchSubnets.length === 1
          ? batchSubnets[0]
          : `${batchSubnets[0]} 等 ${batchSubnets.length} 个网段`;
      const batchLabel =
        batches.length > 1
          ? `第 ${bIdx + 1}/${batches.length} 批（${batchItems.length} 台精准 IP）`
          : `精准 IP 批次（${batchItems.length} 台）`;
      const previewIps =
        batchItems.length <= 4
          ? batchItems.map((i) => i.ip).join(', ')
          : `${batchItems
              .slice(0, 3)
              .map((i) => i.ip)
              .join(', ')} 等 ${batchItems.length} 台精准 IP（仅扫选中盲区，不扩扫整段）`;

      const runningScanTask: ScanTaskRecord = {
        id: scanTaskId,
        tab: 'critical_vuln',
        name: `[盲区POC补扫] ${task.cveId} · ${batchLabel}`,
        target: `${subnetSummary} · ${previewIps}`,
        targetAssets: batchItems.map((i) => i.ip),
        portCount: 1,
        targetPorts: [
          task.component.toLowerCase().includes('ssh')
            ? 22
            : task.component.toLowerCase().includes('nginx')
              ? 443
              : task.component.toLowerCase().includes('grafana')
                ? 3000
                : 8080,
        ],
        scheduleMode: 'manual',
        status: 'running',
        createdAt: nowText,
        subTasks: [
          {
            id: `${scanTaskId}-run-1`,
            name: `[盲区POC补扫] ${task.cveId}(${nowText})`,
            progress: 24,
            status: 'running',
            createdAt: nowText,
            vulnCount: 0,
            vulnBreakdown: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
          },
        ],
      };

      resolvedOnUpsertScanTask(runningScanTask);

      createdBatches.push({
        items: batchItems,
        scanTask: runningScanTask,
        batchRecord: {
          id: scanTaskId,
          batchLabel,
          subnetSummary,
          targetIps: batchItems.map((i) => i.ip),
          status: 'running',
          foundCount: 0,
          notDetectedCount: 0,
          createdAt: nowText,
        },
      });
    });

    const dispatchedIdToScanId = new Map<string, string>();
    createdBatches.forEach(({ items, batchRecord }) => {
      items.forEach((item) => dispatchedIdToScanId.set(item.id, batchRecord.id));
    });

    setQueueTasks((prev) =>
      prev.map((t) =>
        t.id !== task.id
          ? t
          : {
              ...t,
              blindSpotAssets: (t.blindSpotAssets ?? []).map((b) =>
                dispatchedIdToScanId.has(b.id)
                  ? {
                      ...b,
                      scanStatus: 'scanning',
                      scanTaskId: dispatchedIdToScanId.get(b.id),
                      scanNote: `已下发至「漏洞扫描」执行 ${task.cveId} 精准 POC 探测...`,
                    }
                  : b
              ),
              linkedBlindSpotScans: [
                ...createdBatches.map((c) => c.batchRecord),
                ...(t.linkedBlindSpotScans ?? []),
              ],
            }
      )
    );

    setSelectedBlindSpotIds((prev) => prev.filter((id) => !dispatchedIdToScanId.has(id)));

    const totalSubnets = Array.from(new Set(candidates.map((c) => c.subnet))).length;
    pushToast({
      tone: 'info',
      title: `已下发至「漏洞扫描」（${candidates.length} 台精准 IP${
        batches.length > 1 ? ` · 自动拆为 ${batches.length} 批` : ''
      }）`,
      description: `覆盖 ${totalSubnets} 个网段中的未装 Agent 盲区主机，不波及同网段已装 Agent 资产；检出漏洞将自动入库。`,
    });

    const defaultPort = task.component.toLowerCase().includes('ssh')
      ? 22
      : task.component.toLowerCase().includes('nginx')
        ? 443
        : task.component.toLowerCase().includes('grafana')
          ? 3000
          : 8080;
    const defaultService = task.component.toLowerCase().includes('ssh')
      ? 'ssh'
      : task.component.toLowerCase().includes('nginx')
        ? 'https'
        : 'http';

    createdBatches.forEach(({ items, scanTask, batchRecord }, bIdx) => {
      scheduleTimeout(() => {
        const foundCountTarget =
          bIdx === 0 ? (items.length >= 20 ? 2 : 1) : items.length >= 40 ? 1 : 0;
        const foundHosts = items.slice(0, foundCountTarget);
        const notDetectedHosts = items.slice(foundCountTarget);
        const foundIdSet = new Set(foundHosts.map((h) => h.id));
        const notDetectedIdSet = new Set(notDetectedHosts.map((h) => h.id));

        const promotedMatchedAssets: MatchedAssetItem[] = foundHosts.map((h) => ({
          id: `ast-bs-${h.id}`,
          ip: h.ip,
          port: defaultPort,
          service: defaultService,
          version: `${task.component}（盲区 POC 实测命中）`,
          fingerprint: `${task.fingerprint} · 无 Agent 盲区检出`,
          versionCheckNote: `来源：漏洞扫描任务 ${batchRecord.id}（${h.businessUnit} · ${h.subnet}）`,
          discoverySource: 'blind_spot_scan',
          pocStatus: 'confirmed',
          pocScanTaskId: batchRecord.id,
          pocNote: `${task.cveId} 远程 POC 扫描命中，已由扫描模块自动入库（免二次验证）`,
        }));

        if (promotedMatchedAssets.length > 0) {
          const autoIngestRecords = promotedMatchedAssets.map((asset, idx) =>
            buildVulnRecordFromAsset(task, asset, idx, 'blind-spot-scan-auto', batchRecord.id)
          );
          resolvedOnIngestVulns(autoIngestRecords);
          setLocalIngestedKeys((prev) => {
            const next = new Set(prev);
            promotedMatchedAssets.forEach((a) =>
              next.add(buildVulnDedupKey(task.cveId, a.ip, a.port))
            );
            return Array.from(next);
          });
        }

        const doneAt = formatNow(false);
        const breakdown = {
          critical: task.severity === 'critical' ? foundHosts.length : 0,
          high: task.severity === 'high' ? foundHosts.length : 0,
          medium: task.severity === 'medium' ? foundHosts.length : 0,
          low: task.severity === 'low' ? foundHosts.length : 0,
          info: 0,
        };
        resolvedOnUpsertScanTask({
          ...scanTask,
          status: 'completed',
          subTasks: scanTask.subTasks.map((sub, idx) =>
            idx === 0
              ? {
                  ...sub,
                  progress: 100,
                  status: 'completed',
                  createdAt: doneAt,
                  vulnCount: foundHosts.length,
                  vulnBreakdown: breakdown,
                }
              : sub
          ),
        });

        setQueueTasks((prev) =>
          prev.map((t) => {
            if (t.id !== task.id) return t;
            const existingMatchedKeys = new Set(
              t.matchedAssets.map((a) => `${a.ip}:${a.port}`)
            );
            const toAppend = promotedMatchedAssets.filter(
              (a) => !existingMatchedKeys.has(`${a.ip}:${a.port}`)
            );
            const nextMatched = [...t.matchedAssets, ...toAppend];
            const newlyPromotedCount = toAppend.length;
            const nextUnconfirmed =
              typeof t.unconfirmedCount === 'number'
                ? Math.max(0, t.unconfirmedCount - newlyPromotedCount)
                : t.unconfirmedCount;
            const nextExcludedTotal =
              typeof t.excludedTotalCount === 'number'
                ? Math.max(0, t.excludedTotalCount - newlyPromotedCount)
                : t.excludedTotalCount;
            const nextUnaffectedRatio =
              typeof t.unaffectedCount === 'number' &&
              typeof nextExcludedTotal === 'number'
                ? nextExcludedTotal > 0
                  ? `${((t.unaffectedCount / nextExcludedTotal) * 100)
                      .toFixed(1)
                      .replace(/\.0$/, '')}%`
                  : '0%'
                : t.unaffectedRatio;

            const nextConclusion: TriageConclusion | undefined =
              t.mainStatus === 'completed'
                ? nextMatched.length > 0
                  ? 'affected'
                  : t.conclusion
                : t.conclusion;

            const nextSummary =
              newlyPromotedCount > 0 && typeof nextUnconfirmed === 'number'
                ? `命中受影响资产 ${nextMatched.length} 台（含盲区补扫自动入库 ${newlyPromotedCount} 台）；未命中 ${
                    nextExcludedTotal ?? 0
                  } 台中 ${t.unaffectedCount ?? 0} 台（${
                    nextUnaffectedRatio ?? '—'
                  }）确认不受影响，剩余 ${nextUnconfirmed} 台未装 Agent 无法确认。`
                : t.summary;

            return {
              ...t,
              conclusion: nextConclusion,
              matchedAssets: nextMatched,
              unconfirmedCount: nextUnconfirmed,
              excludedTotalCount: nextExcludedTotal,
              unaffectedRatio: nextUnaffectedRatio,
              summary: nextSummary,
              blindSpotAssets: (t.blindSpotAssets ?? []).map((b) => {
                if (foundIdSet.has(b.id)) {
                  return {
                    ...b,
                    scanStatus: 'vuln_found',
                    scanTaskId: batchRecord.id,
                    scanNote: `POC 扫描检出漏洞（${b.ip}:${defaultPort}），已自动入库并同步至「疑似命中资产」`,
                  };
                }
                if (notDetectedIdSet.has(b.id)) {
                  return {
                    ...b,
                    scanStatus: 'not_detected',
                    scanTaskId: batchRecord.id,
                    scanNote: '远程 POC 未检出（无 Agent 覆盖，不计入已装 Agent 安全占比，仍建议补装 Agent）',
                  };
                }
                return b;
              }),
              linkedBlindSpotScans: (t.linkedBlindSpotScans ?? []).map((lb) =>
                lb.id === batchRecord.id
                  ? {
                      ...lb,
                      status: 'completed',
                      foundCount: foundHosts.length,
                      notDetectedCount: notDetectedHosts.length,
                    }
                  : lb
              ),
            };
          })
        );

        if (foundHosts.length > 0 || bIdx === createdBatches.length - 1) {
          pushToast({
            tone: foundHosts.length > 0 ? 'success' : 'info',
            title:
              foundHosts.length > 0
                ? `盲区扫描检出 ${foundHosts.length} 台受影响主机（已自动入库）`
                : `盲区扫描批次完成：${items.length} 台远程 POC 未检出`,
            description:
              foundHosts.length > 0
                ? `扫描任务 ${batchRecord.id} 已将 ${foundHosts.map((h) => h.ip).join('、')} 自动写入「资产 → 漏洞列表」并回显至「疑似命中资产」，无需二次验证。`
                : `远程未检出不代表已装 Agent 确认安全，已标注「远程 POC 未检出（仍建议补装 Agent）」。`,
          });
        }
      }, 1700 + bIdx * 550);
    });
  };

  const latestSyncLog = syncLogs[0];

  const handleSubmitConditionTriage = () => {
    if (condMatchedIntel.length === 0) return;
    setCondModalOpen(false);
    executeFingerprintVerification(condMatchedIntel, '条件发起', true);
  };

  const handleSubmitFeedback = () => {
    if (!feedbackTarget) return;
    if (!feedbackComment.trim()) {
      pushToast({ tone: 'warning', title: '请填写具体反馈说明' });
      return;
    }
    const labelMap = {
      'false-positive': '误报 / 不受影响',
      'severity-adjust': '等级评估修正',
      'version-fix': '影响版本补充',
      mitigated: '已存在边界缓解',
    };
    const entry = {
      id: `fb-${Date.now()}`,
      type: feedbackType,
      typeLabel: labelMap[feedbackType],
      comment: feedbackComment.trim(),
      operator: '周明轩',
      createdAt: formatNow(false),
      reportedUpstream: feedbackUpstream,
    };
    setIntelList((prev) =>
      prev.map((i) =>
        i.id === feedbackTarget.id ? { ...i, feedbackHistory: [entry, ...i.feedbackHistory] } : i
      )
    );
    setFeedbackTarget(null);
    pushToast({
      tone: 'success',
      title: `已提交 ${feedbackTarget.cveId} 情报反馈`,
      description: feedbackUpstream
        ? '已记录并同步上报至云端漏洞情报平台复核。'
        : '已保存在本地情报备注记录中。',
    });
  };

  const handleDownloadVueBundle = async () => {
    try {
      const res = await fetch('/downloads/vue-vuln-intel.zip');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'vue-vuln-intel.zip';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      pushToast({
        tone: 'success',
        title: 'Vue 3 完整代码包已开始下载',
        description: '文件：vue-vuln-intel.zip（含 37 个组件、样式令牌与 README 接入说明）。',
      });
    } catch {
      pushToast({
        tone: 'danger',
        title: '下载失败，请稍后重试',
        description: '未能获取到 /downloads/vue-vuln-intel.zip 压缩包。',
      });
    }
  };

  const handleBatchEnqueue = () => {
    const picked = intelList.filter((i) => selectedIntelIds.includes(i.id));
    if (picked.length === 0) return;
    setSelectedIntelIds([]);
    executeFingerprintVerification(picked, '批量发起', true);
  };

  const layoutModeSwitcher = (
    <div
      role="tablist"
      aria-label="切换漏洞情报页面布局版本"
      className="inline-flex items-center p-0.5 rounded-[10px] bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08] shrink-0"
    >
      {(
        [
          { id: 'legacy' as const, label: '旧版本' },
          { id: 'split' as const, label: '新版样式' },
        ] as const
      ).map((item) => {
        const active = vulnIntelLayoutMode === item.id;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => setVulnIntelLayoutMode(item.id)}
            className={`h-7 px-2.5 rounded-[8px] text-[12px] transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
              active
                ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );

  const headerActionButtons = (
    <div className="flex flex-wrap items-center gap-2">
      {layoutModeSwitcher}

      <button
        type="button"
        onClick={openSyncDrawer}
        title="点击查看同步设置、增量游标、定时周期与同步日志"
        className="h-8 px-2.5 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] hover:border-[var(--c-border-strong)] inline-flex items-center gap-2 text-[12px] text-[var(--c-text-secondary)] transition-colors cursor-pointer"
      >
        <span
          className={`w-2 h-2 rounded-full shrink-0 ${
            syncRunning
              ? 'bg-[var(--c-primary)] animate-pulse'
              : consecutiveFailures > 5
                ? 'bg-[var(--c-danger)]'
                : latestSyncLog?.status === 'failed'
                  ? 'bg-[var(--c-danger)]'
                  : latestSyncLog?.status === 'partial'
                    ? 'bg-[var(--c-warn)]'
                    : 'bg-[var(--c-success)]'
          }`}
        />
        <span className="whitespace-nowrap">
          {syncRunning
            ? '云端同步中...'
            : consecutiveFailures > 5
              ? `连续失败 ${consecutiveFailures} 次`
              : `最近同步 ${lastSuccessSyncAt.slice(5, 16)}`}
        </span>
        <Settings2 className="w-3.5 h-3.5 text-[var(--c-text-muted)] shrink-0" />
      </button>

      <AegisButton
        variant="outline"
        size="sm"
        loading={syncRunning}
        leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
        onClick={() => handleManualSync('normal')}
      >
        立即同步
      </AegisButton>

      <AegisButton
        variant="outline"
        size="sm"
        leftIcon={<FileText className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />}
        onClick={openSpecDrawer}
      >
        二期需求与口径
      </AegisButton>
    </div>
  );

  const workspaceCard = (
    <div
      className={
        isRefined
          ? 'flex-1 min-h-0 flex flex-col overflow-hidden rounded-2xl bg-white/88 dark:bg-[#172136]/82 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.09] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_12px_32px_-16px_rgba(15,23,42,0.10)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),0_14px_36px_-18px_rgba(0,0,0,0.68)] p-4 gap-3'
          : 'flex-1 min-h-0 flex flex-col overflow-hidden rounded-2xl bg-white/92 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-4 shadow-sm gap-3'
      }
    >
      {/* ==================== 1. Unified Tabs + Compact Sync & Spec Utility Bar ==================== */}
      {isRefined ? (
        <div className="shrink-0 flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 dark:border-white/[0.08]">
          <HostAegisTabs
            variant="underline"
            className="border-b-0"
            value={activeTab}
            onChange={(id) => setActiveTab(id as WorkspaceTabId)}
            ariaLabel="漏洞情报工作区标签"
            items={[
              {
                id: 'intel-db',
                label: '漏洞情报库',
              },
              {
                id: 'triage-queue',
                label: '待处置漏洞',
                count: pendingVerifyVulns.filter(
                  (v) => v.status === '待验证' || v.status === '验证中'
                ).length,
              },
            ]}
          />

          {!pageTitle && (
            <div className="flex flex-wrap items-center gap-2 pb-2">
              <button
                type="button"
                onClick={openSyncDrawer}
                title="点击查看增量游标、定时同步周期与同步日志"
                className="h-8 px-3 rounded-xl border border-slate-200/90 dark:border-white/12 bg-white/85 dark:bg-white/[0.05] hover:border-violet-400/60 hover:bg-white dark:hover:bg-white/[0.09] backdrop-blur-xl inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 transition-colors cursor-pointer"
              >
                <span
                  className={`w-2 h-2 rounded-full shrink-0 ${
                    syncRunning
                      ? 'bg-[var(--c-primary)] animate-pulse'
                      : consecutiveFailures > 5
                        ? 'bg-[var(--c-danger)]'
                        : latestSyncLog?.status === 'failed'
                          ? 'bg-[var(--c-danger)]'
                          : latestSyncLog?.status === 'partial'
                            ? 'bg-[var(--c-warn)]'
                            : 'bg-[var(--c-success)]'
                  }`}
                />
                <span className="whitespace-nowrap font-mono tabular-nums">
                  {syncRunning
                    ? '云端同步中...'
                    : consecutiveFailures > 5
                      ? `连续失败 ${consecutiveFailures} 次`
                      : `最近同步 ${lastSuccessSyncAt.slice(5, 16)}`}
                </span>
                <Settings2 className="w-3.5 h-3.5 text-slate-400 dark:text-slate-400 shrink-0" />
              </button>

              <HostAegisButton
                variant="default"
                loading={syncRunning}
                leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={() => handleManualSync('normal')}
              >
                立即同步
              </HostAegisButton>
            </div>
          )}
        </div>
      ) : (
        <div className="shrink-0">
        <AegisTabs
          activeTab={activeTab}
          onChange={(id) => setActiveTab(id as WorkspaceTabId)}
          tabs={[
            {
              id: 'intel-db',
              label: '漏洞情报库',
            },
            {
              id: 'triage-queue',
              label: '待处置漏洞',
              count: pendingVerifyVulns.filter(
                (v) => v.status === '待验证' || v.status === '验证中'
              ).length,
            },
          ]}
          rightSlot={!pageTitle ? <div className="pb-1.5">{headerActionButtons}</div> : undefined}
        />
        </div>
      )}

      {/* Threshold Failure Alert Banner (PRD 1.1.4: 连续失败超过 5 次触发告警) */}
      {consecutiveFailures > 5 && (
        <div
          role="alert"
          className="shrink-0 px-4 py-2.5 rounded-[12px] border border-[var(--c-danger)]/35 bg-[var(--c-danger-bg)] flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5 text-[12.5px] text-[var(--c-danger)]">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              <strong>同步阈值告警：</strong>
              云端漏洞情报已连续失败 {consecutiveFailures} 次（超过 5 次阈值），同步游标已停留在{' '}
              <code className="font-mono text-[11.5px]">{syncCursor}</code>
              ，请排查连通性或改用离线包导入。
            </span>
          </div>
          <AegisButton variant="danger" size="xs" onClick={openSyncDrawer}>
            查看日志与处理
          </AegisButton>
        </div>
      )}

      {/* ==================== TAB CONTENT VIEWPORT (Inner Scroll Only) ==================== */}
      <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
      {/* ==================== TAB 1: 漏洞情报库 ==================== */}
      {activeTab === 'intel-db' && (
        <IntelLibraryTab
          edition={edition}
          intelList={intelList}
          filteredIntel={filteredIntel}
          pagedIntel={pagedIntel}
          intelViewMode={intelViewMode}
          setIntelViewMode={setIntelViewMode}
          intelKeyword={intelKeyword}
          setIntelKeyword={setIntelKeyword}
          intelSeverity={intelSeverity}
          setIntelSeverity={setIntelSeverity}
          intelLifecycleFilter={intelLifecycleFilter}
          setIntelLifecycleFilter={setIntelLifecycleFilter}
          selectedIntelIds={selectedIntelIds}
          setSelectedIntelIds={setSelectedIntelIds}
          intelPage={intelPage}
          setIntelPage={setIntelPage}
          intelPageSize={intelPageSize}
          setIntelPageSize={setIntelPageSize}
          onBatchEnqueue={handleBatchEnqueue}
          onOpenConditionModal={openConditionModal}
          onOpenIntelDetail={openIntelDetail}
          onOpenFeedbackModal={openFeedbackModal}
          onTriggerSingleFromIntel={handleTriggerSingleFromIntel}
          verifyingIntelIds={verifyingIntelIds}
        />
      )}

      {/* ==================== TAB 2: 待处置漏洞 ==================== */}
      {activeTab === 'triage-queue' && <PendingVerifyVulnsTab />}
      </div>
    </div>
  );

  const sharedOverlays = (
    <>
      {/* ==================== DRAWER 1: 云端同步设置与日志 ==================== */}
      <SyncSettingsDrawer
        edition={edition}
        open={syncDrawerOpen}
        onClose={() => setSyncDrawerOpen(false)}
        syncRunning={syncRunning}
        syncCursor={syncCursor}
        lastSuccessSyncAt={lastSuccessSyncAt}
        consecutiveFailures={consecutiveFailures}
        scheduleEnabled={scheduleEnabled}
        setScheduleEnabled={setScheduleEnabled}
        schedulePreset={schedulePreset}
        setSchedulePreset={setSchedulePreset}
        customHours={customHours}
        setCustomHours={setCustomHours}
        offlineFiles={offlineFiles}
        setOfflineFiles={setOfflineFiles}
        offlineImporting={offlineImporting}
        syncLogs={syncLogs}
        onManualSync={handleManualSync}
        onSaveSchedule={handleSaveSchedule}
        onImportOffline={handleImportOffline}
      />

      {/* ==================== DRAWER 2: 漏洞情报详情 ==================== */}
      <IntelDetailDrawer
        edition={edition}
        intel={activeDetailIntel}
        isVerifying={activeDetailIntel ? verifyingIntelIds.includes(activeDetailIntel.id) : false}
        onClose={() => setDetailIntelId(null)}
        onOpenFeedbackModal={openFeedbackModal}
        onTriggerSingleFromIntel={handleTriggerSingleFromIntel}
      />

      {/* ==================== DRAWER 3: 排查任务详情 ==================== */}
      <TaskDetailDrawer
        edition={edition}
        task={activeDetailTask}
        intelList={intelList}
        runningTask={runningTask}
        detailAssetTab={detailAssetTab}
        setDetailAssetTab={setDetailAssetTab}
        selectedIngestAssetIds={selectedIngestAssetIds}
        setSelectedIngestAssetIds={setSelectedIngestAssetIds}
        selectedBlindSpotIds={selectedBlindSpotIds}
        setSelectedBlindSpotIds={setSelectedBlindSpotIds}
        expandedBlindSubnets={expandedBlindSubnets}
        setExpandedBlindSubnets={setExpandedBlindSubnets}
        blindSpotSearch={blindSpotSearch}
        setBlindSpotSearch={setBlindSpotSearch}
        isAssetIngested={isAssetIngested}
        getTaskIngestStats={getTaskIngestStats}
        onClose={closeTaskDetailDrawer}
        onExecuteSingleTask={executeSingleTask}
        onAbortRunningTask={handleAbortRunningTask}
        onRetryTask={(task) => handleRetryTask(task)}
        onToggleIngestAsset={handleToggleIngestAsset}
        onToggleDismissFalsePositive={handleToggleDismissFalsePositive}
        onDismissAllNotDetected={handleDismissAllNotDetected}
        onTriggerPocVerification={handleTriggerPocVerification}
        onIngestSelectedAssets={handleIngestSelectedAssets}
        onToggleBlindSpotAsset={handleToggleBlindSpotAsset}
        onToggleBlindSpotSubnet={handleToggleBlindSpotSubnet}
        onDispatchBlindSpotScan={handleDispatchBlindSpotScan}
        onOpenIntelDetail={openIntelDetail}
        onNavigateToVulnList={onNavigateToVulnList}
        onNavigateToScanTasks={onNavigateToScanTasks}
      />

      {/* ==================== DRAWER 4: 二期需求文档与前后端统一口径手册 ==================== */}
      <SpecManualDrawer open={specDrawerOpen} onClose={() => setSpecDrawerOpen(false)} />

      {/* ==================== MODALS: 条件排查 / 反馈 / 重新排查二次确认 ==================== */}
      <VulnIntelModals
        condModalOpen={condModalOpen}
        onCloseCondModal={() => setCondModalOpen(false)}
        condKeyword={condKeyword}
        setCondKeyword={setCondKeyword}
        condComponent={condComponent}
        setCondComponent={setCondComponent}
        condFingerprint={condFingerprint}
        setCondFingerprint={setCondFingerprint}
        condTriggerNowIfOff={condTriggerNowIfOff}
        setCondTriggerNowIfOff={setCondTriggerNowIfOff}
        componentOptions={componentOptions}
        condMatchedIntel={condMatchedIntel}
        autoTriageEnabled={autoTriageEnabled}
        onSubmitConditionTriage={handleSubmitConditionTriage}
        feedbackTarget={feedbackTarget}
        onCloseFeedbackModal={() => setFeedbackTarget(null)}
        feedbackType={feedbackType}
        setFeedbackType={setFeedbackType}
        feedbackComment={feedbackComment}
        setFeedbackComment={setFeedbackComment}
        feedbackUpstream={feedbackUpstream}
        setFeedbackUpstream={setFeedbackUpstream}
        onSubmitFeedback={handleSubmitFeedback}
        rerunConfirmTask={rerunConfirmTask}
        onCloseRerunConfirm={() => setRerunConfirmTask(null)}
        onConfirmRerun={(task) => {
          setRerunConfirmTask(null);
          handleRetryTask(task, true);
        }}
      />
    </>
  );

  const splitWorkspaceContent = (
    <div className="space-y-3.5">
      {consecutiveFailures > 5 && (
        <div
          role="alert"
          className="px-4 py-2.5 rounded-2xl border border-[var(--c-danger)]/35 bg-[var(--c-danger-bg)] flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2.5 text-[12.5px] text-[var(--c-danger)]">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              <strong>同步阈值告警：</strong>
              云端漏洞情报已连续失败 {consecutiveFailures} 次（超过 5 次阈值），同步游标已停留在{' '}
              <code className="font-mono text-[11.5px]">{syncCursor}</code>
              ，请排查连通性或改用离线包导入。
            </span>
          </div>
          <AegisButton variant="danger" size="xs" onClick={openSyncDrawer}>
            查看日志与处理
          </AegisButton>
        </div>
      )}

      <VulnIntelSplitWorkspace
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        intelList={intelList}
        filteredIntel={filteredIntel}
        intelViewMode={intelViewMode}
        setIntelViewMode={setIntelViewMode}
        intelKeyword={intelKeyword}
        setIntelKeyword={setIntelKeyword}
        intelSeverity={intelSeverity}
        setIntelSeverity={setIntelSeverity}
        intelLifecycleFilter={intelLifecycleFilter}
        setIntelLifecycleFilter={setIntelLifecycleFilter}
        selectedIntelIds={selectedIntelIds}
        setSelectedIntelIds={setSelectedIntelIds}
        intelPage={intelPage}
        setIntelPage={setIntelPage}
        intelPageSize={intelPageSize}
        setIntelPageSize={setIntelPageSize}
        queueTasks={queueTasks}
        filteredQueue={filteredQueue}
        orderedPendingIds={orderedPendingIds}
        queueCounts={queueCounts}
        pendingIngestAssetsTotal={pendingIngestAssetsTotal}
        isAffectedFocused={isAffectedFocused}
        onToggleFocusAffected={handleToggleFocusAffected}
        autoTriageEnabled={autoTriageEnabled}
        onToggleAutoTriage={() => {
          const next = !autoTriageEnabled;
          setAutoTriageEnabled(next);
          pushToast({
            tone: next ? 'success' : 'info',
            title: next ? '已开启新情报自动排查' : '已关闭新情报自动排查',
            description: next
              ? '后续授权后同步的新情报及当前队列待排查项将按入队时间依次执行两步比对。'
              : '后续新同步情报仍会入队，但不会自动发起 agent 比对，可手动触发排查。',
          });
        }}
        runningTask={runningTask}
        onManualTriggerQueue={() => setManualRunActive(true)}
        queueKeyword={queueKeyword}
        setQueueKeyword={setQueueKeyword}
        queueMainFilter={queueMainFilter}
        setQueueMainFilter={setQueueMainFilter}
        queueConclusionFilter={queueConclusionFilter}
        setQueueConclusionFilter={setQueueConclusionFilter}
        queueSourceFilter={queueSourceFilter}
        setQueueSourceFilter={setQueueSourceFilter}
        completedColFilter={completedColFilter}
        setCompletedColFilter={setCompletedColFilter}
        queueViewMode={queueViewMode}
        onSwitchQueueViewMode={handleSwitchQueueViewMode}
        collapsibleEmptyColKeys={collapsibleEmptyColKeys}
        collapsedColCount={collapsedColCount}
        expandedColCount={expandedColCount}
        collapsedCols={collapsedCols}
        onCollapseEmptyCols={handleCollapseEmptyCols}
        onExpandAllCols={handleExpandAllCols}
        onToggleCollapseCol={toggleCollapseCol}
        onResetConclusionFocus={() => {
          setQueueMainFilter('all');
          setQueueConclusionFilter('all');
          setCompletedColFilter('all');
        }}
        getTaskIngestStats={getTaskIngestStats}
        getTaskBlindSpotStats={getTaskBlindSpotStats}
        onBatchEnqueue={handleBatchEnqueue}
        onOpenConditionModal={openConditionModal}
        onOpenIntelDetail={openIntelDetail}
        onOpenFeedbackModal={openFeedbackModal}
        onTriggerSingleFromIntel={handleTriggerSingleFromIntel}
        verifyingIntelIds={verifyingIntelIds}
        onExecuteSingleTask={executeSingleTask}
        onAbortRunningTask={handleAbortRunningTask}
        onRetryTask={(task) => handleRetryTask(task)}
        onOpenTaskDetail={openTaskDetail}
      />
    </div>
  );

  if (vulnIntelLayoutMode === 'split') {
    return (
      <div className="space-y-4">
        {pageTitle ? (
          <PageHeader
            title={pageTitle}
            subtitle={pageSubtitle ?? ''}
            actions={headerActionButtons}
          />
        ) : (
          <div className="flex justify-end">{headerActionButtons}</div>
        )}
        {splitWorkspaceContent}
        {sharedOverlays}
      </div>
    );
  }

  if (pageTitle) {
    return (
      <div className="flex-1 min-h-0 flex flex-col gap-4 overflow-hidden">
        <div className="shrink-0">
          <PageHeader
            title={pageTitle}
            subtitle={pageSubtitle ?? ''}
            actions={headerActionButtons}
          />
        </div>
        {workspaceCard}
        {sharedOverlays}
      </div>
    );
  }

  return (
    <>
      {workspaceCard}
      {sharedOverlays}
    </>
  );
}
