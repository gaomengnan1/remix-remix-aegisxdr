import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import { AegisToastItem, AegisToastTone, AegisToastViewport } from '../components/ui';
import {
  ConvergedPortRecord,
  CustomPolicyRule,
  DetectionRuleRecord,
  ExploitAlertRecord,
  formatNowTimestamp,
  getSourceHostAgentMeta,
  HistoryRetentionDays,
  INITIAL_BANNED_IPS,
  INITIAL_BANNED_SUBNETS,
  INITIAL_CUSTOM_POLICY_RULES,
  INITIAL_DETECTION_RULES,
  INITIAL_EXPLOIT_ALERTS,
  INITIAL_LIVE_RISK_EVENTS,
  INITIAL_NDR_ENGINE_CONFIG,
  INITIAL_RESPONSE_EXECUTIONS,
  INITIAL_RULE_AUDITS,
  INITIAL_SCAN_HISTORY,
  INITIAL_SCAN_REALTIME_LOGS,
  INITIAL_VENDOR_FEEDBACK,
  INITIAL_WHITELIST,
  isIpInSlash24,
  LiveRiskEvent,
  NdrEngineConfig,
  ResponseExecutionRecord,
  ResponseMethod,
  RuleAction,
  RuleAuditRecord,
  ScanHistoryRecord,
  ScanRealtimeLog,
  VendorFeedbackRecord,
  WhitelistEntry,
} from '../data/threatModuleData';
import { SecondaryMenuId } from '../types/navigation';
import { useOptionalAuditLog } from './AuditLogContext';

export interface LiveRiskNotification extends LiveRiskEvent {
  read: boolean;
}

export interface ExploitDrilldownFilter {
  kind: 'keyword' | 'srcIp' | 'dstIp';
  value: string;
  label: string;
}

export interface ScanDrilldownFilter {
  value: string;
  label: string;
  preferredAgg?: 'src_ip' | 'dst_subnet' | 'single';
}

export type ScanDispositionStatus =
  | 'pending'
  | 'banned'
  | 'whitelisted'
  | 'ignored';

export interface DuplicateResponseCheck {
  state: 'clear' | 'active_exists' | 'retryable_issue';
  existing?: ResponseExecutionRecord;
}

export interface HawkSystemStatus {
  serviceOnline: boolean;
  licenseValid: boolean;
  licenseId: string;
  licenseExpire: string;
}

interface ThreatEngineContextValue {
  // Navigation return hint when jumping to NDR config from Threat views
  returnToThreatSub: SecondaryMenuId | null;
  setReturnToThreatSub: (sub: SecondaryMenuId | null) => void;
  pendingGeneralTab: string | null;
  setPendingGeneralTab: (tab: string | null) => void;
  hawkStatus: HawkSystemStatus;
  updateHawkStatus: (patch: Partial<HawkSystemStatus>) => void;

  // WS real-time risk notifications & cross-page jump drilldown
  liveNotifications: LiveRiskNotification[];
  unreadLiveCount: number;
  markLiveNotificationRead: (id: string) => void;
  markAllLiveNotificationsRead: () => void;
  pendingExploitDrilldown: ExploitDrilldownFilter | null;
  setPendingExploitDrilldown: (filter: ExploitDrilldownFilter | null) => void;
  pendingScanDrilldown: ScanDrilldownFilter | null;
  setPendingScanDrilldown: (filter: ScanDrilldownFilter | null) => void;

  // Toast helper
  pushToast: (tone: AegisToastTone, title: string, description?: string) => void;

  // Shared NDR Engine Config (1.7.4 & 1.8 bypass status)
  engineConfig: NdrEngineConfig;
  updateEngineConfig: (next: NdrEngineConfig) => void;
  setHistoryRetentionDays: (days: HistoryRetentionDays) => void;
  setTrafficCacheDays: (days: 30 | 60 | 90) => void;

  // 1.7 Scan Defense state
  scanLogs: ScanRealtimeLog[];
  scanHistory: ScanHistoryRecord[];
  whitelist: WhitelistEntry[];
  bannedIps: string[];
  bannedSubnets: string[];
  getIpScanStatus: (srcIp: string, dstSubnet?: string) => ScanDispositionStatus;
  getSubnetWhitelistConflicts: (cidr24: string) => WhitelistEntry[];
  addWhitelistIp: (ip: string, note: string, source: '监控加白' | '手动录入') => boolean;
  removeWhitelistIp: (id: string) => void;
  banSourceIp: (ip: string) => void;
  banSubnet: (cidr24: string) => { ok: boolean; conflicts: WhitelistEntry[] };
  ignoreScanLog: (logId: string) => void;
  ignoreScanBySrcIp: (srcIp: string, ruleName?: string) => void;

  // 1.8 Exploit Alerts & Response Executions
  exploitAlerts: ExploitAlertRecord[];
  responseExecutions: ResponseExecutionRecord[];
  convergedPorts: ConvergedPortRecord[];
  convergeAgentPorts: (params: {
    targets: Array<{ ip: string; port: number; host?: string; dstSummary?: string }>;
    sourceKind: 'exploit' | 'scan';
    srcIp: string;
    linkedAlertId?: string;
  }) => void;
  revokeConvergedPort: (id: string) => void;
  ignoreExploitAlerts: (ids: string[]) => void;
  checkDuplicateResponse: (
    method: ResponseMethod,
    targetIp: string
  ) => DuplicateResponseCheck;
  executeResponseAction: (params: {
    alert: ExploitAlertRecord;
    method: ResponseMethod;
  }) => ResponseExecutionRecord;

  // 1.8 Detection Rules, Custom Rules, Vendor Feedback & Audits
  rules: DetectionRuleRecord[];
  customRules: CustomPolicyRule[];
  pendingRuleLibraryTab: 'rules' | 'custom' | 'feedback' | null;
  setPendingRuleLibraryTab: (tab: 'rules' | 'custom' | 'feedback' | null) => void;
  addCustomRule: (
    rule: Omit<CustomPolicyRule, 'id' | 'createdAt' | 'updatedAt'>
  ) => CustomPolicyRule;
  updateCustomRule: (
    id: string,
    patch: Omit<CustomPolicyRule, 'id' | 'createdAt' | 'updatedAt' | 'source'>
  ) => void;
  deleteCustomRule: (id: string) => void;
  vendorFeedbacks: VendorFeedbackRecord[];
  ruleAudits: RuleAuditRecord[];
  verifyRules: (ruleIds: string[]) => void;
  updateDetectionRule: (
    id: string,
    patch: Pick<
      DetectionRuleRecord,
      'srcIp' | 'dstIp' | 'dstPort' | 'action' | 'status' | 'ruleContent'
    >
  ) => void;
  batchUpdateRuleAction: (ruleIds: string[], newAction: RuleAction) => void;
  toggleRuleStatus: (ruleId: string, reason?: string) => void;
  submitVendorFeedback: (params: {
    type: 'missing_rule' | 'false_positive';
    vulnName: string;
    cve: string;
    ruleId?: string;
    ruleName?: string;
    alertId?: string;
    scope: string;
    description: string;
  }) => void;
  importSupplementedRule: (feedbackId: string, action: RuleAction) => void;
}

const ThreatEngineContext = createContext<ThreatEngineContextValue | null>(null);

export function ThreatEngineProvider({ children }: { children: React.ReactNode }) {
  const auditLog = useOptionalAuditLog();
  const [returnToThreatSub, setReturnToThreatSub] = useState<SecondaryMenuId | null>(null);
  const [pendingGeneralTab, setPendingGeneralTab] = useState<string | null>(null);
  const [hawkStatus, setHawkStatus] = useState<HawkSystemStatus>({
    serviceOnline: true,
    licenseValid: true,
    licenseId: 'cf9181f2-5fe6-43e1-a490-939288ba4bbb',
    licenseExpire: '2026-12-22 02:11:19',
  });
  const updateHawkStatus = useCallback((patch: Partial<HawkSystemStatus>) => {
    setHawkStatus((prev) => ({ ...prev, ...patch }));
  }, []);
  const [liveNotifications, setLiveNotifications] = useState<LiveRiskNotification[]>(() =>
    INITIAL_LIVE_RISK_EVENTS.map((evt, idx) => ({ ...evt, read: idx >= 4 }))
  );
  const [pendingExploitDrilldown, setPendingExploitDrilldown] =
    useState<ExploitDrilldownFilter | null>(null);
  const [pendingScanDrilldown, setPendingScanDrilldown] =
    useState<ScanDrilldownFilter | null>(null);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const [engineConfig, setEngineConfig] = useState<NdrEngineConfig>(INITIAL_NDR_ENGINE_CONFIG);
  const [scanLogs, setScanLogs] = useState<ScanRealtimeLog[]>(INITIAL_SCAN_REALTIME_LOGS);
  const [scanHistory, setScanHistory] = useState<ScanHistoryRecord[]>(INITIAL_SCAN_HISTORY);
  const [whitelist, setWhitelist] = useState<WhitelistEntry[]>(INITIAL_WHITELIST);
  const [bannedIps, setBannedIps] = useState<string[]>(INITIAL_BANNED_IPS);
  const [bannedSubnets, setBannedSubnets] = useState<string[]>(INITIAL_BANNED_SUBNETS);

  const [exploitAlerts, setExploitAlerts] = useState<ExploitAlertRecord[]>(INITIAL_EXPLOIT_ALERTS);
  const [responseExecutions, setResponseExecutions] = useState<ResponseExecutionRecord[]>(
    INITIAL_RESPONSE_EXECUTIONS
  );
  const [convergedPorts, setConvergedPorts] = useState<ConvergedPortRecord[]>([]);
  const [rules, setRules] = useState<DetectionRuleRecord[]>(INITIAL_DETECTION_RULES);
  const [customRules, setCustomRules] = useState<CustomPolicyRule[]>(INITIAL_CUSTOM_POLICY_RULES);
  const [pendingRuleLibraryTab, setPendingRuleLibraryTab] = useState<
    'rules' | 'custom' | 'feedback' | null
  >(null);
  const [vendorFeedbacks, setVendorFeedbacks] =
    useState<VendorFeedbackRecord[]>(INITIAL_VENDOR_FEEDBACK);
  const [ruleAudits, setRuleAudits] = useState<RuleAuditRecord[]>(INITIAL_RULE_AUDITS);

  const unreadLiveCount = useMemo(
    () => liveNotifications.filter((n) => !n.read).length,
    [liveNotifications]
  );

  const markLiveNotificationRead = useCallback((id: string) => {
    setLiveNotifications((prev) =>
      prev.map((n) => (n.id === id ? { ...n, read: true } : n))
    );
  }, []);

  const markAllLiveNotificationsRead = useCallback(() => {
    setLiveNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
  }, []);

  const pushToast = useCallback(
    (tone: AegisToastTone, title: string, description?: string) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [
        ...prev.slice(-3),
        {
          id,
          variant: description ? 'aurora-pill-detail' : 'aurora-pill',
          tone,
          title,
          description,
          duration: 3800,
        },
      ]);
    },
    []
  );

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const updateEngineConfig = useCallback(
    (next: NdrEngineConfig) => {
      const stamped = { ...next, updatedAt: formatNowTimestamp() };
      setEngineConfig(stamped);
      auditLog?.addLog({
        module: 'NDR 配置',
        action: '更新旁路采集与阻断配置',
        target: `${stamped.captureInterface} / ${stamped.blockInterface}`,
        detail: `扫描检测${stamped.scanDetectionEnabled ? '开启' : '关闭'}，全局阻断${
          stamped.globalBlockEnabled ? '开启' : '关闭'
        }，历史保留 ${stamped.historyRetentionDays} 天`,
        highSensitivity: true,
      });
      pushToast(
        'success',
        '引擎配置已保存并同步生效',
        `扫描检测${stamped.scanDetectionEnabled ? '已开启' : '已关闭'} · 全局阻断${
          stamped.globalBlockEnabled ? '已开启' : '已关闭'
        }`
      );
    },
    [auditLog, pushToast]
  );

  const setHistoryRetentionDays = useCallback(
    (days: HistoryRetentionDays) => {
      setEngineConfig((prev) => ({
        ...prev,
        historyRetentionDays: days,
        updatedAt: formatNowTimestamp(),
      }));
      pushToast('success', `历史审计留存周期已更新为 ${days} 天`, '过期扫描记录将按新周期自动清理');
    },
    [pushToast]
  );

  const setTrafficCacheDays = useCallback(
    (days: 30 | 60 | 90) => {
      setEngineConfig((prev) => ({
        ...prev,
        trafficCacheDays: days,
        updatedAt: formatNowTimestamp(),
      }));
      pushToast('success', `全网流量趋势缓存周期已调整为 ${days} 天`);
    },
    [pushToast]
  );

  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);
  const bannedIpSet = useMemo(() => new Set(bannedIps), [bannedIps]);
  const bannedSubnetSet = useMemo(() => new Set(bannedSubnets), [bannedSubnets]);

  const getIpScanStatus = useCallback(
    (srcIp: string, dstSubnet?: string): ScanDispositionStatus => {
      if (whitelistSet.has(srcIp)) return 'whitelisted';
      if (bannedIpSet.has(srcIp) || (dstSubnet && bannedSubnetSet.has(dstSubnet))) {
        return 'banned';
      }
      const logsForIp = scanLogs.filter((l) => l.srcIp === srcIp);
      if (logsForIp.length > 0 && logsForIp.every((l) => l.ignored)) {
        return 'ignored';
      }
      return 'pending';
    },
    [whitelistSet, bannedIpSet, bannedSubnetSet, scanLogs]
  );

  const getSubnetWhitelistConflicts = useCallback(
    (cidr24: string): WhitelistEntry[] => {
      return whitelist.filter((entry) => isIpInSlash24(entry.ip, cidr24));
    },
    [whitelist]
  );

  const addWhitelistIp = useCallback(
    (ip: string, note: string, source: '监控加白' | '手动录入'): boolean => {
      const trimmed = ip.trim();
      if (whitelistSet.has(trimmed)) {
        pushToast('warning', `IP ${trimmed} 已存在于全局白名单`);
        return false;
      }
      const now = formatNowTimestamp();
      const entry: WhitelistEntry = {
        id: `WL-${Date.now().toString().slice(-4)}`,
        ip: trimmed,
        note: note.trim() || '管理员确认信任源 IP',
        source,
        operator: '林致远',
        addedAt: now,
      };
      setWhitelist((prev) => [entry, ...prev]);
      setScanHistory((prev) =>
        prev.map((h) =>
          h.srcIp === trimmed
            ? { ...h, operationTags: [`${now.slice(5, 16)} 已加入全局白名单`, ...h.operationTags] }
            : h
        )
      );
      pushToast(
        'success',
        `已将 ${trimmed} 加入全局白名单`,
        '引擎已停止对该 IP 的扫描标记与 RST 伪造'
      );
      auditLog?.addLog({
        module: '阻断日志',
        action: '新增全局白名单',
        target: trimmed,
        detail: `${source}：${entry.note}`,
      });
      return true;
    },
    [auditLog, whitelistSet, pushToast]
  );

  const removeWhitelistIp = useCallback(
    (id: string) => {
      const target = whitelist.find((w) => w.id === id);
      if (!target) return;
      const now = formatNowTimestamp();
      setWhitelist((prev) => prev.filter((w) => w.id !== id));
      setScanHistory((prev) =>
        prev.map((h) =>
          h.srcIp === target.ip
            ? { ...h, operationTags: [`${now.slice(5, 16)} 已移出白名单`, ...h.operationTags] }
            : h
        )
      );
      pushToast(
        'info',
        `已将 ${target.ip} 移出白名单`,
        '已恢复原有恶意 IP 状态及扫描检测逻辑'
      );
    },
    [whitelist, pushToast]
  );

  const banSourceIp = useCallback(
    (ip: string) => {
      if (!engineConfig.globalBlockEnabled) {
        pushToast(
          'warning',
          '全局阻断开关已关闭，封禁动作不生效',
          '请先点击「前往引擎配置」开启全局阻断开关'
        );
        return;
      }
      if (whitelistSet.has(ip)) {
        pushToast('error', `源 IP ${ip} 位于全局白名单中，禁止封禁`);
        return;
      }
      if (bannedIpSet.has(ip)) {
        pushToast('info', `源 IP ${ip} 已处于 Drop 封禁状态`);
        return;
      }
      const now = formatNowTimestamp();
      setBannedIps((prev) => [ip, ...prev]);
      const exists = customRules.some((r) => r.policyType === 'ban_src_ip' && r.srcIp === ip);
      if (!exists) {
        const newId = `CUST-${Date.now().toString().slice(-5)}`;
        setCustomRules((prev) => [
          {
            id: newId,
            name: '扫描源封禁策略',
            action: 'BLOCK',
            protocol: 'tcp',
            srcIp: ip,
            dstIp: 'any',
            dstPort: 'any',
            policyType: 'ban_src_ip',
            features: [],
            source: '联动处置生成',
            createdAt: now,
            updatedAt: now,
          },
          ...prev,
        ]);
        setRuleAudits((prev) => [
          {
            id: `AUD-${Date.now().toString().slice(-5)}`,
            ruleKind: 'custom',
            category: 'generate',
            ruleId: newId,
            ruleName: '扫描源封禁策略',
            vulnName: `封禁源IP · ${ip} → any:any`,
            cve: '联动处置生成',
            afterAction: 'BLOCK',
            operation: '新增自定义规则',
            detail: `扫描探测联动封禁源 IP ${ip}`,
            operator: '林致远',
            timestamp: now,
            result: '成功',
          },
          ...prev,
        ]);
      }
      setScanHistory((prev) =>
        prev.map((h) =>
          h.srcIp === ip
            ? { ...h, operationTags: [`${now.slice(5, 16)} 已手动封禁（Drop）`, ...h.operationTags] }
            : h
        )
      );
      pushToast(
        'success',
        `已下发 Drop 规则封禁源 IP ${ip}`,
        '已自动写入「检测规则库 → 自定义规则」，可随时编辑或删除解除'
      );
      auditLog?.addLog({
        module: '阻断日志',
        action: '旁路封禁源 IP',
        target: ip,
        detail: `手动下发 Drop 封禁规则并写入自定义阻断策略`,
        highSensitivity: true,
      });
    },
    [auditLog, engineConfig.globalBlockEnabled, whitelistSet, bannedIpSet, customRules, pushToast]
  );

  const banSubnet = useCallback(
    (cidr24: string): { ok: boolean; conflicts: WhitelistEntry[] } => {
      const conflicts = getSubnetWhitelistConflicts(cidr24);
      if (conflicts.length > 0) {
        return { ok: false, conflicts };
      }
      if (!engineConfig.globalBlockEnabled) {
        pushToast(
          'warning',
          '全局阻断开关已关闭，网段封禁不生效',
          '请先前往引擎配置开启全局阻断开关'
        );
        return { ok: false, conflicts: [] };
      }
      if (!bannedSubnetSet.has(cidr24)) {
        setBannedSubnets((prev) => [cidr24, ...prev]);
      }
      pushToast(
        'success',
        `已下发网段 ${cidr24} Drop 封禁规则`,
        '白名单防误杀校验已通过'
      );
      return { ok: true, conflicts: [] };
    },
    [getSubnetWhitelistConflicts, engineConfig.globalBlockEnabled, bannedSubnetSet, pushToast]
  );

  const ignoreScanLog = useCallback(
    (logId: string) => {
      setScanLogs((prev) => prev.map((l) => (l.id === logId ? { ...l, ignored: true } : l)));
      pushToast('info', '已忽略该条扫描日志', '仅隐藏当前日志记录，不删除底层引擎规则');
    },
    [pushToast]
  );

  const ignoreScanBySrcIp = useCallback(
    (srcIp: string, ruleName?: string) => {
      const now = formatNowTimestamp();
      setScanLogs((prev) =>
        prev.map((l) =>
          l.srcIp === srcIp && (!ruleName || l.ruleName === ruleName)
            ? { ...l, ignored: true }
            : l
        )
      );
      setScanHistory((prev) =>
        prev.map((h) =>
          h.srcIp === srcIp
            ? {
                ...h,
                operationTags: [
                  `${now.slice(5, 16)} 已标记忽略${ruleName ? `（${ruleName}）` : ''}`,
                  ...h.operationTags,
                ],
              }
            : h
        )
      );
      pushToast(
        'info',
        ruleName
          ? `已忽略 ${srcIp} 的「${ruleName}」告警`
          : `已忽略源 IP ${srcIp} 的扫描告警`,
        '仅变更当前告警处置态，不影响底层引擎规则'
      );
    },
    [pushToast]
  );

  const ignoreExploitAlerts = useCallback(
    (ids: string[]) => {
      if (ids.length === 0) return;
      const idSet = new Set(ids);
      setExploitAlerts((prev) =>
        prev.map((a) => (idSet.has(a.id) ? { ...a, status: 'ignored' } : a))
      );
      pushToast(
        'info',
        ids.length > 1 ? `已批量忽略 ${ids.length} 条告警` : '已忽略当前告警',
        '不影响关联规则后续产生的告警'
      );
    },
    [pushToast]
  );

  const checkDuplicateResponse = useCallback(
    (method: ResponseMethod, targetIp: string): DuplicateResponseCheck => {
      const sameTargetAndMethod = responseExecutions.filter(
        (r) => r.method === method && r.targetIp === targetIp
      );
      const activeSuccess = sameTargetAndMethod.find((r) => r.status === 'success');
      if (activeSuccess) {
        return { state: 'active_exists', existing: activeSuccess };
      }
      const latestIssue = sameTargetAndMethod.find(
        (r) => r.status === 'failed' || r.status === 'unknown'
      );
      if (latestIssue) {
        return { state: 'retryable_issue', existing: latestIssue };
      }
      return { state: 'clear' };
    },
    [responseExecutions]
  );

  const executeResponseAction = useCallback(
    ({ alert, method }: { alert: ExploitAlertRecord; method: ResponseMethod }) => {
      const now = formatNowTimestamp();
      const srcMeta = getSourceHostAgentMeta(alert.srcIp);
      const targetIp = method === 'bypass_isolate_dst' ? alert.dstIp : alert.srcIp;
      const targetHost =
        method === 'bypass_isolate_dst'
          ? alert.dstHost
          : method === 'agent_microseg'
          ? srcMeta.host
          : undefined;
      const actionLabel =
        method === 'agent_microseg'
          ? `Agent 端口收敛（源 ${alert.srcIp}:${alert.srcPort}）`
          : method === 'bypass_ban_src'
          ? '旁路封禁源 IP'
          : '旁路隔离受害主机';

      const newRecord: ResponseExecutionRecord = {
        id: `RSP-${Date.now().toString().slice(-4)}`,
        alertId: alert.id,
        vulnName: alert.vulnName,
        method,
        targetIp,
        targetHost,
        actionLabel,
        operator: '林致远',
        executedAt: now,
        status: 'success',
      };

      setResponseExecutions((prev) => [newRecord, ...prev]);
      if (method === 'agent_microseg') {
        setConvergedPorts((prev) => {
          const exists = prev.some((p) => p.ip === alert.srcIp && p.port === alert.srcPort);
          if (exists) return prev;
          return [
            {
              id: `CVG-${Date.now().toString().slice(-5)}`,
              ip: alert.srcIp,
              port: alert.srcPort,
              host: srcMeta.host,
              dstSummary: `${alert.dstIp}:${alert.dstPort}`,
              sourceKind: 'exploit',
              srcIp: alert.srcIp,
              linkedAlertId: alert.id,
              operator: '林致远',
              convergedAt: now,
            },
            ...prev,
          ];
        });
      }
      setExploitAlerts((prev) =>
        prev.map((a) =>
          a.id === alert.id
            ? {
                ...a,
                status: 'handled',
                banned: method === 'bypass_ban_src' ? true : a.banned,
                isolated: method === 'bypass_isolate_dst' ? true : a.isolated,
              }
            : a
        )
      );

      // 旁路封禁源 IP / 旁路隔离受害主机自动写入「自定义规则」
      if (method === 'bypass_ban_src' || method === 'bypass_isolate_dst') {
        const policyType = method === 'bypass_ban_src' ? 'ban_src_ip' : 'isolate_dst_host';
        const nextSrc = method === 'bypass_ban_src' ? alert.srcIp : 'any';
        const nextDst = method === 'bypass_isolate_dst' ? alert.dstIp : 'any';
        const exists = customRules.some(
          (r) => r.policyType === policyType && r.srcIp === nextSrc && r.dstIp === nextDst
        );
        if (!exists) {
          const newId = `CUST-${Date.now().toString().slice(-5)}`;
          setCustomRules((prev) => [
            {
              id: newId,
              name: alert.vulnName,
              action: 'BLOCK',
              protocol: 'tcp',
              srcIp: nextSrc,
              dstIp: nextDst,
              dstPort: 'any',
              policyType,
              features: [],
              source: '联动处置生成',
              linkedAlertId: alert.id,
              createdAt: now,
              updatedAt: now,
            },
            ...prev,
          ]);
          const policyLabel = policyType === 'ban_src_ip' ? '封禁源IP' : '隔离受害主机';
          setRuleAudits((prev) => [
            {
              id: `AUD-${Date.now().toString().slice(-5)}`,
              ruleKind: 'custom',
              category: 'generate',
              ruleId: newId,
              ruleName: alert.vulnName,
              vulnName: `${policyLabel} · ${nextSrc} → ${nextDst}:any`,
              cve: alert.id,
              afterAction: 'BLOCK',
              operation: '新增自定义规则',
              detail: `联动处置生成（${actionLabel} ${targetIp}）`,
              operator: '林致远',
              timestamp: now,
              result: '成功',
            },
            ...prev,
          ]);
        }
      }

      pushToast(
        'success',
        `${actionLabel}执行成功`,
        method === 'agent_microseg'
          ? `已收敛源主机 ${alert.srcIp}:${alert.srcPort}（${srcMeta.host}）出向通信`
          : `处置对象：${targetIp} · 已同步写入「检测规则库 → 自定义规则」`
      );
      auditLog?.addLog({
        module: '威胁告警',
        action: actionLabel,
        target: `${targetIp} (${alert.vulnName})`,
        detail: `联动告警 ${alert.id} 执行${actionLabel}`,
        highSensitivity: true,
      });
      return newRecord;
    },
    [auditLog, customRules, pushToast]
  );

  const convergeAgentPorts = useCallback(
    ({
      targets,
      sourceKind,
      srcIp,
      linkedAlertId,
    }: {
      targets: Array<{ ip: string; port: number; host?: string; dstSummary?: string }>;
      sourceKind: 'exploit' | 'scan';
      srcIp: string;
      linkedAlertId?: string;
    }) => {
      if (targets.length === 0) return;
      const now = formatNowTimestamp();
      setConvergedPorts((prev) => {
        const next = [...prev];
        targets.forEach((t, idx) => {
          const exists = next.some((p) => p.ip === t.ip && p.port === t.port);
          if (!exists) {
            next.unshift({
              id: `CVG-${Date.now().toString().slice(-5)}-${idx}`,
              ip: t.ip,
              port: t.port,
              host: t.host,
              dstSummary: t.dstSummary,
              sourceKind,
              srcIp,
              linkedAlertId,
              operator: '林致远',
              convergedAt: now,
            });
          }
        });
        return next;
      });
      if (sourceKind === 'scan') {
        const summaryLabel =
          targets.length === 1
            ? `${targets[0].ip}:${targets[0].port}`
            : `${targets[0].ip}:${targets[0].port} 等 ${targets.length} 个源端口`;
        setScanHistory((prev) =>
          prev.map((h) =>
            h.srcIp === srcIp
              ? {
                  ...h,
                  operationTags: [
                    `${now.slice(5, 16)} 已下发 Agent 端口收敛（源 ${summaryLabel}）`,
                    ...h.operationTags,
                  ],
                }
              : h
          )
        );
      }
      const desc =
        targets.length === 1
          ? `已通过源主机 Agent 微隔离收敛 ${targets[0].ip}:${targets[0].port}`
          : `已通过源主机 Agent 微隔离收敛 ${srcIp} 的 ${targets.length} 个源端口`;
      pushToast('success', 'Agent 端口收敛已生效', desc);
    },
    [pushToast]
  );

  const revokeConvergedPort = useCallback(
    (id: string) => {
      const target = convergedPorts.find((p) => p.id === id);
      if (!target) return;
      const remainingForAlert = target.linkedAlertId
        ? convergedPorts.filter((p) => p.id !== id && p.linkedAlertId === target.linkedAlertId)
        : [];
      setConvergedPorts((prev) => prev.filter((p) => p.id !== id));
      if (target.linkedAlertId && remainingForAlert.length === 0) {
        setExploitAlerts((prev) =>
          prev.map((a) =>
            a.id === target.linkedAlertId
              ? {
                  ...a,
                  status: a.banned || a.isolated ? 'handled' : 'pending',
                }
              : a
          )
        );
      }
      pushToast('info', '已撤销 Agent 端口收敛策略', `源 ${target.ip}:${target.port}`);
    },
    [convergedPorts, pushToast]
  );

  const addCustomRule = useCallback(
    (rule: Omit<CustomPolicyRule, 'id' | 'createdAt' | 'updatedAt'>): CustomPolicyRule => {
      const now = formatNowTimestamp();
      const created: CustomPolicyRule = {
        ...rule,
        id: `CUST-${Date.now().toString().slice(-5)}`,
        createdAt: now,
        updatedAt: now,
      };
      setCustomRules((prev) => [created, ...prev]);
      const policyLabel =
        created.policyType === 'ban_src_ip'
          ? '封禁源IP'
          : created.policyType === 'isolate_dst_host'
          ? '隔离受害主机'
          : '自定义特征';
      setRuleAudits((prev) => [
        {
          id: `AUD-${Date.now().toString().slice(-5)}`,
          ruleKind: 'custom',
          category: 'generate',
          ruleId: created.id,
          ruleName: created.name,
          vulnName: `${policyLabel} · ${created.srcIp} → ${created.dstIp}:${created.dstPort}`,
          cve: created.linkedAlertId || created.source,
          afterAction: created.action,
          operation: '新增自定义规则',
          detail: `${created.source} · 协议 ${created.protocol.toUpperCase()}${
            created.features.length > 0 ? ` · ${created.features.length} 条特征` : ''
          }`,
          operator: '林致远',
          timestamp: now,
          result: '成功',
        },
        ...prev,
      ]);
      pushToast('success', `已新增自定义规则「${created.name}」`, `源 ${created.srcIp} → 目标 ${created.dstIp}:${created.dstPort}`);
      return created;
    },
    [pushToast]
  );

  const updateCustomRule = useCallback(
    (
      id: string,
      patch: Omit<CustomPolicyRule, 'id' | 'createdAt' | 'updatedAt' | 'source'>
    ) => {
      const existing = customRules.find((r) => r.id === id);
      const now = formatNowTimestamp();
      setCustomRules((prev) =>
        prev.map((r) => (r.id === id ? { ...r, ...patch, updatedAt: now } : r))
      );
      if (existing) {
        const changes: string[] = [];
        if (existing.name !== patch.name) {
          changes.push(`名称：${existing.name} → ${patch.name}`);
        }
        if (existing.action !== patch.action) {
          changes.push(`动作：${existing.action} → ${patch.action}`);
        }
        if (existing.protocol !== patch.protocol) {
          changes.push(`协议：${existing.protocol.toUpperCase()} → ${patch.protocol.toUpperCase()}`);
        }
        if (existing.srcIp !== patch.srcIp) {
          changes.push(`源IP：${existing.srcIp} → ${patch.srcIp}`);
        }
        if (existing.dstIp !== patch.dstIp || existing.dstPort !== patch.dstPort) {
          changes.push(
            `目标：${existing.dstIp}:${existing.dstPort} → ${patch.dstIp}:${patch.dstPort}`
          );
        }
        if (existing.features.length !== patch.features.length) {
          changes.push(`特征数：${existing.features.length} → ${patch.features.length}`);
        }
        const policyLabel =
          patch.policyType === 'ban_src_ip'
            ? '封禁源IP'
            : patch.policyType === 'isolate_dst_host'
            ? '隔离受害主机'
            : '自定义特征';
        setRuleAudits((prev) => [
          {
            id: `AUD-${Date.now().toString().slice(-5)}`,
            ruleKind: 'custom',
            category: 'change',
            ruleId: existing.id,
            ruleName: patch.name,
            vulnName: `${policyLabel} · ${patch.srcIp} → ${patch.dstIp}:${patch.dstPort}`,
            cve: existing.linkedAlertId || existing.source,
            beforeAction: existing.action,
            afterAction: patch.action,
            operation: '编辑自定义规则',
            detail: changes.length > 0 ? changes.join('；') : '更新规则参数与特征配置',
            operator: '林致远',
            timestamp: now,
            result: '成功',
          },
          ...prev,
        ]);
      }
      pushToast('success', `自定义规则「${patch.name}」已更新生效`);
    },
    [customRules, pushToast]
  );

  const deleteCustomRule = useCallback(
    (id: string) => {
      const target = customRules.find((r) => r.id === id);
      if (!target) return;
      const now = formatNowTimestamp();
      setCustomRules((prev) => prev.filter((r) => r.id !== id));
      if (target.policyType === 'ban_src_ip' && target.srcIp !== 'any') {
        setBannedIps((prev) => prev.filter((ip) => ip !== target.srcIp));
        setExploitAlerts((prev) =>
          prev.map((a) =>
            a.srcIp === target.srcIp
              ? {
                  ...a,
                  banned: false,
                  status: a.isolated ? 'handled' : 'pending',
                }
              : a
          )
        );
      } else if (target.policyType === 'isolate_dst_host' && target.dstIp !== 'any') {
        setExploitAlerts((prev) =>
          prev.map((a) =>
            a.dstIp === target.dstIp
              ? {
                  ...a,
                  isolated: false,
                  status: a.banned ? 'handled' : 'pending',
                }
              : a
          )
        );
      }
      const policyLabel =
        target.policyType === 'ban_src_ip'
          ? '封禁源IP'
          : target.policyType === 'isolate_dst_host'
          ? '隔离受害主机'
          : '自定义特征';
      setRuleAudits((prev) => [
        {
          id: `AUD-${Date.now().toString().slice(-5)}`,
          ruleKind: 'custom',
          category: 'change',
          ruleId: target.id,
          ruleName: target.name,
          vulnName: `${policyLabel} · ${target.srcIp} → ${target.dstIp}:${target.dstPort}`,
          cve: target.linkedAlertId || target.source,
          beforeAction: target.action,
          afterAction: target.action,
          operation: '删除自定义规则',
          detail:
            target.policyType === 'ban_src_ip'
              ? `删除策略并解除源 IP ${target.srcIp} 封禁`
              : target.policyType === 'isolate_dst_host'
              ? `删除策略并解除目标主机 ${target.dstIp} 隔离`
              : '删除规则并从 NDR 引擎下线',
          operator: '林致远',
          timestamp: now,
          result: '成功',
        },
        ...prev,
      ]);
      pushToast(
        'info',
        `已删除自定义规则「${target.name}」`,
        target.policyType === 'ban_src_ip'
          ? `已解除对源 IP ${target.srcIp} 的封禁策略`
          : target.policyType === 'isolate_dst_host'
          ? `已解除对目标主机 ${target.dstIp} 的隔离策略`
          : '规则已从 NDR 引擎下线'
      );
    },
    [customRules, pushToast]
  );

  const verifyRules = useCallback(
    (ruleIds: string[]) => {
      if (ruleIds.length === 0) return;
      const now = formatNowTimestamp();
      const idSet = new Set(ruleIds);
      setRules((prev) =>
        prev.map((rule) => {
          if (!idSet.has(rule.id)) return rule;
          if (rule.status === 'disabled') {
            return { ...rule, verifyStatus: 'failed', lastVerifiedAt: now, updatedAt: now };
          }
          return { ...rule, verifyStatus: 'passed', lastVerifiedAt: now, updatedAt: now };
        })
      );
      pushToast(
        'success',
        ruleIds.length > 1 ? `已完成 ${ruleIds.length} 条规则的模拟流量验证` : '模拟攻击流量验证完成',
        '每条规则的最新验证状态与时间已更新'
      );
    },
    [pushToast]
  );

  const updateDetectionRule = useCallback(
    (
      id: string,
      patch: Pick<
        DetectionRuleRecord,
        'srcIp' | 'dstIp' | 'dstPort' | 'action' | 'status' | 'ruleContent'
      >
    ) => {
      const existing = rules.find((r) => r.id === id);
      if (!existing) return;
      const now = formatNowTimestamp();

      const changes: string[] = [];
      if (existing.srcIp !== patch.srcIp) {
        changes.push(`源IP：${existing.srcIp} → ${patch.srcIp}`);
      }
      if (existing.dstIp !== patch.dstIp || existing.dstPort !== patch.dstPort) {
        changes.push(`目标：${existing.dstIp}:${existing.dstPort} → ${patch.dstIp}:${patch.dstPort}`);
      }
      if (existing.action !== patch.action) {
        changes.push(`动作：${existing.action} → ${patch.action}`);
      }
      if (existing.status !== patch.status) {
        changes.push(`状态：${patch.status === 'enabled' ? '启用' : '停用'}`);
      }
      if (existing.ruleContent !== patch.ruleContent) {
        changes.push('更新规则特征内容');
      }

      const needsReverify =
        existing.action !== patch.action ||
        existing.srcIp !== patch.srcIp ||
        existing.dstIp !== patch.dstIp ||
        existing.dstPort !== patch.dstPort ||
        existing.ruleContent !== patch.ruleContent;

      setRules((prev) =>
        prev.map((rule) =>
          rule.id === id
            ? {
                ...rule,
                ...patch,
                verifyStatus: needsReverify ? 'unverified' : rule.verifyStatus,
                updatedAt: now,
              }
            : rule
        )
      );

      setRuleAudits((prev) => [
        {
          id: `AUD-${Date.now().toString().slice(-5)}`,
          ruleKind: 'detection',
          category: 'change',
          ruleId: existing.id,
          ruleName: existing.name,
          vulnName: existing.vulnName,
          cve: existing.cve,
          beforeAction: existing.action,
          afterAction: patch.action,
          operation: '编辑规则',
          detail: changes.length > 0 ? changes.join('；') : '更新威胁检测规则参数',
          operator: '林致远',
          timestamp: now,
          result: '成功',
        },
        ...prev,
      ]);

      pushToast(
        'success',
        `已更新威胁检测规则「${existing.name}」`,
        needsReverify ? '匹配范围或动作已变更，验证状态已重置为未验证' : undefined
      );
    },
    [rules, pushToast]
  );

  const batchUpdateRuleAction = useCallback(
    (ruleIds: string[], newAction: RuleAction) => {
      if (ruleIds.length === 0) return;
      const now = formatNowTimestamp();
      const idSet = new Set(ruleIds);
      const auditsToAdd: RuleAuditRecord[] = [];

      setRules((prev) =>
        prev.map((rule) => {
          if (!idSet.has(rule.id)) return rule;
          auditsToAdd.push({
            id: `AUD-${Date.now().toString().slice(-4)}-${rule.id.slice(-2)}`,
            ruleKind: 'detection',
            category: 'change',
            ruleId: rule.id,
            ruleName: rule.name,
            vulnName: rule.vulnName,
            cve: rule.cve,
            beforeAction: rule.action,
            afterAction: newAction,
            operation: '变更动作',
            operator: '林致远',
            timestamp: now,
            result: '成功',
          });
          return {
            ...rule,
            action: newAction,
            // 1.8.8: 规则动作修改后，原验证结果更新为未验证
            verifyStatus: 'unverified',
            updatedAt: now,
          };
        })
      );

      setRuleAudits((prev) => [...auditsToAdd, ...prev]);
      const actionCn =
        newAction === 'PASS' ? '允许（PASS）' : newAction === 'BLOCK' ? '拒绝（BLOCK）' : '告警（ALERT）';
      pushToast(
        'success',
        `已覆盖更新 ${ruleIds.length} 条规则动作为「${actionCn}」`,
        '相关规则验证状态已重置为未验证，请重新发起模拟验证'
      );
    },
    [pushToast]
  );

  const toggleRuleStatus = useCallback(
    (ruleId: string) => {
      const target = rules.find((r) => r.id === ruleId);
      if (!target) return;
      const now = formatNowTimestamp();
      const nextStatus = target.status === 'enabled' ? 'disabled' : 'enabled';

      setRules((prev) =>
        prev.map((r) => (r.id === ruleId ? { ...r, status: nextStatus, updatedAt: now } : r))
      );

      const audit: RuleAuditRecord = {
        id: `AUD-${Date.now().toString().slice(-4)}`,
        ruleKind: 'detection',
        category: 'change',
        ruleId: target.id,
        ruleName: target.name,
        vulnName: target.vulnName,
        cve: target.cve,
        beforeAction: target.action,
        afterAction: target.action,
        operation: nextStatus === 'disabled' ? '停用规则' : '重新启用',
        operator: '林致远',
        timestamp: now,
        result: '成功',
      };
      setRuleAudits((prev) => [audit, ...prev]);

      auditLog?.addLog({
        module: '检测规则库',
        action: nextStatus === 'disabled' ? '停用检测规则' : '启用检测规则',
        target: `${target.id} · ${target.name}`,
        detail: `关联漏洞 ${target.cve || target.vulnName}`,
        highSensitivity: true,
      });
      if (nextStatus === 'disabled') {
        pushToast(
          'warning',
          `已停用系统内规则「${target.name}」`,
          '请根据 WAF/IPS 配置指引手动前往对应设备删除或禁用该规则'
        );
      } else {
        pushToast('success', `已重新启用规则「${target.name}」`);
      }
    },
    [auditLog, rules, pushToast]
  );

  const submitVendorFeedback = useCallback(
    (params: {
      type: 'missing_rule' | 'false_positive';
      vulnName: string;
      cve: string;
      ruleId?: string;
      ruleName?: string;
      alertId?: string;
      scope: string;
      description: string;
    }) => {
      const now = formatNowTimestamp();
      const entry: VendorFeedbackRecord = {
        id: `FB-${Date.now().toString().slice(-5)}`,
        ...params,
        reporter: '林致远',
        createdAt: now,
        status: 'submitted',
      };
      setVendorFeedbacks((prev) => [entry, ...prev]);
      pushToast(
        'success',
        '已向规则厂商提交反馈',
        '可在「风险发现 → 漏洞情报 → 厂商反馈」追踪补充与处理进度'
      );
    },
    [pushToast]
  );

  const importSupplementedRule = useCallback(
    (feedbackId: string, action: RuleAction) => {
      const fb = vendorFeedbacks.find((f) => f.id === feedbackId);
      if (!fb) return;
      const now = formatNowTimestamp();
      const newRuleId = `RULE-${Date.now().toString().slice(-4)}`;
      const newRule: DetectionRuleRecord = {
        id: newRuleId,
        name: `${fb.vulnName} 厂商补充检测规则`,
        vulnName: fb.vulnName,
        cve: fb.cve,
        srcIp: 'any',
        dstIp: '10.10.2.16',
        dstPort: '443',
        action,
        status: 'enabled',
        verifyStatus: 'unverified',
        lastVerifiedAt: '—',
        createdAt: now,
        updatedAt: now,
        ruleContent: `alert http any any -> 10.10.2.16 443 (msg:"${fb.cve} Vendor Supplemented Signature"; flow:established,to_server; sid:${Date.now()
          .toString()
          .slice(-8)}; rev:1;)`,
        wafIpsGuide: {
          deviceType: '边界 WAF / IPS（人工配置）',
          steps: [
            '登录对应 WAF/IPS 设备，进入自定义威胁检测规则页面。',
            `将规则 ${newRuleId}（关联 ${fb.cve}）的特征导入并设置动作后手动发布。`,
            '完成后返回「检测规则库」执行模拟攻击流量验证。',
          ],
          cliSnippet: `waf-rule add --id ${fb.cve} --action ${action.toLowerCase()}`,
        },
        triggeredCount: 0,
      };

      setRules((prev) => [newRule, ...prev]);
      setVendorFeedbacks((prev) =>
        prev.map((f) => (f.id === feedbackId ? { ...f, status: 'completed' } : f))
      );
      setRuleAudits((prev) => [
        {
          id: `AUD-${Date.now().toString().slice(-4)}`,
          ruleKind: 'detection',
          category: 'generate',
          ruleId: newRuleId,
          ruleName: newRule.name,
          vulnName: fb.vulnName,
          cve: fb.cve,
          afterAction: action,
          operation: '生成规则',
          operator: '林致远',
          timestamp: now,
          result: '成功',
        },
        ...prev,
      ]);
      pushToast(
        'success',
        `已导入厂商规则并重新关联 ${fb.cve}`,
        `规则 ${newRuleId} 已加入规则库，等待人工配置并验证`
      );
    },
    [vendorFeedbacks, pushToast]
  );

  const value = useMemo<ThreatEngineContextValue>(
    () => ({
      returnToThreatSub,
      setReturnToThreatSub,
      pendingGeneralTab,
      setPendingGeneralTab,
      hawkStatus,
      updateHawkStatus,
      liveNotifications,
      unreadLiveCount,
      markLiveNotificationRead,
      markAllLiveNotificationsRead,
      pendingExploitDrilldown,
      setPendingExploitDrilldown,
      pendingScanDrilldown,
      setPendingScanDrilldown,
      pushToast,
      engineConfig,
      updateEngineConfig,
      setHistoryRetentionDays,
      setTrafficCacheDays,
      scanLogs,
      scanHistory,
      whitelist,
      bannedIps,
      bannedSubnets,
      getIpScanStatus,
      getSubnetWhitelistConflicts,
      addWhitelistIp,
      removeWhitelistIp,
      banSourceIp,
      banSubnet,
      ignoreScanLog,
      ignoreScanBySrcIp,
      exploitAlerts,
      responseExecutions,
      convergedPorts,
      convergeAgentPorts,
      revokeConvergedPort,
      ignoreExploitAlerts,
      checkDuplicateResponse,
      executeResponseAction,
      rules,
      customRules,
      pendingRuleLibraryTab,
      setPendingRuleLibraryTab,
      addCustomRule,
      updateCustomRule,
      deleteCustomRule,
      vendorFeedbacks,
      ruleAudits,
      verifyRules,
      updateDetectionRule,
      batchUpdateRuleAction,
      toggleRuleStatus,
      submitVendorFeedback,
      importSupplementedRule,
    }),
    [
      returnToThreatSub,
      pendingGeneralTab,
      hawkStatus,
      updateHawkStatus,
      liveNotifications,
      unreadLiveCount,
      markLiveNotificationRead,
      markAllLiveNotificationsRead,
      pendingExploitDrilldown,
      pendingScanDrilldown,
      pushToast,
      engineConfig,
      updateEngineConfig,
      setHistoryRetentionDays,
      setTrafficCacheDays,
      scanLogs,
      scanHistory,
      whitelist,
      bannedIps,
      bannedSubnets,
      getIpScanStatus,
      getSubnetWhitelistConflicts,
      addWhitelistIp,
      removeWhitelistIp,
      banSourceIp,
      banSubnet,
      ignoreScanLog,
      ignoreScanBySrcIp,
      exploitAlerts,
      responseExecutions,
      convergedPorts,
      convergeAgentPorts,
      revokeConvergedPort,
      ignoreExploitAlerts,
      checkDuplicateResponse,
      executeResponseAction,
      rules,
      customRules,
      pendingRuleLibraryTab,
      addCustomRule,
      updateCustomRule,
      deleteCustomRule,
      vendorFeedbacks,
      ruleAudits,
      verifyRules,
      updateDetectionRule,
      batchUpdateRuleAction,
      toggleRuleStatus,
      submitVendorFeedback,
      importSupplementedRule,
    ]
  );

  return (
    <ThreatEngineContext.Provider value={value}>
      {children}
      <AegisToastViewport toasts={toasts} onDismiss={dismissToast} />
    </ThreatEngineContext.Provider>
  );
}

export function useThreatEngine() {
  const ctx = useContext(ThreatEngineContext);
  if (!ctx) {
    throw new Error('useThreatEngine must be used within ThreatEngineProvider');
  }
  return ctx;
}
