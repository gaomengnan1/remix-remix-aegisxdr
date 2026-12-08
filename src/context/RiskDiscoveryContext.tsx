import React, { createContext, useCallback, useContext, useState } from 'react';
import {
  INITIAL_SYNC_CURSOR,
  INITIAL_SYNC_LOGS,
  INITIAL_TRIAGE_QUEUE,
  INITIAL_VULN_INTEL,
  IntelSyncLog,
  TriageQueueTask,
  VulnIntelRecord,
} from '../data/vulnIntel';
import { INITIAL_SCAN_TASKS, INITIAL_VULNERABILITIES } from '../data/vulnerabilities';
import { ASSET_VULNS } from '../data/mockSecurityData';
import { PENDING_VERIFY_VULNS, PendingVerifyVuln } from '../data/workbenchData';
import { RiskStatus, ScanTabType, ScanTaskRecord, VulnerabilityRecord } from '../types/aegis';
import { AssetVulnRecord } from '../types/navigation';

export type RiskUiEdition = 'classic' | 'refined';
export type VulnIntelLayoutMode = 'legacy' | 'split';
export type VulnIntelTargetTab = 'intel-db' | 'triage-queue';
/** 资产漏洞列表可编辑状态 */
export type AssetVulnEditStatus = Extract<RiskStatus, 'unfixed' | 'fixed' | 'ignored'>;

export interface IngestVulnsResult {
  addedCount: number;
  skippedCount: number;
  upgradedCount: number;
}

interface RiskDiscoveryContextValue {
  riskUiEdition: RiskUiEdition;
  setRiskUiEdition: React.Dispatch<React.SetStateAction<RiskUiEdition>>;
  vulnIntelLayoutMode: VulnIntelLayoutMode;
  setVulnIntelLayoutMode: React.Dispatch<React.SetStateAction<VulnIntelLayoutMode>>;
  intelList: VulnIntelRecord[];
  setIntelList: React.Dispatch<React.SetStateAction<VulnIntelRecord[]>>;
  queueTasks: TriageQueueTask[];
  setQueueTasks: React.Dispatch<React.SetStateAction<TriageQueueTask[]>>;
  syncLogs: IntelSyncLog[];
  setSyncLogs: React.Dispatch<React.SetStateAction<IntelSyncLog[]>>;
  syncCursor: string;
  setSyncCursor: React.Dispatch<React.SetStateAction<string>>;
  lastSuccessSyncAt: string;
  setLastSuccessSyncAt: React.Dispatch<React.SetStateAction<string>>;
  consecutiveFailures: number;
  setConsecutiveFailures: React.Dispatch<React.SetStateAction<number>>;
  cloudPoolIndex: number;
  setCloudPoolIndex: React.Dispatch<React.SetStateAction<number>>;
  autoTriageEnabled: boolean;
  setAutoTriageEnabled: React.Dispatch<React.SetStateAction<boolean>>;
  localIngestedKeys: string[];
  setLocalIngestedKeys: React.Dispatch<React.SetStateAction<string[]>>;

  scanTasks: ScanTaskRecord[];
  setScanTasks: React.Dispatch<React.SetStateAction<ScanTaskRecord[]>>;
  upsertScanTask: (task: ScanTaskRecord) => void;
  scanTargetTab: ScanTabType | undefined;
  setScanTargetTab: React.Dispatch<React.SetStateAction<ScanTabType | undefined>>;
  vulnIntelTargetTab: VulnIntelTargetTab | undefined;
  setVulnIntelTargetTab: React.Dispatch<React.SetStateAction<VulnIntelTargetTab | undefined>>;

  pendingVerifyVulns: PendingVerifyVuln[];
  setPendingVerifyVulns: React.Dispatch<React.SetStateAction<PendingVerifyVuln[]>>;

  vulnRecords: VulnerabilityRecord[];
  assetVulns: AssetVulnRecord[];
  ingestVulnsFromIntel: (records: VulnerabilityRecord[]) => IngestVulnsResult;
  updateAssetVulnPatchStatus: (id: string, nextStatus: AssetVulnRecord['patchStatus']) => void;
  updateVulnStatus: (ids: string[], nextStatus: AssetVulnEditStatus) => void;
}

const RiskDiscoveryContext = createContext<RiskDiscoveryContextValue | null>(null);

function buildDedupKey(cveId: string, ip: string, port: string): string {
  return `${cveId.toUpperCase()}::${ip}::${port}`;
}

export function RiskDiscoveryProvider({ children }: { children: React.ReactNode }) {
  const [riskUiEdition, setRiskUiEdition] = useState<RiskUiEdition>('classic');
  const [vulnIntelLayoutMode, setVulnIntelLayoutMode] = useState<VulnIntelLayoutMode>('legacy');
  const [intelList, setIntelList] = useState<VulnIntelRecord[]>(INITIAL_VULN_INTEL);
  const [queueTasks, setQueueTasks] = useState<TriageQueueTask[]>(INITIAL_TRIAGE_QUEUE);
  const [syncLogs, setSyncLogs] = useState<IntelSyncLog[]>(INITIAL_SYNC_LOGS);
  const [syncCursor, setSyncCursor] = useState<string>(INITIAL_SYNC_CURSOR);
  const [lastSuccessSyncAt, setLastSuccessSyncAt] = useState<string>('2026-11-30 00:02:15');
  const [consecutiveFailures, setConsecutiveFailures] = useState<number>(0);
  const [cloudPoolIndex, setCloudPoolIndex] = useState<number>(0);
  const [autoTriageEnabled, setAutoTriageEnabled] = useState<boolean>(false);
  const [localIngestedKeys, setLocalIngestedKeys] = useState<string[]>([]);

  const [scanTasks, setScanTasks] = useState<ScanTaskRecord[]>(INITIAL_SCAN_TASKS);
  const [scanTargetTab, setScanTargetTab] = useState<ScanTabType | undefined>(undefined);
  const [vulnIntelTargetTab, setVulnIntelTargetTab] = useState<VulnIntelTargetTab | undefined>(
    undefined
  );
  const [pendingVerifyVulns, setPendingVerifyVulns] =
    useState<PendingVerifyVuln[]>(PENDING_VERIFY_VULNS);

  const [vulnRecords, setVulnRecords] = useState<VulnerabilityRecord[]>(INITIAL_VULNERABILITIES);
  const [assetVulns, setAssetVulns] = useState<AssetVulnRecord[]>(ASSET_VULNS);

  const upsertScanTask = useCallback((task: ScanTaskRecord) => {
    setScanTasks((prev) => {
      const exists = prev.some((t) => t.id === task.id);
      if (exists) {
        return prev.map((t) => (t.id === task.id ? task : t));
      }
      return [task, ...prev];
    });
  }, []);

  const ingestVulnsFromIntel = useCallback(
    (incoming: VulnerabilityRecord[]): IngestVulnsResult => {
      let addedCount = 0;
      let skippedCount = 0;
      let upgradedCount = 0;
      const newlyAddedRecords: VulnerabilityRecord[] = [];

      setVulnRecords((prev) => {
        const next = [...prev];
        for (const rec of incoming) {
          const port = rec.ports[0] ?? '';
          const key = buildDedupKey(rec.cveId, rec.assetIp, port);
          const idx = next.findIndex(
            (existing) =>
              buildDedupKey(existing.cveId, existing.assetIp, existing.ports[0] ?? '') === key
          );
          if (idx !== -1) {
            if (next[idx].status === 'pending' && rec.status === 'unfixed') {
              next[idx] = {
                ...next[idx],
                status: 'unfixed',
                cwe: rec.cwe,
                sourceLabel: rec.sourceLabel,
                verificationHint: rec.verificationHint,
                summary: rec.summary,
                timeline: [...rec.timeline, ...next[idx].timeline],
              };
              upgradedCount += 1;
            } else {
              skippedCount += 1;
            }
          } else {
            next.unshift(rec);
            newlyAddedRecords.push(rec);
            addedCount += 1;
          }
        }
        return next;
      });

      if (newlyAddedRecords.length > 0) {
        setAssetVulns((prev) => {
          const next = [...prev];
          for (const rec of newlyAddedRecords) {
            const existsInAsset = next.some(
              (a) =>
                a.cve.toUpperCase() === rec.cveId.toUpperCase() && a.ip === rec.assetIp
            );
            if (!existsInAsset) {
              next.unshift({
                id: rec.id,
                cve: rec.cveId,
                assetName: rec.assetName,
                ip: rec.assetIp,
                package: rec.affectedPackage,
                severity: rec.severity,
                cvss: rec.cvss,
                slaRemaining: `${rec.slaRemainingHours} 小时`,
                patchStatus: '待修复',
              });
            }
          }
          return next;
        });
      }

      return { addedCount, skippedCount, upgradedCount };
    },
    []
  );

  const updateAssetVulnPatchStatus = useCallback(
    (id: string, nextStatus: AssetVulnRecord['patchStatus']) => {
      setAssetVulns((prev) =>
        prev.map((item) => (item.id === id ? { ...item, patchStatus: nextStatus } : item))
      );
    },
    []
  );

  const updateVulnStatus = useCallback((ids: string[], nextStatus: AssetVulnEditStatus) => {
    if (ids.length === 0) return;
    const idSet = new Set(ids);
    const nowLabel =
      nextStatus === 'fixed' ? '已修复' : nextStatus === 'ignored' ? '已忽略' : '未修复';
    const stamp = new Date().toISOString().slice(0, 16).replace('T', ' ');

    setVulnRecords((prev) =>
      prev.map((item) => {
        if (!idSet.has(item.id) || item.status === nextStatus) return item;
        return {
          ...item,
          status: nextStatus,
          timeline: [
            {
              id: `status-${item.id}-${Date.now()}`,
              timestamp: stamp,
              actor: '安全运营',
              role: '状态变更',
              action: `将漏洞状态更新为「${nowLabel}」`,
              detail: `人工调整状态：${item.status} → ${nextStatus}`,
              tone:
                nextStatus === 'fixed'
                  ? 'success'
                  : nextStatus === 'ignored'
                    ? 'neutral'
                    : 'warning',
            },
            ...item.timeline,
          ],
        };
      })
    );

    const assetPatch: AssetVulnRecord['patchStatus'] =
      nextStatus === 'fixed' ? '已下发补丁' : nextStatus === 'ignored' ? '已忽略' : '待修复';
    setAssetVulns((prev) =>
      prev.map((item) => (idSet.has(item.id) ? { ...item, patchStatus: assetPatch } : item))
    );
  }, []);

  return (
    <RiskDiscoveryContext.Provider
      value={{
        riskUiEdition,
        setRiskUiEdition,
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
        scanTasks,
        setScanTasks,
        upsertScanTask,
        scanTargetTab,
        setScanTargetTab,
        vulnIntelTargetTab,
        setVulnIntelTargetTab,
        pendingVerifyVulns,
        setPendingVerifyVulns,
        vulnRecords,
        assetVulns,
        ingestVulnsFromIntel,
        updateAssetVulnPatchStatus,
        updateVulnStatus,
      }}
    >
      {children}
    </RiskDiscoveryContext.Provider>
  );
}

export function useOptionalRiskDiscovery(): RiskDiscoveryContextValue | null {
  return useContext(RiskDiscoveryContext);
}

export function useRiskDiscovery(): RiskDiscoveryContextValue {
  const ctx = useContext(RiskDiscoveryContext);
  if (!ctx) {
    throw new Error('useRiskDiscovery must be used within RiskDiscoveryProvider');
  }
  return ctx;
}
