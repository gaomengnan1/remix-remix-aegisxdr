import React from 'react';
import { History, RefreshCw, ShieldCheck, SlidersHorizontal } from 'lucide-react';
import { AUTH_EFFECTIVE_AT, IntelSyncLog } from '../../../data/vulnIntel';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisDrawer } from '../../aegis/AegisDrawer';
import { AegisSelect } from '../../aegis/AegisSelect';
import { AegisUpload, AegisUploadFile } from '../../aegis/AegisUpload';
import { RiskUiEdition } from '../../../context/RiskDiscoveryContext';
import { StatusPill, SYNC_STATUS_META } from './vulnIntelMeta';

export interface SyncSettingsDrawerProps {
  edition?: RiskUiEdition;
  open: boolean;
  onClose: () => void;
  syncRunning: boolean;
  syncCursor: string;
  lastSuccessSyncAt: string;
  consecutiveFailures: number;
  scheduleEnabled: boolean;
  setScheduleEnabled: React.Dispatch<React.SetStateAction<boolean>>;
  schedulePreset: '1h' | '6h' | '12h' | '24h' | '72h' | '168h' | 'custom';
  setSchedulePreset: (v: '1h' | '6h' | '12h' | '24h' | '72h' | '168h' | 'custom') => void;
  customHours: string;
  setCustomHours: (v: string) => void;
  offlineFiles: AegisUploadFile[];
  setOfflineFiles: React.Dispatch<React.SetStateAction<AegisUploadFile[]>>;
  offlineImporting: boolean;
  syncLogs: IntelSyncLog[];
  onManualSync: (simulateMode?: 'normal' | 'failed-5xx' | 'partial' | 'empty') => void;
  onSaveSchedule: () => void;
  onImportOffline: () => void;
}

export function SyncSettingsDrawer({
  edition = 'classic',
  open,
  onClose,
  syncRunning,
  syncCursor,
  lastSuccessSyncAt,
  consecutiveFailures,
  scheduleEnabled,
  setScheduleEnabled,
  schedulePreset,
  setSchedulePreset,
  customHours,
  setCustomHours,
  offlineFiles,
  setOfflineFiles,
  offlineImporting,
  syncLogs,
  onManualSync,
  onSaveSchedule,
  onImportOffline,
}: SyncSettingsDrawerProps) {
  const isRefined = edition === 'refined';
  return (
    <AegisDrawer
      open={open}
      onClose={onClose}
      size="md"
      variant={isRefined ? 'docked' : 'floating'}
      title="云端情报同步设置与日志"
      subtitle="增量游标同步 · 定时周期（1小时 ~ 7天）· 离线包上传 · 异常告警监控"
      footer={
        <>
          <AegisButton variant="outline" size="sm" onClick={onClose}>
            关闭
          </AegisButton>
          <AegisButton
            variant="primary"
            size="sm"
            loading={syncRunning}
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
            onClick={() => onManualSync('normal')}
          >
            立即增量同步
          </AegisButton>
        </>
      }
    >
      <div className="space-y-6">
        {/* Section 1: 增量同步游标 & 异常测试 */}
        <section className="p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/45 space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-[13px] font-semibold text-[var(--c-text)]">增量游标与健康度</div>
            <span className="text-[11.5px] text-[var(--c-text-muted)]">
              连续失败阈值：
              <strong className="font-mono text-[var(--c-text)]">{consecutiveFailures} / 5</strong>
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-[12px]">
            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)]">
              <div className="text-[11px] text-[var(--c-text-muted)]">当前增量游标</div>
              <div className="mt-1 font-mono text-[12px] font-semibold text-[var(--c-primary-light)] truncate">
                {syncCursor}
              </div>
            </div>
            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)]">
              <div className="text-[11px] text-[var(--c-text-muted)]">最后成功同步时间</div>
              <div className="mt-1 font-mono text-[12px] font-medium text-[var(--c-text)] tabular-nums">
                {lastSuccessSyncAt}
              </div>
            </div>
            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)]">
              <div className="text-[11px] text-[var(--c-text-muted)]">授权生效时间</div>
              <div className="mt-1 font-mono text-[12px] font-medium text-[var(--c-text)] tabular-nums">
                {AUTH_EFFECTIVE_AT}
              </div>
            </div>
          </div>

          <p className="text-[11.5px] text-[var(--c-text-muted)] leading-relaxed">
            规则说明：授权生效后新同步的漏洞自动进入「待排查列表」；授权生效前的历史情报仅保留在「漏洞情报库」。云端已删除的情报在 RGP 标记为「已下线」而不物理删除。
          </p>

          {/* Interactive Exception Scenario Testers */}
          {isRefined ? (
            <details className="pt-2 border-t border-[var(--c-border-light)] group">
              <summary className="text-[11.5px] text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)] cursor-pointer select-none">
                调试工具：异常流程与边界返回模拟
              </summary>
              <div className="mt-2.5 flex flex-wrap items-center gap-2">
                <AegisButton
                  variant="outline"
                  size="xs"
                  onClick={() => onManualSync('partial')}
                >
                  模拟部分成功（格式异常跳过）
                </AegisButton>
                <AegisButton
                  variant="outline"
                  size="xs"
                  onClick={() => onManualSync('failed-5xx')}
                >
                  模拟云端 5xx 失败（保留游标）
                </AegisButton>
                <AegisButton
                  variant="outline"
                  size="xs"
                  onClick={() => onManualSync('empty')}
                >
                  模拟空增量返回
                </AegisButton>
              </div>
            </details>
          ) : (
            <div className="pt-2 border-t border-[var(--c-border-light)] flex flex-wrap items-center gap-2">
              <span className="text-[11px] text-[var(--c-text-muted)] mr-1">异常流程验证：</span>
              <AegisButton
                variant="outline"
                size="xs"
                onClick={() => onManualSync('partial')}
              >
                模拟部分成功（格式异常跳过）
              </AegisButton>
              <AegisButton
                variant="outline"
                size="xs"
                onClick={() => onManualSync('failed-5xx')}
              >
                模拟云端 5xx 失败（保留游标）
              </AegisButton>
              <AegisButton
                variant="outline"
                size="xs"
                onClick={() => onManualSync('empty')}
              >
                模拟空增量返回
              </AegisButton>
            </div>
          )}
        </section>

        {/* Section 2: 定时同步周期配置（1小时 ~ 7天，默认24小时） */}
        <section className="p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <SlidersHorizontal className="w-4 h-4 text-[var(--c-primary-light)]" />
              <div>
                <div className="text-[13px] font-semibold text-[var(--c-text)]">定时同步策略</div>
                <div className="text-[11.5px] text-[var(--c-text-muted)]">
                  支持用户自定义周期：最小 1 小时，最大 7 天（168 小时），默认 24 小时
                </div>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={scheduleEnabled}
              onClick={() => setScheduleEnabled((v) => !v)}
              className={`relative inline-flex h-[22px] w-10 shrink-0 items-center rounded-full p-0.5 transition-colors duration-200 cursor-pointer ${
                scheduleEnabled ? 'bg-[var(--c-primary)]' : 'bg-[var(--c-border-strong)]/70'
              }`}
            >
              <span
                className={`inline-block h-[18px] w-[18px] rounded-full bg-white shadow-[var(--shadow-sm)] transition-transform duration-200 ${
                  scheduleEnabled ? 'translate-x-[18px]' : 'translate-x-0'
                }`}
              />
            </button>
          </div>

          <div className={`grid grid-cols-1 sm:grid-cols-2 gap-3 ${!scheduleEnabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <div>
              <label className="block text-[11.5px] font-medium text-[var(--c-text-muted)] mb-1.5">
                同步周期
              </label>
              <AegisSelect
                value={schedulePreset}
                onChange={(v) => setSchedulePreset(v as typeof schedulePreset)}
                groupLabel="定时同步频率"
                options={[
                  { value: '1h', label: '每 1 小时（最小周期）' },
                  { value: '6h', label: '每 6 小时' },
                  { value: '12h', label: '每 12 小时' },
                  { value: '24h', label: '每 24 小时（默认）' },
                  { value: '72h', label: '每 3 天（72 小时）' },
                  { value: '168h', label: '每 7 天（最大周期）' },
                  { value: 'custom', label: '自定义小时数 (1 ~ 168)' },
                ]}
                className="w-full"
              />
            </div>

            {schedulePreset === 'custom' ? (
              <div>
                <label className="block text-[11.5px] font-medium text-[var(--c-text-muted)] mb-1.5">
                  自定义周期（小时，1–168）
                </label>
                <input
                  type="number"
                  min={1}
                  max={168}
                  value={customHours}
                  onChange={(e) => setCustomHours(e.target.value)}
                  className="w-full h-8 px-3 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[12.5px] font-mono text-[var(--c-text)] focus:outline-none focus:border-[var(--c-primary)]"
                />
              </div>
            ) : (
              <div>
                <label className="block text-[11.5px] font-medium text-[var(--c-text-muted)] mb-1.5">
                  同步来源
                </label>
                <div className="h-8 px-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/65 flex items-center text-[12px] text-[var(--c-text-secondary)]">
                  RGP 云端漏洞情报平台（含 POC / 检测规则）
                </div>
              </div>
            )}
          </div>

          <div className="flex justify-end">
            <AegisButton variant="outline" size="sm" onClick={onSaveSchedule}>
              保存定时策略
            </AegisButton>
          </div>
        </section>

        {/* Section 3: 离线情报包上传（复用统一 AegisUpload） */}
        <section className="p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-3">
          <AegisUpload
            size="sm"
            files={offlineFiles}
            onChange={(next) =>
              setOfflineFiles(
                next.map((f) => ({ ...f, meta: f.meta ?? 'sha256:8a2c4f91...d01e' }))
              )
            }
            accept=".zip,.tar.gz,.json"
            maxSizeMB={200}
            title="离线情报包导入（隔离网 / 专网适用）"
            description="当无法直连云端漏洞情报平台时，可手动上传经签名的离线增量包"
            acceptLabel="支持 .zip / .tar.gz / .json，单包最大 200 MB"
            sampleAction={{
              hint: '快速测试离线导入？',
              label: '载入示例离线包',
              onClick: () =>
                setOfflineFiles([
                  {
                    id: `off-sample-${Date.now()}`,
                    name: 'rgp-cloud-intel-20261130.zip',
                    size: 4823450,
                    sizeLabel: '4.60 MB',
                    extension: '.zip',
                    meta: 'sha256:7c91e3a2...b41f',
                    status: 'ready',
                    progress: 100,
                  },
                ]),
            }}
          />
          {offlineFiles.length > 0 && (
            <div className="flex justify-end">
              <AegisButton
                variant="primary"
                size="sm"
                loading={offlineImporting}
                leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
                onClick={onImportOffline}
              >
                校验并导入离线包
              </AegisButton>
            </div>
          )}
        </section>

        {/* Section 4: 同步日志（同步中 / 同步成功 / 部分成功 / 同步失败） */}
        <section className="space-y-2.5">
          <div className="flex items-center gap-2 text-[13px] font-semibold text-[var(--c-text)]">
            <History className="w-4 h-4 text-[var(--c-primary-light)]" />
            <span>同步日志记录</span>
          </div>
          <div className="rounded-[12px] border border-[var(--c-border)] overflow-hidden divide-y divide-[var(--c-border-light)]">
            {syncLogs.map((log) => {
              const stMeta = SYNC_STATUS_META[log.status];
              return (
                <div key={log.id} className="p-3.5 bg-[var(--c-bg-card)] space-y-1.5 text-[12px]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusPill
                        label={stMeta.label}
                        colorVar={stMeta.colorVar}
                        bgVar={stMeta.bgVar}
                        spinning={log.status === 'syncing'}
                      />
                      <span className="text-[var(--c-text-secondary)] font-medium">
                        {log.mode === 'scheduled'
                          ? '定时同步'
                          : log.mode === 'manual'
                            ? '手动触发'
                            : '离线上传'}
                      </span>
                      <span className="text-[var(--c-text-muted)]">· {log.operator}</span>
                    </div>
                    <span className="font-mono text-[11px] text-[var(--c-text-muted)] tabular-nums">
                      {log.syncedAt} ({log.duration})
                    </span>
                  </div>
                  <p className="text-[12px] text-[var(--c-text-secondary)] leading-relaxed">
                    {log.message}
                  </p>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-[var(--c-text-muted)] tabular-nums">
                    <span>+{log.addedCount} 新增</span>
                    <span>~{log.updatedCount} 更新</span>
                    {log.offlinedCount > 0 && <span>{log.offlinedCount} 已下线</span>}
                    {log.skippedErrorCount > 0 && (
                      <span className="text-[var(--c-warn)]">跳过 {log.skippedErrorCount} 条异常</span>
                    )}
                    <span>游标 → {log.cursorAfter}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>
    </AegisDrawer>
  );
}
