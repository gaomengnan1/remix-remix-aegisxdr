import React, { useEffect, useId, useMemo, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Layers,
  Network,
  Radar,
  RotateCcw,
  Save,
  ShieldBan,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import {
  HistoryRetentionDays,
  INITIAL_NDR_ENGINE_CONFIG,
  NDR_INTERFACE_OPTIONS,
  NdrEngineConfig,
} from '../../data/threatModuleData';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisInput,
  AegisSelect,
  AegisSwitch,
} from '../ui';
import { AgentManagementView } from './AgentManagementView';
import { ComponentMonitorView } from './ComponentMonitorView';
import { ComponentShowcaseView } from './ComponentShowcaseView';
import { GeneralConfigView } from './GeneralConfigView';
import { HawkManagementView } from './HawkManagementView';
import { ModelManagementView } from './ModelManagementView';
import { OperationLogsView } from './OperationLogsView';
import { SystemStatusView } from './SystemStatusView';
import { UserManagementView } from './UserManagementView';

interface ConfigViewProps {
  activeSubId: SecondaryMenuId;
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

const CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

export function ConfigView({ activeSubId, onNavigate }: ConfigViewProps) {
  const {
    engineConfig,
    updateEngineConfig,
    returnToThreatSub,
    setReturnToThreatSub,
    pushToast,
  } = useThreatEngine();

  // NDR Engine Config draft synced with context
  const [draft, setDraft] = useState<NdrEngineConfig>(engineConfig);

  useEffect(() => {
    setDraft(engineConfig);
  }, [engineConfig]);

  const cidrCount = useMemo(
    () =>
      draft.protectedCidrs
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean).length,
    [draft.protectedCidrs]
  );

  const isDirty = useMemo(
    () =>
      draft.protectedCidrs !== engineConfig.protectedCidrs ||
      draft.scanDetectionEnabled !== engineConfig.scanDetectionEnabled ||
      draft.globalBlockEnabled !== engineConfig.globalBlockEnabled ||
      draft.vlanEnabled !== engineConfig.vlanEnabled ||
      draft.gatewayMac !== engineConfig.gatewayMac ||
      draft.blockInterface !== engineConfig.blockInterface ||
      draft.blockSubnet !== engineConfig.blockSubnet ||
      draft.captureInterface !== engineConfig.captureInterface ||
      draft.historyRetentionDays !== engineConfig.historyRetentionDays ||
      draft.verticalScan.windowSec !== engineConfig.verticalScan.windowSec ||
      draft.verticalScan.threshold !== engineConfig.verticalScan.threshold ||
      draft.verticalScan.alertName !== engineConfig.verticalScan.alertName ||
      draft.horizontalScan.windowSec !== engineConfig.horizontalScan.windowSec ||
      draft.horizontalScan.threshold !== engineConfig.horizontalScan.threshold ||
      draft.horizontalScan.alertName !== engineConfig.horizontalScan.alertName,
    [draft, engineConfig]
  );

  if (activeSubId === 'system-status') {
    return <SystemStatusView onNavigate={onNavigate} />;
  }

  if (activeSubId === 'component-monitor') {
    return <ComponentMonitorView />;
  }

  if (activeSubId === 'general-config') {
    return <GeneralConfigView />;
  }

  if (activeSubId === 'model-management') {
    return <ModelManagementView />;
  }

  if (activeSubId === 'user-management') {
    return <UserManagementView />;
  }

  if (activeSubId === 'operation-logs') {
    return <OperationLogsView />;
  }

  if (activeSubId === 'ui-kit') {
    return <ComponentShowcaseView />;
  }

  if (activeSubId === 'agent-management') {
    return <AgentManagementView />;
  }

  if (activeSubId === 'hawk-management') {
    return <HawkManagementView />;
  }

  const handleAutoDetectConfig = () => {
    setDraft((prev) => ({
      ...prev,
      protectedCidrs: INITIAL_NDR_ENGINE_CONFIG.protectedCidrs,
      gatewayMac: INITIAL_NDR_ENGINE_CONFIG.gatewayMac,
      blockInterface: NDR_INTERFACE_OPTIONS[1],
      blockSubnet: INITIAL_NDR_ENGINE_CONFIG.blockSubnet,
      captureInterface: NDR_INTERFACE_OPTIONS[0],
    }));
    pushToast('info', '已完成网络参数自动探测填充', '请核对阻断口、采集口及网关 MAC 后点击保存');
  };

  const handleSaveEngineConfig = () => {
    updateEngineConfig(draft);
  };

  const handleResetDraft = () => {
    setDraft(engineConfig);
    pushToast('info', '已还原未保存的修改', '当前表单已恢复至上次保存的引擎配置');
  };

  const navigateBackToThreat = () => {
    if (!returnToThreatSub || !onNavigate) return;
    const raw = returnToThreatSub;
    setReturnToThreatSub(null);
    if (raw === 'detection-rules') {
      onNavigate('objects', 'detection-rules');
      return;
    }
    const target =
      raw === 'scan-defense' || raw === 'threat-detection' ? 'alert-logs' : raw;
    onNavigate('risk-governance', target);
  };

  const returnLabel =
    returnToThreatSub === 'alert-logs' ||
    returnToThreatSub === 'scan-defense' ||
    returnToThreatSub === 'threat-detection'
      ? '返回威胁告警'
      : returnToThreatSub === 'detection-rules'
      ? '返回检测规则库'
      : returnToThreatSub === 'block-logs' ||
        returnToThreatSub === 'block-logs-policy' ||
        returnToThreatSub === 'block-logs-ndr'
      ? '返回阻断日志'
      : null;

  const cidrTextareaId = useId();
  const cidrCharCount = draft.protectedCidrs.length;

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      <PageHeader
        title="引擎配置"
        meta={
          <div className="flex flex-wrap items-center gap-2.5 text-[11.5px]">
            <span className="inline-flex items-center gap-1.5 font-medium text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>流量服务在线</span>
            </span>
            <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
              ·
            </span>
            <span className="font-mono tabular-nums text-slate-400 dark:text-slate-500">
              上次同步：{engineConfig.updatedAt}
            </span>
            {isDirty && (
              <>
                <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                  ·
                </span>
                <span className="inline-flex items-center gap-1 font-medium text-amber-600 dark:text-amber-400">
                  <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                  <span>有未保存变更</span>
                </span>
              </>
            )}
          </div>
        }
        subtitle="配置旁路采集与阻断接口参数，控制扫描行为检测及网络层拦截策略"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {returnLabel && onNavigate && (
              <AegisButton
                variant="default"
                size="default"
                leftIcon={<ArrowLeft className="w-3.5 h-3.5" />}
                onClick={navigateBackToThreat}
              >
                {returnLabel}
              </AegisButton>
            )}
            {isDirty && (
              <AegisButton
                variant="default"
                size="default"
                leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                onClick={handleResetDraft}
              >
                还原修改
              </AegisButton>
            )}
            <AegisButton
              variant="default"
              size="default"
              leftIcon={<Sparkles className="w-3.5 h-3.5" />}
              onClick={handleAutoDetectConfig}
            >
              自动配置
            </AegisButton>
            <AegisButton
              variant="primary"
              size="default"
              leftIcon={<Save className="w-3.5 h-3.5" />}
              onClick={handleSaveEngineConfig}
            >
              保存并同步引擎
            </AegisButton>
            {returnLabel && onNavigate && (
              <AegisButton
                variant="default"
                size="default"
                onClick={() => {
                  handleSaveEngineConfig();
                  navigateBackToThreat();
                }}
              >
                保存并{returnLabel}
              </AegisButton>
            )}
          </div>
        }
      />

      {/* 第一行：三大核心运行开关横向统一条，直观掌控引擎拦截与检测总闸 */}
      <section
        className={`${CARD_SURFACE} shrink-0 grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-200/75 dark:divide-white/[0.07] overflow-hidden`}
      >
        <div className="px-4 py-3 flex items-center gap-3">
          <div
            className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 border transition-colors ${
              draft.scanDetectionEnabled
                ? 'bg-violet-500/10 border-violet-500/20 text-violet-600 dark:text-violet-300'
                : 'bg-slate-100/80 dark:bg-white/[0.04] border-slate-200/70 dark:border-white/[0.07] text-slate-400'
            }`}
          >
            <Radar className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <AegisSwitch
              label="扫描行为检测"
              description="命中垂直/水平规则即标记恶意 IP 并告警"
              checked={draft.scanDetectionEnabled}
              onChange={(checked) =>
                setDraft((prev) => ({ ...prev, scanDetectionEnabled: checked }))
              }
            />
          </div>
        </div>

        <div className="px-4 py-3 flex items-center gap-3">
          <div
            className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 border transition-colors ${
              draft.globalBlockEnabled
                ? 'bg-violet-500/10 border-violet-500/20 text-violet-600 dark:text-violet-300'
                : 'bg-slate-100/80 dark:bg-white/[0.04] border-slate-200/70 dark:border-white/[0.07] text-slate-400'
            }`}
          >
            <ShieldBan className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <AegisSwitch
              label="全局阻断"
              description="开启后执行 RST 模拟阻断与 Drop 封禁"
              checked={draft.globalBlockEnabled}
              onChange={(checked) =>
                setDraft((prev) => ({ ...prev, globalBlockEnabled: checked }))
              }
            />
          </div>
        </div>

        <div className="px-4 py-3 flex items-center gap-3">
          <div
            className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 border transition-colors ${
              draft.vlanEnabled
                ? 'bg-violet-500/10 border-violet-500/20 text-violet-600 dark:text-violet-300'
                : 'bg-slate-100/80 dark:bg-white/[0.04] border-slate-200/70 dark:border-white/[0.07] text-slate-400'
            }`}
          >
            <Layers className="w-4 h-4" />
          </div>
          <div className="flex-1 min-w-0">
            <AegisSwitch
              label="VLAN 透传"
              description="保留并透传 802.1Q VLAN 标签封装"
              checked={draft.vlanEnabled}
              onChange={(checked) =>
                setDraft((prev) => ({ ...prev, vlanEnabled: checked }))
              }
            />
          </div>
        </div>
      </section>

      {/* 第二行：7 / 5 等高双卡主工作区（左：基础网络配置，右：扫描行为检测规则） */}
      <div className="flex-1 min-h-0 lg:max-h-[620px] grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* ==================== 左栏（7列）：基础网络配置 ==================== */}
        <section
          className={`${CARD_SURFACE} lg:col-span-7 flex flex-col min-h-0 overflow-hidden`}
        >
          <div className="shrink-0 px-5 py-2.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <Network className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
              <h2 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                基础网络配置
              </h2>
              <span className="text-slate-300 dark:text-slate-600 hidden sm:inline" aria-hidden="true">
                ·
              </span>
              <span className="text-[12px] text-slate-500 dark:text-slate-400 truncate hidden sm:inline">
                防护网段与旁路接口参数
              </span>
            </div>
            <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
              已配置{' '}
              <strong className="font-semibold text-slate-800 dark:text-slate-100">
                {cidrCount}
              </strong>{' '}
              条网段
            </span>
          </div>

          <div className="flex-1 min-h-0 p-4 flex flex-col gap-3">
            {/* 上部：防护目标范围 CIDR 文本域（随视口平滑伸缩，内部滚动） */}
            <div className="flex-1 min-h-[116px] flex flex-col gap-1.5">
              <div className="flex items-center justify-between gap-2 shrink-0">
                <label
                  htmlFor={cidrTextareaId}
                  className="text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  防护目标范围<span className="text-rose-500 ml-0.5">*</span>
                </label>
                <span className="text-[11px] text-slate-400 dark:text-slate-500">
                  每行填写一个 IPv4 CIDR 网段
                </span>
              </div>

              <div className="relative flex-1 min-h-0 flex flex-col rounded-xl border transition-colors bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 hover:border-slate-300 dark:hover:border-slate-600 focus-within:border-violet-500 dark:focus-within:border-violet-400">
                <textarea
                  id={cidrTextareaId}
                  maxLength={500}
                  placeholder="每行输入一个防护网段 CIDR，例如 10.0.0.0/8"
                  value={draft.protectedCidrs}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, protectedCidrs: e.target.value }))
                  }
                  className="flex-1 min-h-[82px] w-full bg-transparent px-3.5 py-2.5 pb-6 font-mono text-[12.5px] leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none resize-none overflow-y-auto workspace-scroll"
                />
                <div className="absolute right-3 bottom-1.5 pointer-events-none">
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      cidrCharCount >= 500
                        ? 'text-rose-500 dark:text-rose-400 font-medium'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {cidrCharCount} / 500
                  </span>
                </div>
              </div>

              <p className="shrink-0 text-[11px] text-slate-400 dark:text-slate-500 leading-snug">
                匹配网段内的内网流量将实时纳入扫描检测与旁路阻断保护。
              </p>
            </div>

            {/* 下部：旁路接口、网关与日志留存（整齐 2 列对齐） */}
            <div className="shrink-0 pt-3 border-t border-slate-200/70 dark:border-white/[0.07] space-y-2.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <AegisSelect
                  label="采集口地址"
                  required
                  variant="standard"
                  value={draft.captureInterface}
                  onChange={(v) => setDraft((prev) => ({ ...prev, captureInterface: v }))}
                  options={NDR_INTERFACE_OPTIONS.map((opt) => ({ value: opt, label: opt }))}
                />
                <AegisSelect
                  label="阻断口地址"
                  required
                  variant="standard"
                  value={draft.blockInterface}
                  onChange={(v) => setDraft((prev) => ({ ...prev, blockInterface: v }))}
                  options={NDR_INTERFACE_OPTIONS.map((opt) => ({ value: opt, label: opt }))}
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <AegisInput
                  label="网关 MAC 地址"
                  required
                  placeholder="例如：4c:71:0c:58:7a:f9"
                  value={draft.gatewayMac}
                  onChange={(e) => setDraft((prev) => ({ ...prev, gatewayMac: e.target.value }))}
                />
                <AegisInput
                  label="阻断口子网"
                  required
                  placeholder="例如：10.10.222.0/24"
                  value={draft.blockSubnet}
                  onChange={(e) => setDraft((prev) => ({ ...prev, blockSubnet: e.target.value }))}
                />
              </div>

              <div className="pt-2 border-t border-slate-200/60 dark:border-white/[0.06] grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
                <div className="sm:col-span-6">
                  <AegisSelect
                    label="历史日志保留时间"
                    variant="standard"
                    value={String(draft.historyRetentionDays)}
                    onChange={(v) =>
                      setDraft((prev) => ({
                        ...prev,
                        historyRetentionDays: Number(v) as HistoryRetentionDays,
                      }))
                    }
                    options={[
                      { value: '180', label: '180 天（默认）' },
                      { value: '210', label: '210 天' },
                      { value: '240', label: '240 天' },
                      { value: '270', label: '270 天' },
                    ]}
                  />
                </div>
                <p className="sm:col-span-6 text-[11px] leading-relaxed text-slate-400 dark:text-slate-500 pb-0.5">
                  控制探测与告警历史留痕周期（180–270 天），满足等保审计要求。
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* ==================== 右栏（5列）：扫描行为检测规则（上下均分，与左卡等高） ==================== */}
        <section
          className={`${CARD_SURFACE} lg:col-span-5 flex flex-col min-h-0 overflow-hidden`}
        >
          <div className="shrink-0 px-5 py-2.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
              <h2 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                扫描行为检测规则
              </h2>
            </div>
            <span
              className={`text-[12px] font-medium ${
                draft.scanDetectionEnabled
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-slate-400 dark:text-slate-500'
              }`}
            >
              {draft.scanDetectionEnabled ? '检测已启用' : '检测已关闭（规则暂不生效）'}
            </span>
          </div>

          <div
            className={`flex-1 min-h-0 flex flex-col lg:grid lg:grid-rows-2 divide-y divide-slate-200/75 dark:divide-white/[0.07] transition-opacity ${
              draft.scanDetectionEnabled ? 'opacity-100' : 'opacity-60'
            }`}
          >
            {/* 上半：垂直扫描配置 */}
            <div className="px-4 py-3 flex flex-col justify-center gap-2">
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">
                  垂直扫描配置
                </h3>
                <span className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
                  单源 IP 探测多端口
                </span>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <AegisInput
                  label="时间窗口（秒）"
                  type="number"
                  min={1}
                  value={String(draft.verticalScan.windowSec)}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      verticalScan: {
                        ...prev.verticalScan,
                        windowSec: Math.max(1, Number(e.target.value) || 1),
                      },
                    }))
                  }
                />
                <AegisInput
                  label="阈值（端口数）"
                  type="number"
                  min={1}
                  value={String(draft.verticalScan.threshold)}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      verticalScan: {
                        ...prev.verticalScan,
                        threshold: Math.max(1, Number(e.target.value) || 1),
                      },
                    }))
                  }
                />
              </div>

              <AegisInput
                label="告警名称"
                required
                value={draft.verticalScan.alertName}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    verticalScan: { ...prev.verticalScan, alertName: e.target.value },
                  }))
                }
              />

              <p className="px-3 py-1.5 rounded-lg bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/65 dark:border-white/[0.06] text-[11px] text-slate-500 dark:text-slate-400 truncate">
                触发条件：
                <span className="font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200">
                  {draft.verticalScan.windowSec}s
                </span>{' '}
                内探测 &gt;{' '}
                <span className="font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200">
                  {draft.verticalScan.threshold}
                </span>{' '}
                个端口 →「{draft.verticalScan.alertName || '未命名告警'}」
              </p>
            </div>

            {/* 下半：水平扫描配置 */}
            <div className="px-4 py-3 flex flex-col justify-center gap-2">
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">
                  水平扫描配置
                </h3>
                <span className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
                  单源 IP 探测多主机
                </span>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <AegisInput
                  label="时间窗口（秒）"
                  type="number"
                  min={1}
                  value={String(draft.horizontalScan.windowSec)}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      horizontalScan: {
                        ...prev.horizontalScan,
                        windowSec: Math.max(1, Number(e.target.value) || 1),
                      },
                    }))
                  }
                />
                <AegisInput
                  label="阈值（IP 数）"
                  type="number"
                  min={1}
                  value={String(draft.horizontalScan.threshold)}
                  onChange={(e) =>
                    setDraft((prev) => ({
                      ...prev,
                      horizontalScan: {
                        ...prev.horizontalScan,
                        threshold: Math.max(1, Number(e.target.value) || 1),
                      },
                    }))
                  }
                />
              </div>

              <AegisInput
                label="告警名称"
                required
                value={draft.horizontalScan.alertName}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    horizontalScan: { ...prev.horizontalScan, alertName: e.target.value },
                  }))
                }
              />

              <p className="px-3 py-1.5 rounded-lg bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/65 dark:border-white/[0.06] text-[11px] text-slate-500 dark:text-slate-400 truncate">
                触发条件：
                <span className="font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200">
                  {draft.horizontalScan.windowSec}s
                </span>{' '}
                内探测 &gt;{' '}
                <span className="font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200">
                  {draft.horizontalScan.threshold}
                </span>{' '}
                个主机 →「{draft.horizontalScan.alertName || '未命名告警'}」
              </p>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
