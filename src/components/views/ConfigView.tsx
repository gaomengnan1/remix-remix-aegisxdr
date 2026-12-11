import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  Network,
  Radar,
  RotateCcw,
  Save,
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
  AegisTextarea,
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

  const capturePortShort = draft.captureInterface.split('|')[0]?.trim() || draft.captureInterface;
  const blockPortShort = draft.blockInterface.split('|')[0]?.trim() || draft.blockInterface;

  return (
    <div className="space-y-4 pb-16">
      <PageHeader
        title="引擎配置"
        meta={
          <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
            <span>流量服务在线</span>
          </span>
        }
        subtitle="配置阻断策略执行参数，控制扫描行为检测、全局阻断开关及网络层拦截行为"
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
              保存配置
            </AegisButton>
          </div>
        }
      />

      {/* 主体 8 / 4 非对称两栏布局：左侧网络与检测规则，右侧引擎运行态与防护开关 */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* ==================== 左栏（8列）：基础网络配置 + 扫描行为检测规则 ==================== */}
        <div className="xl:col-span-8 space-y-5">
          {/* 卡片 1：基础网络与防护范围 */}
          <section className={`${CARD_SURFACE} overflow-hidden`}>
            <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Network className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                  基础网络配置
                </h2>
                <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                  ·
                </span>
                <span className="text-[12px] text-slate-500 dark:text-slate-400">
                  防护目标网段、旁路采集与阻断接口参数
                </span>
              </div>
              <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400">
                已配置 <strong className="font-semibold text-slate-800 dark:text-slate-100">{cidrCount}</strong> 条网段
              </span>
            </div>

            <div className="p-5 space-y-5">
              {/* 分区 A：防护目标范围 */}
              <div className="space-y-1.5">
                <AegisTextarea
                  label="防护目标范围"
                  required
                  rows={4}
                  placeholder="每行输入一个防护网段 CIDR，例如 10.0.0.0/8"
                  value={draft.protectedCidrs}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, protectedCidrs: e.target.value }))
                  }
                />
                <p className="text-[11.5px] text-slate-400 dark:text-slate-500">
                  每行填写一个 IPv4 CIDR 网段，匹配范围内的内网流量将纳入实时威胁检测与阻断保护。
                </p>
              </div>

              {/* 分区 B：接口与网关参数（2×2 整齐网格） */}
              <div className="pt-5 border-t border-slate-200/70 dark:border-white/[0.07] space-y-3.5">
                <div className="text-[12.5px] font-semibold text-slate-700 dark:text-slate-200">
                  网络接口与网关参数
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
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
              </div>

              {/* 分区 C：历史日志留存 */}
              <div className="pt-5 border-t border-slate-200/70 dark:border-white/[0.07] grid grid-cols-1 md:grid-cols-12 gap-4 items-center">
                <div className="md:col-span-5">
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
                <p className="md:col-span-7 md:pt-5 text-[12px] leading-relaxed text-slate-500 dark:text-slate-400">
                  控制扫描探测与威胁告警历史日志的留存周期（180–270 天），满足等保合规审计留痕要求。
                </p>
              </div>
            </div>
          </section>

          {/* 卡片 2：扫描行为检测规则（单卡双列中线分隔，紧凑统一） */}
          <section className={`${CARD_SURFACE} overflow-hidden`}>
            <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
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
              className={`grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-slate-200/75 dark:divide-white/[0.07] transition-opacity ${
                draft.scanDetectionEnabled ? 'opacity-100' : 'opacity-60'
              }`}
            >
              {/* 左半：垂直扫描配置 */}
              <div className="p-5 space-y-4">
                <div>
                  <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white">
                    垂直扫描配置
                  </h3>
                  <p className="mt-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                    单源 IP 在时间窗口内探测目的端口变化数超过阈值时触发
                  </p>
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

                <p className="pt-1 text-[11.5px] text-slate-400 dark:text-slate-500">
                  触发条件：
                  <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    {draft.verticalScan.windowSec}s
                  </span>{' '}
                  内探测超过{' '}
                  <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    {draft.verticalScan.threshold}
                  </span>{' '}
                  个端口 → 触发「{draft.verticalScan.alertName || '未命名告警'}」
                </p>
              </div>

              {/* 右半：水平扫描配置 */}
              <div className="p-5 space-y-4">
                <div>
                  <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white">
                    水平扫描配置
                  </h3>
                  <p className="mt-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                    单源 IP 在时间窗口内探测不同目的 IP 数超过阈值时触发
                  </p>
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

                <p className="pt-1 text-[11.5px] text-slate-400 dark:text-slate-500">
                  触发条件：
                  <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    {draft.horizontalScan.windowSec}s
                  </span>{' '}
                  内探测超过{' '}
                  <span className="font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    {draft.horizontalScan.threshold}
                  </span>{' '}
                  个主机 → 触发「{draft.horizontalScan.alertName || '未命名告警'}」
                </p>
              </div>
            </div>
          </section>
        </div>

        {/* ==================== 右栏（4列，吸顶）：引擎状态、防护开关与配置摘要 ==================== */}
        <aside className="xl:col-span-4 xl:sticky xl:top-4 space-y-4">
          <section className={`${CARD_SURFACE} overflow-hidden`}>
            {/* 服务在线态顶栏 */}
            <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] space-y-1">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Radar className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                  <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                    策略开关与运行态
                  </h2>
                </div>
                <span className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                  <span>NDR 在线</span>
                </span>
              </div>
              <div className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                上次同步：{engineConfig.updatedAt}
              </div>
            </div>

            {/* 竖排三开关：标签与开关紧邻，避免宽屏错位 */}
            <div className="divide-y divide-slate-200/70 dark:divide-white/[0.07]">
              <div className="px-5 py-4">
                <AegisSwitch
                  label="扫描行为检测"
                  description="命中垂直/水平规则即标记恶意 IP 并告警"
                  checked={draft.scanDetectionEnabled}
                  onChange={(checked) =>
                    setDraft((prev) => ({ ...prev, scanDetectionEnabled: checked }))
                  }
                />
              </div>
              <div className="px-5 py-4">
                <AegisSwitch
                  label="全局阻断"
                  description="开启后执行 RST 模拟阻断与 Drop 封禁"
                  checked={draft.globalBlockEnabled}
                  onChange={(checked) =>
                    setDraft((prev) => ({ ...prev, globalBlockEnabled: checked }))
                  }
                />
              </div>
              <div className="px-5 py-4">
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

            {/* 当前配置摘要与保存动作 */}
            <div className="px-5 py-4 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02] space-y-4">
              <dl className="space-y-2 text-[12px]">
                <div className="flex items-center justify-between gap-3">
                  <dt className="text-slate-400 dark:text-slate-500 shrink-0">防护网段</dt>
                  <dd className="font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200">
                    {cidrCount} 条 CIDR
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <dt className="text-slate-400 dark:text-slate-500 shrink-0">采集口</dt>
                  <dd className="font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate">
                    {capturePortShort}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <dt className="text-slate-400 dark:text-slate-500 shrink-0">阻断口</dt>
                  <dd className="font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate">
                    {blockPortShort}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <dt className="text-slate-400 dark:text-slate-500 shrink-0">日志留存</dt>
                  <dd className="font-mono tabular-nums text-slate-700 dark:text-slate-200">
                    {draft.historyRetentionDays} 天
                  </dd>
                </div>
              </dl>

              <div className="pt-3 border-t border-slate-200/65 dark:border-white/[0.06] space-y-2.5">
                <div className="flex items-center justify-between gap-2 text-[11.5px]">
                  <span
                    className={
                      isDirty
                        ? 'font-medium text-amber-600 dark:text-amber-400'
                        : 'text-slate-400 dark:text-slate-500'
                    }
                  >
                    {isDirty ? '有未保存的参数变更' : '配置已与引擎策略同步'}
                  </span>
                  {isDirty && (
                    <button
                      type="button"
                      onClick={handleResetDraft}
                      className="inline-flex items-center gap-1 font-medium text-slate-500 hover:text-violet-600 dark:text-slate-400 dark:hover:text-violet-300 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <RotateCcw className="w-3 h-3" />
                      <span>还原</span>
                    </button>
                  )}
                </div>

                <div className="flex flex-col gap-2">
                  <AegisButton
                    variant="primary"
                    className="w-full justify-center"
                    leftIcon={<Save className="w-3.5 h-3.5" />}
                    onClick={handleSaveEngineConfig}
                  >
                    保存并同步引擎
                  </AegisButton>
                  {returnLabel && onNavigate && (
                    <AegisButton
                      variant="default"
                      className="w-full justify-center"
                      onClick={() => {
                        handleSaveEngineConfig();
                        navigateBackToThreat();
                      }}
                    >
                      保存并{returnLabel}
                    </AegisButton>
                  )}
                </div>
              </div>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
