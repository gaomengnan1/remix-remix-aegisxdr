import React, { useEffect, useState } from 'react';
import { ArrowLeft, Sparkles } from 'lucide-react';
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

  return (
    <div className="space-y-5">
      <PageHeader
        title="引擎配置"
        subtitle="配置阻断策略执行参数，控制扫描行为检测、全局阻断开关及网络层拦截行为"
        actions={
          <div className="flex items-center gap-2">
            {returnLabel && onNavigate && (
              <AegisButton
                variant="default"
                leftIcon={<ArrowLeft className="w-3.5 h-3.5" />}
                onClick={() => {
                  const raw = returnToThreatSub!;
                  setReturnToThreatSub(null);
                  if (raw === 'detection-rules') {
                    onNavigate('objects', 'detection-rules');
                    return;
                  }
                  const target =
                    raw === 'scan-defense' || raw === 'threat-detection' ? 'alert-logs' : raw;
                  onNavigate('risk-governance', target);
                }}
              >
                {returnLabel}
              </AegisButton>
            )}
            <AegisButton
              variant="default"
              leftIcon={<Sparkles className="w-3.5 h-3.5" />}
              onClick={handleAutoDetectConfig}
            >
              自动配置
            </AegisButton>
          </div>
        }
      />

      {/* 基础配置面板 */}
      <div className="rounded-2xl bg-white/85 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/75 dark:border-white/[0.08] pb-3">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              基础配置
            </h2>
            <span className="text-slate-300 dark:text-slate-600">·</span>
            <span className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-emerald-600 dark:text-emerald-400">
              <span className="w-2 h-2 rounded-full bg-emerald-500" />
              <span>NDR 流量服务：在线</span>
            </span>
          </div>
          <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
            上次同步：{engineConfig.updatedAt}
          </span>
        </div>

        <AegisTextarea
          label="防护目标范围"
          required
          rows={5}
          placeholder="每行输入一个防护网段 CIDR，例如 10.0.0.0/8"
          value={draft.protectedCidrs}
          onChange={(e) => setDraft((prev) => ({ ...prev, protectedCidrs: e.target.value }))}
        />

        {/* 三开关：扫描行为检测 / 全局阻断 / VLAN */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 p-4 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.08]">
          <AegisSwitch
            label="扫描行为检测"
            description="命中垂直/水平规则即标记恶意 IP 并告警"
            checked={draft.scanDetectionEnabled}
            onChange={(checked) =>
              setDraft((prev) => ({ ...prev, scanDetectionEnabled: checked }))
            }
          />
          <AegisSwitch
            label="全局阻断"
            description="开启后执行 RST 模拟阻断与 Drop 封禁"
            checked={draft.globalBlockEnabled}
            onChange={(checked) =>
              setDraft((prev) => ({ ...prev, globalBlockEnabled: checked }))
            }
          />
          <AegisSwitch
            label="VLAN"
            description="保留并透传 802.1Q VLAN 标签封装"
            checked={draft.vlanEnabled}
            onChange={(checked) => setDraft((prev) => ({ ...prev, vlanEnabled: checked }))}
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <AegisInput
            label="网关 MAC 地址"
            required
            placeholder="例如：4c:71:0c:58:7a:f9"
            value={draft.gatewayMac}
            onChange={(e) => setDraft((prev) => ({ ...prev, gatewayMac: e.target.value }))}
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
            label="阻断口子网"
            required
            placeholder="例如：10.10.222.0/24"
            value={draft.blockSubnet}
            onChange={(e) => setDraft((prev) => ({ ...prev, blockSubnet: e.target.value }))}
          />
          <AegisSelect
            label="采集口地址"
            required
            variant="standard"
            value={draft.captureInterface}
            onChange={(v) => setDraft((prev) => ({ ...prev, captureInterface: v }))}
            options={NDR_INTERFACE_OPTIONS.map((opt) => ({ value: opt, label: opt }))}
          />
        </div>

        <div className="pt-4 border-t border-slate-200/75 dark:border-white/[0.08] grid grid-cols-1 md:grid-cols-2 gap-4 items-center">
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
          <p className="text-xs text-slate-500 dark:text-slate-400 md:pt-5">
            控制扫描探测与威胁告警历史日志的留存周期（180–270 天），满足等保合规审计要求。
          </p>
        </div>
      </div>

      {/* 垂直扫描配置 & 水平扫描配置 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-2xl bg-white/85 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-5 space-y-4">
          <div className="border-b border-slate-200/75 dark:border-white/[0.08] pb-2.5">
            <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              垂直扫描配置
            </h3>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              单源 IP 在时间窗口内探测目的端口变化数超过阈值时触发
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <AegisInput
              label="时间（秒）"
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
        </div>

        <div className="rounded-2xl bg-white/85 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-5 space-y-4">
          <div className="border-b border-slate-200/75 dark:border-white/[0.08] pb-2.5">
            <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              水平扫描配置
            </h3>
            <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
              单源 IP 在时间窗口内探测不同目的 IP 数超过阈值时触发
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <AegisInput
              label="时间（秒）"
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
        </div>
      </div>

      {/* 底部保存动作栏 */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <p className="text-xs text-slate-500 dark:text-slate-400">
          保存后将实时同步至威胁检测与扫描防护引擎策略
        </p>
        <div className="flex items-center gap-2.5">
          {returnLabel && onNavigate && (
            <AegisButton
              variant="default"
              onClick={() => {
                handleSaveEngineConfig();
                const raw = returnToThreatSub!;
                setReturnToThreatSub(null);
                if (raw === 'detection-rules') {
                  onNavigate('objects', 'detection-rules');
                  return;
                }
                const target =
                  raw === 'scan-defense' || raw === 'threat-detection' ? 'alert-logs' : raw;
                onNavigate('risk-governance', target);
              }}
            >
              保存并{returnLabel}
            </AegisButton>
          )}
          <AegisButton variant="primary" onClick={handleSaveEngineConfig}>
            保存配置
          </AegisButton>
        </div>
      </div>
    </div>
  );
}
