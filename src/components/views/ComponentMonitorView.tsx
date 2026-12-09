import React, { useState } from 'react';
import {
  Check,
  Copy,
  RefreshCw,
  ScanSearch,
  Settings2,
  ShieldCheck,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisButton, AegisInput, AegisModal, AegisSwitch } from '../ui';

type ComponentHealth = '正常' | '异常' | '检查中';

interface MonitoredComponent {
  id: 'nsfocus-rsas' | 'vuln-scanner';
  name: string;
  subtitle: string;
  status: ComponentHealth;
  enabled: boolean;
  keyValue: string;
  version: string;
  endpoint: string;
  lastCheckedAt: string;
}

function nowTimeStr() {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(
    d.getMinutes()
  )}:${p(d.getSeconds())}`;
}

const CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

export function ComponentMonitorView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();

  const [components, setComponents] = useState<MonitoredComponent[]>([
    {
      id: 'nsfocus-rsas',
      name: '绿盟漏扫',
      subtitle: '绿盟 RSAS 对接',
      status: '正常',
      enabled: true,
      keyValue: '-',
      version: '-',
      endpoint: '-',
      lastCheckedAt: '2026-12-09 09:40:12',
    },
    {
      id: 'vuln-scanner',
      name: '漏洞扫描器',
      subtitle: '内置自研脆弱性扫描引擎',
      status: '正常',
      enabled: true,
      keyValue: '2897c172-ff9b-49b7-8ebe-902faeea7a98',
      version: '-',
      endpoint: 'https://10.10.10.12',
      lastCheckedAt: '2026-12-09 09:41:05',
    },
  ]);

  const [checkingAll, setCheckingAll] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [editingComp, setEditingComp] = useState<MonitoredComponent | null>(null);
  const [formState, setFormState] = useState({
    keyValue: '',
    version: '',
    endpoint: '',
    enabled: true,
  });

  const handleCheckOne = (id: MonitoredComponent['id']) => {
    const target = components.find((c) => c.id === id);
    if (!target || target.status === '检查中') return;

    setComponents((prev) =>
      prev.map((c) => (c.id === id ? { ...c, status: '检查中' } : c))
    );

    window.setTimeout(() => {
      const nextStatus: ComponentHealth = target.enabled ? '正常' : '异常';
      const stamp = nowTimeStr();

      setComponents((prev) =>
        prev.map((c) =>
          c.id === id
            ? {
                ...c,
                status: nextStatus,
                lastCheckedAt: stamp,
              }
            : c
        )
      );

      addLog({
        module: '组件监控',
        action: '检查组件状态',
        target: target.name,
        result: nextStatus === '正常' ? '成功' : '失败',
        detail:
          nextStatus === '正常'
            ? `${target.name} 状态检查正常`
            : `${target.name} 当前未启用或接入地址异常`,
      });

      pushToast({
        tone: nextStatus === '正常' ? 'success' : 'warning',
        title: `${target.name} 状态检查完成`,
        description: nextStatus === '正常' ? '组件运行正常' : '组件未启用或连接异常，请核对配置',
      });
    }, 480);
  };

  const handleCheckAll = () => {
    if (checkingAll) return;
    setCheckingAll(true);
    setComponents((prev) => prev.map((c) => ({ ...c, status: '检查中' })));

    window.setTimeout(() => {
      const stamp = nowTimeStr();
      setComponents((prev) =>
        prev.map((c) => ({
          ...c,
          status: c.enabled ? '正常' : '异常',
          lastCheckedAt: stamp,
        }))
      );
      setCheckingAll(false);
      addLog({
        module: '组件监控',
        action: '全部组件探活',
        target: '绿盟漏扫 / 漏洞扫描器',
        detail: '批量执行漏洞扫描组件状态检查完成',
      });
      pushToast({
        tone: 'success',
        title: '全部组件状态检查完成',
        description: '已刷新绿盟漏扫与漏洞扫描器在线状态',
      });
    }, 560);
  };

  const openEditModal = (comp: MonitoredComponent) => {
    setEditingComp(comp);
    setFormState({
      keyValue: comp.keyValue,
      version: comp.version,
      endpoint: comp.endpoint,
      enabled: comp.enabled,
    });
  };

  const handleSaveConfig = () => {
    if (!editingComp) return;
    const prevComp = editingComp;
    const nextStatus: ComponentHealth = formState.enabled ? '正常' : '异常';
    const stamp = nowTimeStr();

    setComponents((prev) =>
      prev.map((c) =>
        c.id === prevComp.id
          ? {
              ...c,
              keyValue: formState.keyValue.trim() || '-',
              version: formState.version.trim() || '-',
              endpoint: formState.endpoint.trim() || '-',
              enabled: formState.enabled,
              status: nextStatus,
              lastCheckedAt: stamp,
            }
          : c
      )
    );

    addLog({
      module: '组件监控',
      action: '更新组件配置',
      target: prevComp.name,
      highSensitivity: true,
      detail: `保存 ${prevComp.name} 对接配置（状态：${nextStatus}）`,
      diffs: [
        { field: '地址', before: prevComp.endpoint, after: formState.endpoint.trim() || '-' },
        { field: '启用状态', before: prevComp.enabled ? '启用' : '停用', after: formState.enabled ? '启用' : '停用' },
      ],
    });

    pushToast({
      tone: 'success',
      title: `${prevComp.name} 配置已保存`,
      description: formState.enabled ? '组件联动已启用' : '组件已停用',
    });
    setEditingComp(null);
  };

  const copyKey = async (id: string, val: string) => {
    if (!val || val === '-') return;
    try {
      await navigator.clipboard.writeText(val);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(null), 1500);
      pushToast({ tone: 'success', title: '组件 KEY 已复制', description: val });
    } catch {
      pushToast({ tone: 'warning', title: '复制失败', description: '请检查浏览器剪贴板权限' });
    }
  };

  const normalCount = components.filter((c) => c.status === '正常').length;

  return (
    <div className="space-y-4">
      <PageHeader
        title="组件监控"
        subtitle="监控多类安全组件，实现资产数据与风险能力联动"
        actions={
          <div className="flex items-center gap-3">
            <span className="text-[12.5px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              正常 {normalCount} / {components.length}
            </span>
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<RefreshCw className={`w-3.5 h-3.5 ${checkingAll ? 'animate-spin' : ''}`} />}
              onClick={handleCheckAll}
            >
              {checkingAll ? '检查中...' : '全部检查'}
            </AegisButton>
          </div>
        }
      />

      {/* 安全组件紧凑卡片排列（固定合理宽度，避免宽屏过度拉伸） */}
      <div className="flex flex-wrap items-stretch gap-4">
        {components.map((comp) => {
          const Icon = comp.id === 'vuln-scanner' ? ScanSearch : ShieldCheck;

          const statusColor =
            comp.status === '正常'
              ? 'text-emerald-600 dark:text-emerald-400'
              : comp.status === '检查中'
                ? 'text-violet-600 dark:text-violet-300'
                : 'text-rose-600 dark:text-rose-400';

          const dotColor =
            comp.status === '正常'
              ? 'bg-emerald-500'
              : comp.status === '检查中'
                ? 'bg-violet-500 animate-pulse'
                : 'bg-rose-500';

          return (
            <section
              key={comp.id}
              className={`${CARD_SURFACE} w-full sm:w-[410px] max-w-full flex flex-col overflow-hidden`}
            >
              {/* Card Header */}
              <div className="px-5 py-4 border-b border-slate-200/75 dark:border-white/[0.07] flex items-start justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-10 h-10 rounded-xl bg-violet-500/10 dark:bg-violet-500/15 border border-violet-500/20 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                    <Icon className="w-5 h-5" />
                  </div>
                  <div className="min-w-0">
                    <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display truncate">
                      {comp.name}
                    </h2>
                    <p className="text-[12px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {comp.subtitle}
                    </p>
                  </div>
                </div>

                <span
                  className={`inline-flex items-center gap-1.5 text-[12.5px] font-semibold shrink-0 pt-0.5 ${statusColor}`}
                >
                  <span className={`w-2 h-2 rounded-full ${dotColor}`} />
                  <span>{comp.status}</span>
                </span>
              </div>

              {/* Metadata rows */}
              <div className="px-5 py-2 divide-y divide-slate-200/65 dark:divide-white/[0.06] flex-1">
                <div className="py-3 flex items-center justify-between gap-3">
                  <span className="text-[12.5px] font-medium text-slate-500 dark:text-slate-400 shrink-0">
                    KEY
                  </span>
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span
                      className={`font-mono text-[12.5px] tabular-nums truncate ${
                        comp.keyValue !== '-'
                          ? 'text-violet-600 dark:text-violet-300'
                          : 'text-slate-400 dark:text-slate-500'
                      }`}
                      title={comp.keyValue}
                    >
                      {comp.keyValue}
                    </span>
                    {comp.keyValue !== '-' && (
                      <button
                        type="button"
                        onClick={() => copyKey(comp.id, comp.keyValue)}
                        title="复制 KEY"
                        className="p-1 rounded-md text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                      >
                        {copiedId === comp.id ? (
                          <Check className="w-3.5 h-3.5 text-emerald-500" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    )}
                  </div>
                </div>

                <div className="py-3 flex items-center justify-between gap-3">
                  <span className="text-[12.5px] font-medium text-slate-500 dark:text-slate-400">
                    版本
                  </span>
                  <span className="font-mono text-[12.5px] tabular-nums text-slate-800 dark:text-slate-200">
                    {comp.version}
                  </span>
                </div>

                <div className="py-3 flex items-center justify-between gap-3">
                  <span className="text-[12.5px] font-medium text-slate-500 dark:text-slate-400">
                    地址
                  </span>
                  <span className="font-mono text-[12.5px] tabular-nums text-slate-800 dark:text-slate-200 truncate">
                    {comp.endpoint}
                  </span>
                </div>
              </div>

              {/* Footer Actions */}
              <div className="px-5 py-3.5 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/60 dark:bg-white/[0.02] flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <AegisButton
                    variant="default"
                    size="table"
                    disabled={comp.status === '检查中'}
                    leftIcon={
                      <RefreshCw
                        className={`w-3.5 h-3.5 ${comp.status === '检查中' ? 'animate-spin' : ''}`}
                      />
                    }
                    onClick={() => handleCheckOne(comp.id)}
                  >
                    检查状态
                  </AegisButton>
                  <AegisButton
                    variant="default"
                    size="table"
                    leftIcon={<Settings2 className="w-3.5 h-3.5" />}
                    onClick={() => openEditModal(comp)}
                  >
                    配置
                  </AegisButton>
                </div>

                <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
                  最近检查 {comp.lastCheckedAt.slice(11)}
                </span>
              </div>
            </section>
          );
        })}
      </div>

      {/* 组件配置弹窗 */}
      <AegisModal
        open={Boolean(editingComp)}
        onClose={() => setEditingComp(null)}
        size="standard"
        title={editingComp ? `配置组件 · ${editingComp.name}` : '组件配置'}
        subtitle={editingComp?.subtitle}
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEditingComp(null)}>
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={handleSaveConfig}>
              保存配置
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="p-3.5 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08]">
            <AegisSwitch
              label="启用组件联动"
              description="开启后持续参与心跳探活及关联扫描任务下发"
              checked={formState.enabled}
              onChange={(checked) => setFormState((prev) => ({ ...prev, enabled: checked }))}
            />
          </div>
          <AegisInput
            label="KEY"
            placeholder="请输入组件对接密钥"
            value={formState.keyValue}
            onChange={(e) => setFormState((prev) => ({ ...prev, keyValue: e.target.value }))}
          />
          <AegisInput
            label="地址"
            placeholder="例如 https://10.10.10.12"
            value={formState.endpoint}
            onChange={(e) => setFormState((prev) => ({ ...prev, endpoint: e.target.value }))}
          />
          <AegisInput
            label="版本"
            placeholder="例如 v4.2.1"
            value={formState.version}
            onChange={(e) => setFormState((prev) => ({ ...prev, version: e.target.value }))}
          />
        </div>
      </AegisModal>
    </div>
  );
}
