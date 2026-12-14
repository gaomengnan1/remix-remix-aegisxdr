import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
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
  roleLabel: string;
  capabilities: string;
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
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.85),0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.04)]';

export function ComponentMonitorView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();

  const [components, setComponents] = useState<MonitoredComponent[]>([
    {
      id: 'nsfocus-rsas',
      name: '绿盟漏扫',
      subtitle: '绿盟 RSAS 对接',
      roleLabel: '外部联动引擎',
      capabilities: '外部扫描任务调度 · 资产脆弱性报告同步',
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
      roleLabel: '内置核心引擎',
      capabilities: '主机漏洞探测 · 弱口令核验 · 风险闭环校验',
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

  const handleToggleEnabled = (comp: MonitoredComponent, nextEnabled: boolean) => {
    const nextStatus: ComponentHealth = nextEnabled ? '正常' : '异常';
    const stamp = nowTimeStr();

    setComponents((prev) =>
      prev.map((c) =>
        c.id === comp.id
          ? {
              ...c,
              enabled: nextEnabled,
              status: nextStatus,
              lastCheckedAt: stamp,
            }
          : c
      )
    );

    addLog({
      module: '组件监控',
      action: nextEnabled ? '启用组件联动' : '停用组件联动',
      target: comp.name,
      highSensitivity: true,
      detail: `${nextEnabled ? '启用' : '停用'} ${comp.name} 组件联动（状态：${nextStatus}）`,
      diffs: [
        {
          field: '启用状态',
          before: comp.enabled ? '启用' : '停用',
          after: nextEnabled ? '启用' : '停用',
        },
      ],
    });

    pushToast({
      tone: nextEnabled ? 'success' : 'warning',
      title: `${comp.name}${nextEnabled ? '已启用联动' : '已停用'}`,
      description: nextEnabled
        ? '已恢复心跳探活与扫描任务联动'
        : '组件已停用，暂停下发关联扫描任务',
    });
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
        {
          field: '启用状态',
          before: prevComp.enabled ? '启用' : '停用',
          after: formState.enabled ? '启用' : '停用',
        },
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
  const enabledCount = components.filter((c) => c.enabled).length;
  const abnormalCount = components.filter((c) => c.status === '异常').length;
  const isCheckingAny = checkingAll || components.some((c) => c.status === '检查中');

  const latestCheckedAt = useMemo(
    () =>
      components.reduce(
        (latest, item) => (item.lastCheckedAt > latest ? item.lastCheckedAt : latest),
        components[0]?.lastCheckedAt ?? '-'
      ),
    [components]
  );

  return (
    <div className="space-y-4 pb-8">
      <PageHeader
        title="组件监控"
        subtitle="监控多类安全扫描与资产联动组件状态，支持在线探活与对接参数管理"
        actions={
          <div className="flex items-center gap-3">
            <span className="hidden sm:inline-flex items-center gap-1.5 text-[12px] text-slate-500 dark:text-slate-400">
              <Activity className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500" />
              <span className="font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200">
                正常 {normalCount} / {components.length}
              </span>
            </span>
            <AegisButton
              variant="primary"
              size="default"
              disabled={isCheckingAny}
              leftIcon={<RefreshCw className={`w-3.5 h-3.5 ${isCheckingAny ? 'animate-spin' : ''}`} />}
              onClick={handleCheckAll}
            >
              {isCheckingAny ? '检查中...' : '全部检查'}
            </AegisButton>
          </div>
        }
      />

      {/* ==================== 顶部四栏运行概览条 ==================== */}
      <section aria-label="组件监控概览" className={`${CARD_SURFACE} overflow-hidden`}>
        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/75 dark:divide-white/[0.07]">
          <div className="px-5 py-3.5 flex items-center justify-between gap-3">
            <div>
              <div className="text-[11.5px] font-medium text-slate-500 dark:text-slate-400">
                纳管组件
              </div>
              <div className="mt-1 font-mono text-[20px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
                {components.length}
                <span className="ml-1 text-[12px] font-sans font-normal text-slate-400 dark:text-slate-500">
                  个
                </span>
              </div>
            </div>
            <span className="text-[11.5px] text-slate-400 dark:text-slate-500 text-right">
              外置 · 内置
            </span>
          </div>

          <div className="px-5 py-3.5 flex items-center justify-between gap-3">
            <div>
              <div className="text-[11.5px] font-medium text-slate-500 dark:text-slate-400">
                健康状态
              </div>
              <div className="mt-1 font-mono text-[20px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
                {normalCount}
                <span className="text-[13px] font-normal text-slate-400 dark:text-slate-500">
                  {' '}
                  / {components.length}
                </span>
              </div>
            </div>
            <span
              className={`inline-flex items-center gap-1 text-[11.5px] font-medium ${
                isCheckingAny
                  ? 'text-violet-600 dark:text-violet-300'
                  : abnormalCount > 0
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {isCheckingAny ? (
                <RefreshCw className="w-3 h-3 animate-spin shrink-0" />
              ) : abnormalCount > 0 ? (
                <AlertTriangle className="w-3 h-3 shrink-0" />
              ) : (
                <CheckCircle2 className="w-3 h-3 shrink-0" />
              )}
              <span>
                {isCheckingAny ? '探活中' : abnormalCount > 0 ? `${abnormalCount} 项异常` : '全部正常'}
              </span>
            </span>
          </div>

          <div className="px-5 py-3.5 flex items-center justify-between gap-3">
            <div>
              <div className="text-[11.5px] font-medium text-slate-500 dark:text-slate-400">
                联动启用
              </div>
              <div className="mt-1 font-mono text-[20px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
                {enabledCount}
                <span className="text-[13px] font-normal text-slate-400 dark:text-slate-500">
                  {' '}
                  / {components.length}
                </span>
              </div>
            </div>
            <span className="text-[11.5px] text-slate-400 dark:text-slate-500">
              {enabledCount === components.length ? '全量联动中' : '部分已停用'}
            </span>
          </div>

          <div className="px-5 py-3.5 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11.5px] font-medium text-slate-500 dark:text-slate-400">
                最近巡检时间
              </div>
              <div className="mt-1.5 font-mono text-[13.5px] font-semibold tabular-nums text-slate-900 dark:text-white truncate">
                {latestCheckedAt}
              </div>
            </div>
            <Clock className="w-4 h-4 text-slate-400 dark:text-slate-500 shrink-0" />
          </div>
        </div>
      </section>

      {/* ==================== 主体双列等高组件卡片 ==================== */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
        {components.map((comp) => {
          const Icon = comp.id === 'vuln-scanner' ? ScanSearch : ShieldCheck;
          const isNormal = comp.status === '正常';
          const isChecking = comp.status === '检查中';

          const statusMeta = isChecking
            ? {
                textClass: 'text-violet-600 dark:text-violet-300',
                label: '检查中...',
                StatusIcon: RefreshCw,
                iconClass: 'w-3.5 h-3.5 animate-spin shrink-0',
              }
            : isNormal
              ? {
                  textClass: 'text-emerald-600 dark:text-emerald-400',
                  label: '运行正常',
                  StatusIcon: CheckCircle2,
                  iconClass: 'w-3.5 h-3.5 shrink-0',
                }
              : {
                  textClass: 'text-rose-600 dark:text-rose-400',
                  label: comp.enabled ? '连接异常' : '已停用',
                  StatusIcon: AlertTriangle,
                  iconClass: 'w-3.5 h-3.5 shrink-0',
                };

          const StatusIcon = statusMeta.StatusIcon;

          return (
            <section
              key={comp.id}
              className={`${CARD_SURFACE} flex flex-col overflow-hidden ${
                !comp.enabled ? 'opacity-85' : ''
              }`}
            >
              {/* 卡片头部：图标 + 组件标识 + 语义状态 */}
              <div className="px-5 py-4 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center justify-between gap-4">
                <div className="flex items-center gap-3.5 min-w-0">
                  <div className="w-10 h-10 rounded-xl bg-violet-500/10 dark:bg-violet-500/15 border border-violet-500/20 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                    <Icon className="w-5 h-5" />
                  </div>
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 min-w-0">
                      <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display truncate">
                        {comp.name}
                      </h2>
                      <span className="text-slate-300 dark:text-slate-600 shrink-0" aria-hidden="true">
                        ·
                      </span>
                      <span className="text-[11.5px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {comp.roleLabel}
                      </span>
                    </div>
                    <p className="text-[12px] text-slate-500 dark:text-slate-400 truncate">
                      {comp.subtitle}
                    </p>
                  </div>
                </div>

                <span
                  className={`inline-flex items-center gap-1.5 text-[12.5px] font-medium shrink-0 whitespace-nowrap ${statusMeta.textClass}`}
                >
                  <StatusIcon className={statusMeta.iconClass} />
                  <span>{statusMeta.label}</span>
                </span>
              </div>

              {/* 卡片主体：双列核心端点 + 对齐细线属性表 */}
              <div className="px-5 py-4 flex-1 flex flex-col justify-between gap-4">
                {/* 端点地址与版本双列对齐 */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="space-y-1 min-w-0">
                    <div className="text-[11.5px] font-medium text-slate-400 dark:text-slate-500">
                      接入地址
                    </div>
                    <div
                      title={comp.endpoint}
                      className={`font-mono text-[13.5px] font-semibold tabular-nums truncate ${
                        comp.endpoint !== '-'
                          ? 'text-slate-900 dark:text-white'
                          : 'font-sans font-normal text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {comp.endpoint !== '-' ? comp.endpoint : '未配置地址'}
                    </div>
                  </div>

                  <div className="space-y-1 min-w-0">
                    <div className="text-[11.5px] font-medium text-slate-400 dark:text-slate-500">
                      组件版本
                    </div>
                    <div
                      className={`font-mono text-[13.5px] font-semibold tabular-nums truncate ${
                        comp.version !== '-'
                          ? 'text-slate-900 dark:text-white'
                          : 'font-sans font-normal text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {comp.version !== '-' ? comp.version : '自动识别'}
                    </div>
                  </div>
                </div>

                {/* 细线分隔的参数明细列表 */}
                <dl className="pt-3.5 border-t border-slate-200/65 dark:border-white/[0.06] space-y-2.5 text-[12.5px]">
                  <div className="flex items-center justify-between gap-4 min-h-[22px]">
                    <dt className="text-slate-400 dark:text-slate-500 shrink-0">对接密钥 (KEY)</dt>
                    <dd className="flex items-center gap-1.5 min-w-0">
                      <span
                        title={comp.keyValue}
                        className={`font-mono text-[12px] tabular-nums truncate ${
                          comp.keyValue !== '-'
                            ? 'text-violet-600 dark:text-violet-300'
                            : 'font-sans text-slate-400 dark:text-slate-500'
                        }`}
                      >
                        {comp.keyValue !== '-' ? comp.keyValue : '未配置密钥'}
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
                    </dd>
                  </div>

                  <div className="flex items-center justify-between gap-4 min-h-[22px]">
                    <dt className="text-slate-400 dark:text-slate-500 shrink-0">联动能力</dt>
                    <dd className="text-slate-700 dark:text-slate-200 text-right truncate">
                      {comp.capabilities}
                    </dd>
                  </div>

                  <div className="flex items-center justify-between gap-4 min-h-[22px]">
                    <dt className="text-slate-400 dark:text-slate-500 shrink-0">最近检查</dt>
                    <dd className="font-mono text-[12px] tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {comp.lastCheckedAt}
                    </dd>
                  </div>
                </dl>
              </div>

              {/* 卡片底部操作栏：联动开关 + 探活与配置按钮 */}
              <div className="px-5 py-3 border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/50 dark:bg-white/[0.015] flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <AegisSwitch
                    size="sm"
                    checked={comp.enabled}
                    onChange={(checked) => handleToggleEnabled(comp, checked)}
                  />
                  <span className="text-[12px] font-medium text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {comp.enabled ? '已启用联动' : '联动已停用'}
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <AegisButton
                    variant="outline"
                    size="table"
                    disabled={isChecking}
                    leftIcon={
                      <RefreshCw className={`w-3 h-3 ${isChecking ? 'animate-spin' : ''}`} />
                    }
                    onClick={() => handleCheckOne(comp.id)}
                  >
                    检查状态
                  </AegisButton>
                  <AegisButton
                    variant="outline"
                    size="table"
                    leftIcon={<Settings2 className="w-3 h-3" />}
                    onClick={() => openEditModal(comp)}
                  >
                    配置
                  </AegisButton>
                </div>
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
