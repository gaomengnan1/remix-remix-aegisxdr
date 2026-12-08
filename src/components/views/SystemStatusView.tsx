import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Database,
  KeyRound,
  Pencil,
  Radio,
  RefreshCw,
  Server,
  Upload,
} from 'lucide-react';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisModal,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
  AegisUpload,
  AegisUploadFileItem,
} from '../ui';

type ServiceState = 'healthy' | 'degraded' | 'down';

interface ServiceItem {
  id: string;
  name: string;
  role: string;
  state: ServiceState;
  detail: string;
  latency: string;
  icon: React.ComponentType<{ className?: string }>;
}

const SERVICES: ServiceItem[] = [
  {
    id: 'agent',
    name: 'AGENT',
    role: '终端探针与策略下发',
    state: 'healthy',
    detail: '在线探针 1,284 · 心跳正常',
    latency: '42 ms',
    icon: Server,
  },
  {
    id: 'ndr',
    name: 'NDR',
    role: '旁路流量检测引擎',
    state: 'healthy',
    detail: '采集口 eth2 · 解析队列空闲',
    latency: '18 ms',
    icon: Radio,
  },
  {
    id: 'db',
    name: '数据库',
    role: '平台元数据与告警存储',
    state: 'degraded',
    detail: '主库正常 · 只读副本延迟偏高',
    latency: '126 ms',
    icon: Database,
  },
];

const SYSTEM_INFO = {
  name: '漏洞风险治理平台',
  version: '2.5.9',
  kernel: '19.4.A',
  hardwareId: '4c4c4544-0057-5910-804c-b7c04f374a32',
  agentPackage: 'agent_v1',
};

const LICENSE_INFO = {
  status: '已激活' as const,
  remainDays: 388,
  agentQuota: 1000,
  company: '湖南科能经测自动化',
  serial: '4c4c4544-0057-5910-804c-b7c04f374a32',
  type: '正式授权',
  startAt: '2026-09-14',
  endAt: '2028-09-30',
};

const STATE_META: Record<
  ServiceState,
  { label: string; dot: string; chip: string; bar: string }
> = {
  healthy: {
    label: '正常',
    dot: 'bg-emerald-500',
    chip: 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300',
    bar: 'from-emerald-400/80 to-teal-500/70',
  },
  degraded: {
    label: '降级',
    dot: 'bg-amber-500',
    chip: 'bg-amber-50 text-amber-700 dark:bg-amber-500/12 dark:text-amber-300',
    bar: 'from-amber-400/80 to-orange-500/70',
  },
  down: {
    label: '异常',
    dot: 'bg-rose-500',
    chip: 'bg-rose-50 text-rose-700 dark:bg-rose-500/12 dark:text-rose-300',
    bar: 'from-rose-400/80 to-rose-600/70',
  },
};

function InfoRow({
  label,
  children,
  action,
}: {
  label: string;
  children: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="grid grid-cols-[140px_minmax(0,1fr)_auto] gap-3 items-center px-4 py-3 border-b border-[var(--c-border-light)] last:border-b-0">
      <div className="text-[12px] text-[var(--c-text-muted)] bg-slate-50/90 dark:bg-white/[0.03] rounded-md px-2.5 py-1.5">
        {label}
      </div>
      <div className="min-w-0 text-[13px] text-[var(--c-text)]">{children}</div>
      <div className="justify-self-end">{action}</div>
    </div>
  );
}

export function SystemStatusView() {
  const [licenseOpen, setLicenseOpen] = useState(false);
  const [agentPkg, setAgentPkg] = useState(SYSTEM_INFO.agentPackage);
  const [licenseFiles, setLicenseFiles] = useState<AegisUploadFileItem[]>([]);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const healthyCount = useMemo(
    () => SERVICES.filter((s) => s.state === 'healthy').length,
    []
  );

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `sys-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      {
        id,
        variant: description ? 'aurora-pill-detail' : 'aurora-pill',
        tone,
        title,
        description,
      },
    ]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3600);
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      pushToast('success', `${label}已复制`);
    } catch {
      pushToast('error', '复制失败', '请检查浏览器剪贴板权限');
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="系统状态"
        subtitle="服务健康、平台版本与授权信息一览"
        actions={
          <AegisButton
            variant="primary"
            size="table"
            leftIcon={<Upload className="w-3.5 h-3.5" />}
            onClick={() => setLicenseOpen(true)}
          >
            授权更新
          </AegisButton>
        }
      />

      {/* 服务状态 */}
      <section className="space-y-3">
        <div className="flex items-end justify-between gap-3">
          <div>
            <h2 className="text-[15px] font-semibold text-[var(--c-text)] font-display">服务状态</h2>
            <p className="mt-0.5 text-[12px] text-[var(--c-text-muted)]">
              AGENT · NDR · 数据库运行健康度
            </p>
          </div>
          <p className="text-[12px] text-[var(--c-text-muted)]">
            正常{' '}
            <span className="font-mono tabular-nums text-[var(--c-text)]">
              {healthyCount}/{SERVICES.length}
            </span>
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {SERVICES.map((svc) => {
            const meta = STATE_META[svc.state];
            const Icon = svc.icon;
            return (
              <div
                key={svc.id}
                className="relative overflow-hidden rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-4"
              >
                <div
                  aria-hidden
                  className={`absolute inset-x-0 top-0 h-1 bg-gradient-to-r ${meta.bar}`}
                />
                <div className="flex items-start justify-between gap-3">
                  <div className="inline-flex items-center gap-2.5 min-w-0">
                    <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-slate-100 dark:bg-white/[0.06] text-slate-700 dark:text-slate-200">
                      <Icon className="w-4 h-4" />
                    </span>
                    <div className="min-w-0">
                      <p className="text-[14px] font-semibold text-[var(--c-text)]">{svc.name}</p>
                      <p className="text-[11px] text-[var(--c-text-muted)] truncate">{svc.role}</p>
                    </div>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-semibold ${meta.chip}`}
                  >
                    <span className={`w-1.5 h-1.5 rounded-full ${meta.dot}`} />
                    {meta.label}
                  </span>
                </div>
                <p className="mt-3 text-[12px] text-[var(--c-text-secondary)]">{svc.detail}</p>
                <p className="mt-2 font-mono text-[11px] tabular-nums text-[var(--c-text-muted)]">
                  探测延迟 {svc.latency}
                </p>
              </div>
            );
          })}
        </div>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* 系统信息 */}
        <section className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--c-border)] flex items-center gap-2">
            <span className="w-1 h-4 rounded-full bg-violet-500" />
            <h2 className="text-[14px] font-semibold text-[var(--c-text)]">系统信息</h2>
          </div>
          <div>
            <InfoRow label="系统名称">
              <span>{SYSTEM_INFO.name}</span>
            </InfoRow>
            <InfoRow label="系统版本">
              <span className="font-mono tabular-nums">{SYSTEM_INFO.version}</span>
            </InfoRow>
            <InfoRow
              label="内核版本"
              action={
                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                  onClick={() => pushToast('info', '已检查内核更新', '当前已是最新版本 19.4.A')}
                >
                  更新
                </AegisButton>
              }
            >
              <span className="font-mono tabular-nums">{SYSTEM_INFO.kernel}</span>
            </InfoRow>
            <InfoRow
              label="硬件 ID"
              action={
                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<Copy className="w-3.5 h-3.5" />}
                  onClick={() => copyText(SYSTEM_INFO.hardwareId, '硬件 ID')}
                >
                  复制序列号
                </AegisButton>
              }
            >
              <span className="font-mono text-[12px] tabular-nums break-all">
                {SYSTEM_INFO.hardwareId}
              </span>
            </InfoRow>
            <InfoRow
              label="Agent 引擎"
              action={
                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<Pencil className="w-3.5 h-3.5" />}
                  onClick={() => {
                    const next = agentPkg === 'agent_v1' ? 'agent_v2' : 'agent_v1';
                    setAgentPkg(next);
                    pushToast('success', 'Agent 引擎包已切换', next);
                  }}
                >
                  更改
                </AegisButton>
              }
            >
              <span className="inline-flex rounded-md px-2 py-0.5 text-[11px] font-semibold bg-teal-50 text-teal-700 dark:bg-teal-500/12 dark:text-teal-300">
                {agentPkg}
              </span>
            </InfoRow>
          </div>
        </section>

        {/* 授权信息 */}
        <section className="rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden">
          <div className="px-4 py-3 border-b border-[var(--c-border)] flex items-center justify-between gap-3">
            <div className="inline-flex items-center gap-2">
              <span className="w-1 h-4 rounded-full bg-violet-500" />
              <h2 className="text-[14px] font-semibold text-[var(--c-text)]">授权信息</h2>
            </div>
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<KeyRound className="w-3.5 h-3.5" />}
              onClick={() => setLicenseOpen(true)}
            >
              授权更新
            </AegisButton>
          </div>

          <div className="mx-4 mt-3 mb-1 rounded-xl border border-emerald-200/80 dark:border-emerald-800/50 bg-gradient-to-r from-emerald-50/90 to-teal-50/70 dark:from-emerald-950/30 dark:to-teal-950/20 px-3.5 py-2.5 flex flex-wrap items-center gap-x-4 gap-y-2">
            <span className="text-[12px] text-slate-600 dark:text-slate-300">授权状态</span>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-600 text-white px-2.5 py-0.5 text-[11px] font-semibold">
              <CheckCircle2 className="w-3.5 h-3.5" />
              {LICENSE_INFO.status}
            </span>
            <span className="text-[12px] text-slate-600 dark:text-slate-300">
              <span className="font-mono tabular-nums font-semibold text-emerald-700 dark:text-emerald-300">
                {LICENSE_INFO.remainDays}
              </span>{' '}
              剩余天数
            </span>
            <span className="text-[12px] text-slate-600 dark:text-slate-300">
              <span className="font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-100">
                {LICENSE_INFO.agentQuota}
              </span>{' '}
              Agent 上限
            </span>
          </div>

          <div className="mt-1">
            <InfoRow label="企业名称">
              <span>{LICENSE_INFO.company}</span>
            </InfoRow>
            <InfoRow
              label="设备序列号"
              action={
                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<Copy className="w-3.5 h-3.5" />}
                  onClick={() => copyText(LICENSE_INFO.serial, '设备序列号')}
                >
                  复制
                </AegisButton>
              }
            >
              <span className="font-mono text-[12px] tabular-nums break-all">
                {LICENSE_INFO.serial}
              </span>
            </InfoRow>
            <InfoRow label="授权类型">
              <span>{LICENSE_INFO.type}</span>
            </InfoRow>
            <InfoRow label="起始时间">
              <span className="font-mono tabular-nums">{LICENSE_INFO.startAt}</span>
            </InfoRow>
            <InfoRow label="到期时间">
              <span className="font-mono tabular-nums">{LICENSE_INFO.endAt}</span>
            </InfoRow>
            <InfoRow label="系统授权">
              <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-300">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                激活 · 正式授权
              </span>
            </InfoRow>
            <InfoRow label="AGENT 授权">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                <span className="text-emerald-700 dark:text-emerald-300">激活</span>
                <span className="text-[var(--c-text-muted)]">·</span>
                <span className="font-mono tabular-nums">{LICENSE_INFO.agentQuota}</span>
                <span className="text-[var(--c-text-muted)]">上限</span>
              </span>
            </InfoRow>
          </div>
        </section>
      </div>

      <AegisModal
        open={licenseOpen}
        onClose={() => setLicenseOpen(false)}
        size="standard"
        title="授权更新"
        subtitle="上传新的授权文件以刷新系统与 Agent 许可"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setLicenseOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Upload className="w-3.5 h-3.5" />}
              onClick={() => {
                setLicenseOpen(false);
                pushToast('success', '授权已更新', '系统与 AGENT 许可已刷新');
              }}
            >
              确认上传
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3">
          <p className="text-[13px] text-slate-600 dark:text-slate-300 leading-relaxed">
            请选择厂商签发的授权文件（`.lic` / `.bin`）。上传成功后将覆盖当前正式授权，并同步更新剩余天数与 Agent 上限。
          </p>
          <AegisUpload
            accept=".lic,.bin,.json"
            hint="支持拖拽或点击选择授权文件"
            files={licenseFiles}
            onAddFiles={(list) => {
              if (!list?.length) return;
              const file = list[0];
              setLicenseFiles([
                {
                  id: `lic-${Date.now()}`,
                  name: file.name,
                  size: `${Math.max(1, Math.round(file.size / 1024))} KB`,
                  progress: 100,
                  status: 'done',
                },
              ]);
            }}
            onRemoveFile={(id) => setLicenseFiles((prev) => prev.filter((f) => f.id !== id))}
          />
        </div>
      </AegisModal>

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
