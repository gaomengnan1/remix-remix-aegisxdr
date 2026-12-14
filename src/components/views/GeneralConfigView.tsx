import React, { useEffect, useState, type ReactNode } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Inbox,
  Lock,
  Mail,
  Network,
  Palette,
  Pencil,
  Plus,
  Send,
  Shield,
  Timer,
  type LucideIcon,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisInput,
  AegisModal,
  AegisRadioGroup,
  AegisSelect,
  AegisSwitch,
  AegisTable,
  AegisTableColumn,
  AegisTabs,
} from '../ui';

type GeneralTabId =
  | 'scheduled-tasks'
  | 'time-sync'
  | 'login-policy'
  | 'password-policy'
  | 'notification'
  | 'network-config'
  | 'host-acl'
  | 'syslog-config';

interface ScheduledTaskItem {
  id: string;
  name: string;
  mode: 'daily' | 'interval';
  dailyTime: string;
  intervalMinutes: number;
  lastRunAt: string;
  lastDuration: string;
  running?: boolean;
}

interface NetworkInterfaceRow {
  seq: number;
  name: string;
  ip: string;
  netmask: string;
  mac: string;
  speed: string;
  connected: boolean;
}

interface HostAclRule {
  id: string;
  srcIp: string;
  action: '允许' | '禁止';
  scope: string;
  remark: string;
  createdAt: string;
}

const INITIAL_TASKS: ScheduledTaskItem[] = [
  {
    id: 'task-passive-asset',
    name: '资产被动发现',
    mode: 'daily',
    dailyTime: '00:00:00',
    intervalMinutes: 5,
    lastRunAt: '2026-12-09 00:00:04',
    lastDuration: '1.8s',
  },
  {
    id: 'task-risk-calc',
    name: '风险值计算',
    mode: 'interval',
    dailyTime: '00:00:00',
    intervalMinutes: 5,
    lastRunAt: '2026-12-09 09:40:00',
    lastDuration: '0.6s',
  },
  {
    id: 'task-intel-sync',
    name: '情报同步',
    mode: 'daily',
    dailyTime: '00:00:00',
    intervalMinutes: 60,
    lastRunAt: '2026-12-09 00:00:12',
    lastDuration: '4.2s',
  },
  {
    id: 'task-exposure-collect',
    name: '暴露面收集',
    mode: 'daily',
    dailyTime: '00:00:00',
    intervalMinutes: 30,
    lastRunAt: '2026-12-09 00:00:18',
    lastDuration: '3.1s',
  },
  {
    id: 'task-asset-exposure',
    name: '资产暴露面',
    mode: 'interval',
    dailyTime: '00:00:00',
    intervalMinutes: 5,
    lastRunAt: '2026-12-09 09:40:02',
    lastDuration: '0.9s',
  },
  {
    id: 'task-passive-risk',
    name: '被动风险发现',
    mode: 'daily',
    dailyTime: '00:00:00',
    intervalMinutes: 15,
    lastRunAt: '2026-12-09 00:00:25',
    lastDuration: '2.4s',
  },
  {
    id: 'task-subnet-sync',
    name: '同步子网',
    mode: 'daily',
    dailyTime: '00:00:00',
    intervalMinutes: 60,
    lastRunAt: '2026-12-09 00:00:09',
    lastDuration: '0.5s',
  },
  {
    id: 'task-agent-sync',
    name: 'agent同步',
    mode: 'interval',
    dailyTime: '00:00:00',
    intervalMinutes: 5,
    lastRunAt: '2026-12-09 09:40:05',
    lastDuration: '1.1s',
  },
];

const INITIAL_INTERFACES: NetworkInterfaceRow[] = [
  {
    seq: 1,
    name: 'ENS34',
    ip: '10.60.66.59',
    netmask: '255.255.255.0',
    mac: '00:0c:29:ac:74:8c',
    speed: '1000Mb/s',
    connected: true,
  },
];

const INITIAL_ACL_RULES: HostAclRule[] = [
  {
    id: 'acl-1',
    srcIp: '10.60.66.15',
    action: '允许',
    scope: 'HTTPS 443',
    remark: '-',
    createdAt: '2026-12-09 18:08:44',
  },
  {
    id: 'acl-2',
    srcIp: '10.60.66.16',
    action: '允许',
    scope: 'HTTPS 443',
    remark: '-',
    createdAt: '2026-12-09 18:08:44',
  },
  {
    id: 'acl-3',
    srcIp: '0.0.0.0/0',
    action: '禁止',
    scope: 'HTTPS 443',
    remark: '一键防护',
    createdAt: '2026-12-09 18:08:44',
  },
];

function formatFrequencyText(t: ScheduledTaskItem): string {
  if (t.mode === 'interval') {
    return `每天每 ${t.intervalMinutes} 分钟执行`;
  }
  const [h = '0', m = '0', s = '0'] = t.dailyTime.split(':').map((v) => String(Number(v) || 0));
  return `每天 ${h}点${m}分${s}秒执行`;
}

function nowStamp() {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(
    d.getMinutes()
  )}:${p(d.getSeconds())}`;
}

const CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

const DIVIDER = 'border-slate-200/75 dark:border-white/[0.07]';

const IPV4_PATTERN =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

const DEFAULT_PASSWORD_POLICY = {
  complexEnabled: true,
  minLength: 8,
  maxAgeDays: 30,
  failLockCount: 5,
  lockSeconds: 300,
  whitelist: [] as string[],
};

function NumberStepper({
  value,
  min,
  max,
  onChange,
  disabled = false,
}: {
  value: number;
  min: number;
  max: number;
  onChange: (next: number) => void;
  disabled?: boolean;
}) {
  const clamp = (next: number) => Math.min(max, Math.max(min, Math.round(next)));
  return (
    <div
      className={`inline-flex items-stretch h-8 rounded-lg border border-slate-200/90 dark:border-white/10 bg-white dark:bg-slate-900/80 overflow-hidden ${
        disabled ? 'opacity-45 pointer-events-none' : ''
      }`}
    >
      <input
        type="number"
        min={min}
        max={max}
        value={value}
        disabled={disabled}
        aria-label="数值"
        onChange={(e) => {
          const next = Number(e.target.value);
          if (Number.isFinite(next)) onChange(clamp(next));
        }}
        className="w-12 bg-transparent text-center text-[13px] font-mono tabular-nums text-slate-800 dark:text-slate-100 focus:outline-none [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none [&::-webkit-outer-spin-button]:appearance-none"
      />
      <div className="flex flex-col border-l border-slate-200/90 dark:border-white/10">
        <button
          type="button"
          aria-label="增加"
          className="flex-1 px-1 text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
          onClick={() => onChange(clamp(value + 1))}
        >
          <ChevronUp className="w-3 h-3" />
        </button>
        <button
          type="button"
          aria-label="减少"
          className="flex-1 px-1 border-t border-slate-200/90 dark:border-white/10 text-slate-400 hover:text-violet-600 dark:hover:text-violet-300"
          onClick={() => onChange(clamp(value - 1))}
        >
          <ChevronDown className="w-3 h-3" />
        </button>
      </div>
    </div>
  );
}

function QuietEmpty({ label }: { label: string }) {
  return (
    <div className="flex-1 min-h-[180px] flex flex-col items-center justify-center gap-2 text-slate-400 dark:text-slate-500">
      <Inbox className="w-7 h-7 stroke-[1.4]" />
      <span className="text-[13px]">{label}</span>
    </div>
  );
}

function SectionIcon({ icon: Icon }: { icon: LucideIcon }) {
  return (
    <div className="w-8 h-8 rounded-lg bg-violet-500/10 dark:bg-violet-500/15 border border-violet-500/15 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
      <Icon className="w-4 h-4" />
    </div>
  );
}

function SectionHeading({
  icon,
  title,
  description,
}: {
  icon: LucideIcon;
  title: string;
  description?: string;
}) {
  return (
    <div className="flex items-center gap-3 min-w-0">
      <SectionIcon icon={icon} />
      <div className="min-w-0">
        <h2 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display leading-tight">
          {title}
        </h2>
        {description && (
          <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400 leading-snug">
            {description}
          </p>
        )}
      </div>
    </div>
  );
}

function ConfigSection({
  icon,
  title,
  description,
  extra,
  footer,
  children,
  bodyClassName = 'p-5 space-y-4',
  className = '',
  fill = false,
}: {
  icon: LucideIcon;
  title: string;
  description?: string;
  extra?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
  bodyClassName?: string;
  className?: string;
  fill?: boolean;
}) {
  return (
    <section
      className={`${CARD_SURFACE} overflow-hidden flex flex-col ${fill ? 'flex-1 min-h-0' : ''} ${className}`}
    >
      <header
        className={`shrink-0 px-5 py-3.5 border-b ${DIVIDER} flex flex-wrap items-center justify-between gap-3`}
      >
        <SectionHeading icon={icon} title={title} description={description} />
        {extra && <div className="shrink-0">{extra}</div>}
      </header>
      <div
        className={`${fill ? 'flex-1 min-h-0 overflow-y-auto workspace-scroll ' : ''}${bodyClassName}`}
      >
        {children}
      </div>
      {footer && (
        <footer
          className={`shrink-0 px-5 py-3 border-t ${DIVIDER} flex flex-wrap items-center justify-between gap-3 bg-slate-50/45 dark:bg-white/[0.02]`}
        >
          {footer}
        </footer>
      )}
    </section>
  );
}

function ListIntro({
  icon,
  title,
  description,
  extra,
}: {
  icon: LucideIcon;
  title: string;
  description: string;
  extra?: ReactNode;
}) {
  return (
    <div
      className={`${CARD_SURFACE} px-5 py-3.5 flex flex-wrap items-center justify-between gap-3`}
    >
      <SectionHeading icon={icon} title={title} description={description} />
      {extra && <div className="shrink-0">{extra}</div>}
    </div>
  );
}

function FormActions({ hint, children }: { hint?: ReactNode; children: ReactNode }) {
  return (
    <>
      <div className="min-w-0 text-[12px] text-slate-400 dark:text-slate-500">{hint}</div>
      <div className="flex items-center gap-2 ml-auto">{children}</div>
    </>
  );
}

export function GeneralConfigView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();
  const { pendingGeneralTab, setPendingGeneralTab } = useThreatEngine();

  const [activeTab, setActiveTab] = useState<GeneralTabId>('scheduled-tasks');

  useEffect(() => {
    if (pendingGeneralTab) {
      setActiveTab(pendingGeneralTab as GeneralTabId);
      setPendingGeneralTab(null);
    }
  }, [pendingGeneralTab, setPendingGeneralTab]);

  // 1. 定时任务
  const [tasks, setTasks] = useState<ScheduledTaskItem[]>(INITIAL_TASKS);
  const [editingTask, setEditingTask] = useState<ScheduledTaskItem | null>(null);
  const [taskDraft, setTaskDraft] = useState<{
    mode: 'daily' | 'interval';
    dailyTime: string;
    intervalMinutes: string;
  }>({ mode: 'daily', dailyTime: '00:00:00', intervalMinutes: '5' });

  // 2. 时间配置
  const [timeServer, setTimeServer] = useState('ntp.aliyun.com');
  const [systemTime, setSystemTime] = useState(() => nowStamp());

  useEffect(() => {
    const timer = window.setInterval(() => setSystemTime(nowStamp()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  // 3. 登录配置
  const [companyName, setCompanyName] = useState('风险治理平台');
  const [logoPreview, setLogoPreview] = useState<string | null>(null);
  const [logoName, setLogoName] = useState('');
  const [captchaEnabled, setCaptchaEnabled] = useState(false);
  const [loginTimeoutMin, setLoginTimeoutMin] = useState('5');

  // 4. 密码策略
  const [passwordSaved, setPasswordSaved] = useState(DEFAULT_PASSWORD_POLICY);
  const [passwordPolicy, setPasswordPolicy] = useState(DEFAULT_PASSWORD_POLICY);
  const [whitelistDraft, setWhitelistDraft] = useState('');
  const passwordDirty = JSON.stringify(passwordPolicy) !== JSON.stringify(passwordSaved);
  const lockedLoginIps: { ip: string; failCount: number; remaining: string; until: string }[] = [];

  // 5. 通知配置
  const [mailNotify, setMailNotify] = useState({
    protocol: 'smtps' as 'smtp' | 'smtps',
    host: 'smtp.163.com',
    port: '465',
    sender: 'swwacln@163.com',
    password: 'mail-demo-secret',
  });

  // 6. 网络配置（独立 Tab，接口列表）
  const interfaces = INITIAL_INTERFACES;

  // 7. 本机访问控制（独立 Tab）
  const [oneClickProtect, setOneClickProtect] = useState(true);
  const [aclRules, setAclRules] = useState<HostAclRule[]>(INITIAL_ACL_RULES);
  const [aclModalOpen, setAclModalOpen] = useState(false);
  const [aclDraft, setAclDraft] = useState({
    srcIp: '',
    action: '允许' as '允许' | '禁止',
    scope: 'HTTPS 443',
    remark: '',
  });

  // 8. Syslog 配置
  const [syslogSaved, setSyslogSaved] = useState({
    enabled: false,
    host: '',
    port: '514',
    protocol: 'TCP',
    fixedTag: 'nta_alert:',
    logType: '告警日志',
  });
  const [syslogConfig, setSyslogConfig] = useState(syslogSaved);
  const syslogDirty = JSON.stringify(syslogConfig) !== JSON.stringify(syslogSaved);

  const openEditTask = (t: ScheduledTaskItem) => {
    setEditingTask(t);
    setTaskDraft({
      mode: t.mode,
      dailyTime: t.dailyTime,
      intervalMinutes: String(t.intervalMinutes),
    });
  };

  const handleSaveTaskFrequency = () => {
    if (!editingTask) return;
    const mins = Math.max(1, Math.min(1440, Number(taskDraft.intervalMinutes) || 5));
    const timeValid = /^\d{2}:\d{2}:\d{2}$/.test(taskDraft.dailyTime.trim());
    if (taskDraft.mode === 'daily' && !timeValid) {
      pushToast({ tone: 'warning', title: '时间格式错误', description: '请使用 HH:mm:ss 格式' });
      return;
    }

    const beforeFreq = formatFrequencyText(editingTask);
    const updatedTask: ScheduledTaskItem = {
      ...editingTask,
      mode: taskDraft.mode,
      dailyTime: taskDraft.dailyTime.trim(),
      intervalMinutes: mins,
    };
    const afterFreq = formatFrequencyText(updatedTask);

    setTasks((prev) => prev.map((t) => (t.id === editingTask.id ? updatedTask : t)));
    addLog({
      module: '通用配置',
      action: '修改定时任务频率',
      target: editingTask.name,
      detail: `调整「${editingTask.name}」调度频率`,
      diffs: [{ field: '执行频率', before: beforeFreq, after: afterFreq }],
    });
    pushToast({
      tone: 'success',
      title: `已更新「${editingTask.name}」调度频率`,
      description: afterFreq,
    });
    setEditingTask(null);
  };

  const handleRunTaskNow = (task: ScheduledTaskItem) => {
    if (task.running) return;
    setTasks((prev) => prev.map((t) => (t.id === task.id ? { ...t, running: true } : t)));
    window.setTimeout(() => {
      const stamp = nowStamp();
      const dur = `${(0.4 + Math.random() * 1.9).toFixed(1)}s`;
      setTasks((prev) =>
        prev.map((t) =>
          t.id === task.id ? { ...t, running: false, lastRunAt: stamp, lastDuration: dur } : t
        )
      );
      addLog({
        module: '通用配置',
        action: '手动触发定时任务',
        target: task.name,
        detail: `立即执行「${task.name}」完成（耗时 ${dur}）`,
      });
      pushToast({
        tone: 'success',
        title: `任务「${task.name}」执行完成`,
        description: `完成时间 ${stamp.slice(11)} · 耗时 ${dur}`,
      });
    }, 520);
  };

  const networkColumns: AegisTableColumn<NetworkInterfaceRow>[] = [
    {
      key: 'seq',
      header: '序号',
      widthClass: 'w-16',
      render: (row) => (
        <span className="font-mono text-[12.5px] tabular-nums text-slate-500 dark:text-slate-400">
          {row.seq}
        </span>
      ),
    },
    {
      key: 'name',
      header: '接口名称',
      render: (row) => (
        <span className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white">
          {row.name}
        </span>
      ),
    },
    {
      key: 'ip',
      header: 'IP地址',
      render: (row) => (
        <span className="font-mono text-[13px] tabular-nums text-slate-700 dark:text-slate-200">
          {row.ip}
        </span>
      ),
    },
    {
      key: 'netmask',
      header: '子网掩码',
      render: (row) => (
        <span className="font-mono text-[13px] tabular-nums text-slate-700 dark:text-slate-200">
          {row.netmask}
        </span>
      ),
    },
    {
      key: 'mac',
      header: 'MAC地址',
      render: (row) => (
        <span className="font-mono text-[12.5px] tabular-nums text-slate-600 dark:text-slate-300">
          {row.mac}
        </span>
      ),
    },
    {
      key: 'speed',
      header: '接口速率',
      render: (row) => (
        <span className="font-mono text-[12.5px] tabular-nums text-slate-600 dark:text-slate-300">
          {row.speed}
        </span>
      ),
    },
    {
      key: 'connected',
      header: '是否已接入',
      render: (row) => (
        <span
          className={`inline-flex items-center gap-1.5 text-[12.5px] font-medium ${
            row.connected
              ? 'text-emerald-600 dark:text-emerald-400'
              : 'text-amber-600 dark:text-amber-400'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
              row.connected ? 'bg-emerald-500' : 'bg-amber-500'
            }`}
          />
          <span>{row.connected ? '已接入' : '未接入'}</span>
        </span>
      ),
    },
  ];

  const aclColumns: AegisTableColumn<HostAclRule>[] = [
    {
      key: 'seq',
      header: '序号',
      widthClass: 'w-16',
      render: (row) => {
        const idx = aclRules.findIndex((r) => r.id === row.id);
        return (
          <span className="font-mono text-[12.5px] tabular-nums text-slate-500 dark:text-slate-400">
            {idx + 1}
          </span>
        );
      },
    },
    {
      key: 'srcIp',
      header: '源IP',
      render: (row) => (
        <span className="font-mono text-[13px] tabular-nums text-slate-900 dark:text-white">
          {row.srcIp}
        </span>
      ),
    },
    {
      key: 'action',
      header: '访问策略',
      render: (row) => (
        <span
          className={`inline-flex items-center gap-1.5 text-[12.5px] font-semibold ${
            row.action === '允许'
              ? 'text-emerald-600 dark:text-emerald-400'
              : 'text-amber-600 dark:text-amber-400'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
              row.action === '允许' ? 'bg-emerald-500' : 'bg-amber-500'
            }`}
          />
          <span>{row.action}</span>
        </span>
      ),
    },
    {
      key: 'scope',
      header: '控制范围',
      render: (row) => (
        <span className="font-mono text-[12.5px] tabular-nums text-slate-700 dark:text-slate-300">
          {row.scope}
        </span>
      ),
    },
    {
      key: 'remark',
      header: '备注',
      render: (row) => (
        <span className="text-[12.5px] text-slate-500 dark:text-slate-400">{row.remark}</span>
      ),
    },
    {
      key: 'createdAt',
      header: '添加时间',
      render: (row) => (
        <span className="font-mono text-[12px] tabular-nums text-slate-600 dark:text-slate-300">
          {row.createdAt}
        </span>
      ),
    },
  ];

  const dailyTaskCount = tasks.filter((task) => task.mode === 'daily').length;

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      <PageHeader title="通用配置" subtitle="配置系统基础参数与全局运行策略" />

      <AegisTabs
        variant="underline"
        className="shrink-0"
        value={activeTab}
        onChange={(v) => setActiveTab(v)}
        ariaLabel="通用配置切换"
        items={[
          { id: 'scheduled-tasks', label: '定时任务' },
          { id: 'time-sync', label: '时间配置' },
          { id: 'login-policy', label: '登录配置' },
          { id: 'password-policy', label: '密码策略' },
          { id: 'notification', label: '通知配置' },
          { id: 'network-config', label: '网络配置' },
          { id: 'host-acl', label: '本机访问控制' },
          { id: 'syslog-config', label: 'Syslog配置' },
        ]}
      />

      {/* 1. 定时任务 */}
      {activeTab === 'scheduled-tasks' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <div
            className={`${CARD_SURFACE} shrink-0 h-11 px-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-1`}
          >
            <div className="flex items-center gap-2.5 min-w-0 text-[12.5px]">
              <Timer className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
              <span className="font-medium text-slate-800 dark:text-slate-100">
                共 {tasks.length} 项
              </span>
              <span className="h-3.5 w-px bg-slate-200 dark:bg-white/10" aria-hidden="true" />
              <span className="text-slate-500 dark:text-slate-400">每日定时 {dailyTaskCount}</span>
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="text-slate-500 dark:text-slate-400">
                固定间隔 {tasks.length - dailyTaskCount}
              </span>
            </div>
            <span className="text-[12px] text-slate-400 dark:text-slate-500">
              调整频率后按新策略调度，立即执行不改变既定计划
            </span>
          </div>
          <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll pr-0.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
              {tasks.map((task) => (
                <article
                  key={task.id}
                  className={`${CARD_SURFACE} p-4 flex flex-col gap-3 min-h-[176px]`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                          task.running ? 'bg-violet-500 animate-pulse' : 'bg-emerald-500'
                        }`}
                      />
                      <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white truncate">
                        {task.name}
                      </h3>
                    </div>
                    <span
                      className={`inline-flex h-5 items-center px-1.5 rounded-md text-[11px] font-medium shrink-0 ${
                        task.mode === 'interval'
                          ? 'bg-slate-100 text-slate-600 dark:bg-white/[0.08] dark:text-slate-300'
                          : 'bg-violet-500/10 text-violet-700 dark:text-violet-300'
                      }`}
                    >
                      {task.mode === 'interval' ? '间隔' : '每日'}
                    </span>
                  </div>

                  <div className="font-mono text-[20px] font-semibold tabular-nums tracking-tight text-slate-900 dark:text-white leading-none">
                    {task.mode === 'interval' ? `每 ${task.intervalMinutes} 分钟` : task.dailyTime}
                  </div>

                  <div className="font-mono text-[11.5px] tabular-nums text-slate-400 dark:text-slate-500">
                    上次 {task.lastRunAt}
                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                    耗时 {task.lastDuration}
                  </div>

                  <div className={`mt-auto pt-3 border-t ${DIVIDER} flex items-center gap-2`}>
                    <AegisButton
                      variant="default"
                      size="table"
                      className="flex-1"
                      leftIcon={<Pencil className="w-3 h-3" />}
                      onClick={() => openEditTask(task)}
                    >
                      调整频率
                    </AegisButton>
                    <AegisButton
                      variant="subtle"
                      size="table"
                      className="flex-1"
                      disabled={task.running}
                      loading={task.running}
                      leftIcon={<Send className="w-3 h-3" />}
                      onClick={() => handleRunTaskNow(task)}
                    >
                      {task.running ? '执行中' : '立即执行'}
                    </AegisButton>
                  </div>
                </article>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* 2. 时间配置 */}
      {activeTab === 'time-sync' && (
        <ConfigSection
          icon={Clock}
          title="时间配置"
          description="查看当前系统时间，并指定用于校时的时间服务器"
        >
          <div className="space-y-5">
            <AegisInput
              label="系统时间"
              value={systemTime}
              readOnly
              clearable={false}
              className="font-mono tabular-nums"
            />
            <AegisInput
              label="时间服务器"
              value={timeServer}
              placeholder="请输入内容"
              onChange={(e) => setTimeServer(e.target.value)}
            />
            <div className="flex justify-end pt-1">
              <AegisButton
                variant="primary"
                onClick={() => {
                  const server = timeServer.trim();
                  if (!server) {
                    pushToast({ tone: 'warning', title: '请填写时间服务器' });
                    return;
                  }
                  addLog({
                    module: '通用配置',
                    action: '保存时间配置',
                    target: server,
                    detail: `系统时间 ${systemTime}，时间服务器 ${server}`,
                  });
                  pushToast({
                    tone: 'success',
                    title: '时间配置已保存',
                    description: `时间服务器 ${server}`,
                  });
                }}
              >
                保存
              </AegisButton>
            </div>
          </div>
        </ConfigSection>
      )}

      {/* 3. 登录配置 */}
      {activeTab === 'login-policy' && (
        <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll flex flex-col gap-3">
          <ConfigSection className="shrink-0" icon={Palette} title="OEM设置">
            <div className="space-y-4">
              <AegisInput
                label="公司名称"
                value={companyName}
                placeholder="请输入公司名称"
                containerClassName="max-w-sm"
                onChange={(e) => setCompanyName(e.target.value)}
              />
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">LOGO文件</p>
                <label className="inline-flex w-16 h-16 rounded-lg border border-dashed border-slate-300 dark:border-white/15 bg-slate-50/80 dark:bg-white/[0.03] items-center justify-center cursor-pointer overflow-hidden hover:border-violet-400 dark:hover:border-violet-400/70 transition-colors">
                  <input
                    type="file"
                    accept="image/png,.png"
                    className="sr-only"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (!file) return;
                      const isPng =
                        file.type === 'image/png' || file.name.toLowerCase().endsWith('.png');
                      if (!isPng) {
                        pushToast({ tone: 'warning', title: '只能上传 png 格式图片' });
                        e.target.value = '';
                        return;
                      }
                      const reader = new FileReader();
                      reader.onload = () => setLogoPreview(String(reader.result || ''));
                      reader.readAsDataURL(file);
                      setLogoName(file.name);
                    }}
                  />
                  {logoPreview ? (
                    <img src={logoPreview} alt={logoName || '公司 Logo'} className="w-full h-full object-contain" />
                  ) : (
                    <Plus className="w-5 h-5 text-slate-400" />
                  )}
                </label>
                <p className="text-[12px] text-rose-500">*请上传图片（只能上传png格式图片）</p>
              </div>
              <AegisButton
                variant="primary"
                onClick={() => {
                  const name = companyName.trim();
                  if (!name) {
                    pushToast({ tone: 'warning', title: '请填写公司名称' });
                    return;
                  }
                  addLog({
                    module: '通用配置',
                    action: '保存 OEM 设置',
                    target: name,
                    detail: `公司名称「${name}」${logoName ? `，Logo ${logoName}` : ''}`,
                  });
                  pushToast({
                    tone: 'success',
                    title: 'OEM 设置已保存',
                    description: name,
                  });
                }}
              >
                保存
              </AegisButton>
            </div>
          </ConfigSection>

          <ConfigSection className="shrink-0" icon={Shield} title="登录设置">
            <div className="space-y-4">
              <div className="space-y-2">
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  启用验证码认证
                </p>
                <AegisSwitch checked={captchaEnabled} onChange={setCaptchaEnabled} />
              </div>
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  登录超时时间配置
                </p>
                <div className="flex items-center gap-2">
                  <AegisInput
                    type="number"
                    min={1}
                    clearable={false}
                    value={loginTimeoutMin}
                    containerClassName="w-28"
                    onChange={(e) => setLoginTimeoutMin(e.target.value)}
                  />
                  <span className="text-[13px] text-slate-500 dark:text-slate-400">分钟</span>
                </div>
              </div>
              <AegisButton
                variant="primary"
                onClick={() => {
                  const minutes = Number(loginTimeoutMin);
                  if (!Number.isFinite(minutes) || minutes <= 0) {
                    pushToast({ tone: 'warning', title: '请填写有效的登录超时时间' });
                    return;
                  }
                  addLog({
                    module: '通用配置',
                    action: '保存登录设置',
                    target: '登录验证码与超时',
                    highSensitivity: true,
                    detail: `验证码${captchaEnabled ? '已启用' : '已关闭'}，超时 ${minutes} 分钟`,
                  });
                  pushToast({
                    tone: 'success',
                    title: '登录设置已保存',
                    description: `超时 ${minutes} 分钟`,
                  });
                }}
              >
                保存
              </AegisButton>
            </div>
          </ConfigSection>
        </div>
      )}

      {/* 4. 密码策略 */}
      {activeTab === 'password-policy' && (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3 lg:[grid-template-rows:minmax(0,1fr)]">
          <ConfigSection
            fill
            icon={Lock}
            title="密码策略"
            description="配置密码复杂度、定期轮换与登录失败锁定"
            footer={
              <FormActions
                hint={
                  <span className="inline-flex items-center gap-1.5">
                    <Check className="w-3.5 h-3.5" />
                    {passwordDirty
                      ? '配置已修改，点击保存后才会生效'
                      : '配置已与服务器同步'}
                  </span>
                }
              >
                <AegisButton
                  variant="primary"
                  disabled={!passwordDirty}
                  onClick={() => {
                    if (
                      passwordPolicy.minLength < 6 ||
                      passwordPolicy.maxAgeDays < 1 ||
                      passwordPolicy.failLockCount < 1 ||
                      passwordPolicy.lockSeconds < 1
                    ) {
                      pushToast({ tone: 'warning', title: '请填写有效的密码策略数值' });
                      return;
                    }
                    setPasswordSaved(passwordPolicy);
                    addLog({
                      module: '通用配置',
                      action: '更新密码策略',
                      target: '登录口令与失败锁定',
                      highSensitivity: true,
                      detail: `复杂密码${passwordPolicy.complexEnabled ? '开启' : '关闭'}，最小长度 ${passwordPolicy.minLength}，有效期 ${passwordPolicy.maxAgeDays} 天，失败 ${passwordPolicy.failLockCount} 次锁定 ${passwordPolicy.lockSeconds} 秒，白名单 ${passwordPolicy.whitelist.length} 条`,
                    });
                    pushToast({ tone: 'success', title: '密码策略已保存' });
                  }}
                >
                  保存配置
                </AegisButton>
              </FormActions>
            }
          >
            <div className="rounded-xl border border-violet-200/70 dark:border-violet-400/20 bg-violet-500/[0.07] dark:bg-violet-500/10 px-4 py-3 flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <p className="text-[14px] font-semibold text-violet-700 dark:text-violet-200">复杂密码</p>
                <p className="mt-1 text-[12px] text-slate-500 dark:text-slate-400">
                  关闭后仅校验登录失败锁定，不再限制长度与有效期
                </p>
              </div>
              <div className="shrink-0 rounded-xl border border-slate-200/80 dark:border-white/10 bg-white dark:bg-[#161F33] px-3 py-2 flex items-center gap-3">
                <div>
                  <p className="text-[11px] text-slate-400 mb-1">密码最小长度</p>
                  <NumberStepper
                    value={passwordPolicy.minLength}
                    min={6}
                    max={32}
                    disabled={!passwordPolicy.complexEnabled}
                    onChange={(minLength) => setPasswordPolicy((prev) => ({ ...prev, minLength }))}
                  />
                </div>
                <div className="pl-3 border-l border-slate-200/80 dark:border-white/10">
                  <p className="text-[11px] text-slate-400 mb-1">
                    {passwordPolicy.complexEnabled ? '已启用' : '已关闭'}
                  </p>
                  <AegisSwitch
                    checked={passwordPolicy.complexEnabled}
                    onChange={(checked) =>
                      setPasswordPolicy((prev) => ({ ...prev, complexEnabled: checked }))
                    }
                  />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              {(
                [
                  {
                    label: '密码最长使用天数',
                    hint: '1 表示不限制天数',
                    value: passwordPolicy.maxAgeDays,
                    min: 1,
                    max: 3650,
                    disabled: !passwordPolicy.complexEnabled,
                    onChange: (maxAgeDays: number) =>
                      setPasswordPolicy((prev) => ({ ...prev, maxAgeDays })),
                  },
                  {
                    label: '登录失败锁定次数',
                    hint: '连续失败此次数后触发保护',
                    value: passwordPolicy.failLockCount,
                    min: 1,
                    max: 20,
                    disabled: false,
                    onChange: (failLockCount: number) =>
                      setPasswordPolicy((prev) => ({ ...prev, failLockCount })),
                  },
                  {
                    label: '锁定时长（秒）',
                    hint:
                      passwordPolicy.lockSeconds % 60 === 0
                        ? `锁定时长 = ${passwordPolicy.lockSeconds / 60} 分钟`
                        : `锁定时长 = ${passwordPolicy.lockSeconds} 秒`,
                    value: passwordPolicy.lockSeconds,
                    min: 30,
                    max: 86400,
                    disabled: false,
                    onChange: (lockSeconds: number) =>
                      setPasswordPolicy((prev) => ({ ...prev, lockSeconds })),
                  },
                ] as const
              ).map((field) => (
                <div
                  key={field.label}
                  className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] px-3 py-2.5"
                >
                  <p className="text-[12px] text-slate-500 dark:text-slate-400">{field.label}</p>
                  <div className="mt-2">
                    <NumberStepper
                      value={field.value}
                      min={field.min}
                      max={field.max}
                      disabled={field.disabled}
                      onChange={field.onChange}
                    />
                  </div>
                  <p className="mt-1.5 text-[11px] text-slate-400">{field.hint}</p>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden flex flex-col min-h-[240px]">
              <div className="px-3 py-2.5 flex items-center justify-between gap-3 border-b border-slate-200/75 dark:border-white/[0.07]">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="text-[13px] font-medium text-slate-800 dark:text-slate-100">IP 白名单</span>
                  <span className="text-[11px] text-slate-400">{passwordPolicy.whitelist.length} 条</span>
                </div>
              </div>
              <div className="px-3 py-2.5 flex items-center gap-2 border-b border-slate-200/75 dark:border-white/[0.07]">
                <div className="flex-1 min-w-0">
                  <AegisInput
                    value={whitelistDraft}
                    placeholder="请输入 IP 地址，如 10.0.0.1"
                    onChange={(e) => setWhitelistDraft(e.target.value)}
                  />
                </div>
                <AegisButton
                  variant="default"
                  className="shrink-0"
                  onClick={() => {
                    const ip = whitelistDraft.trim();
                    if (!IPV4_PATTERN.test(ip)) {
                      pushToast({ tone: 'warning', title: '请输入有效的 IPv4 地址' });
                      return;
                    }
                    if (passwordPolicy.whitelist.includes(ip)) {
                      pushToast({ tone: 'warning', title: '该 IP 已在白名单中' });
                      return;
                    }
                    setPasswordPolicy((prev) => ({ ...prev, whitelist: [...prev.whitelist, ip] }));
                    setWhitelistDraft('');
                  }}
                >
                  添加
                </AegisButton>
              </div>
              <div className="grid grid-cols-[64px_1fr_72px] px-3 h-9 items-center text-[12px] text-slate-400 border-b border-slate-200/75 dark:border-white/[0.07]">
                <span>序号</span>
                <span>IP 地址</span>
                <span className="text-right">操作</span>
              </div>
              {passwordPolicy.whitelist.length === 0 ? (
                <QuietEmpty label="暂无白名单 IP" />
              ) : (
                <div className="divide-y divide-slate-200/75 dark:divide-white/[0.07]">
                  {passwordPolicy.whitelist.map((ip, index) => (
                    <div
                      key={ip}
                      className="grid grid-cols-[64px_1fr_72px] px-3 h-10 items-center text-[13px]"
                    >
                      <span className="font-mono tabular-nums text-slate-500">{index + 1}</span>
                      <span className="font-mono text-slate-800 dark:text-slate-100">{ip}</span>
                      <div className="text-right">
                        <AegisButton
                          variant="subtle"
                          size="table"
                          onClick={() =>
                            setPasswordPolicy((prev) => ({
                              ...prev,
                              whitelist: prev.whitelist.filter((item) => item !== ip),
                            }))
                          }
                        >
                          删除
                        </AegisButton>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </ConfigSection>

          <ConfigSection
            fill
            icon={Shield}
            title="解锁登录 IP"
            description="查看因登录失败而暂时锁定的 IP，解锁后可立即重新尝试登录"
            extra={
              <span className="text-[12px] text-slate-400 tabular-nums">{lockedLoginIps.length} 条</span>
            }
            bodyClassName="p-0 flex flex-col min-h-0"
          >
            <div className="grid grid-cols-[1.1fr_0.8fr_1fr_1.2fr_72px] px-4 h-10 items-center text-[12px] text-slate-400 border-b border-slate-200/75 dark:border-white/[0.07]">
              <span>IP 地址</span>
              <span>失败次数</span>
              <span>剩余锁定时间</span>
              <span>锁定截止时间</span>
              <span className="text-right">操作</span>
            </div>
            {lockedLoginIps.length === 0 ? (
              <QuietEmpty label="暂无锁定 IP" />
            ) : (
              <div className="divide-y divide-slate-200/75 dark:divide-white/[0.07]">
                {lockedLoginIps.map((row) => (
                  <div
                    key={row.ip}
                    className="grid grid-cols-[1.1fr_0.8fr_1fr_1.2fr_72px] px-4 h-11 items-center text-[13px]"
                  >
                    <span className="font-mono">{row.ip}</span>
                    <span className="tabular-nums">{row.failCount}</span>
                    <span>{row.remaining}</span>
                    <span className="font-mono text-[12px]">{row.until}</span>
                    <span />
                  </div>
                ))}
              </div>
            )}
          </ConfigSection>
        </div>
      )}

      {/* 5. 通知配置 */}
      {activeTab === 'notification' && (
        <ConfigSection icon={Mail} title="邮件通知">
          <div className="space-y-5">
            <AegisRadioGroup
              label="协议"
              layout="horizontal"
              value={mailNotify.protocol}
              onChange={(protocol) =>
                setMailNotify((prev) => ({
                  ...prev,
                  protocol,
                  port:
                    protocol === 'smtp'
                      ? prev.port === '465'
                        ? '25'
                        : prev.port
                      : prev.port === '25'
                        ? '465'
                        : prev.port,
                }))
              }
              options={[
                { value: 'smtp', label: 'SMTP' },
                { value: 'smtps', label: 'SMTPS' },
              ]}
            />
            <AegisInput
              label="服务地址"
              required
              value={mailNotify.host}
              placeholder="请输入服务地址"
              onChange={(e) => setMailNotify((prev) => ({ ...prev, host: e.target.value }))}
            />
            <AegisInput
              label="服务端口"
              required
              type="number"
              min={1}
              clearable={false}
              value={mailNotify.port}
              placeholder="请输入服务端口"
              onChange={(e) => setMailNotify((prev) => ({ ...prev, port: e.target.value }))}
            />
            <AegisInput
              label="发送邮箱"
              required
              value={mailNotify.sender}
              placeholder="请输入发送邮箱"
              onChange={(e) => setMailNotify((prev) => ({ ...prev, sender: e.target.value }))}
            />
            <AegisInput
              label="密码"
              required
              type="password"
              value={mailNotify.password}
              placeholder="请输入密码"
              onChange={(e) => setMailNotify((prev) => ({ ...prev, password: e.target.value }))}
            />
            <div className="flex justify-end pt-1">
              <AegisButton
                variant="primary"
                onClick={() => {
                  const host = mailNotify.host.trim();
                  const sender = mailNotify.sender.trim();
                  const port = Number(mailNotify.port);
                  if (!host || !sender || !mailNotify.password.trim()) {
                    pushToast({ tone: 'warning', title: '请填写完整的邮件通知信息' });
                    return;
                  }
                  if (!sender.includes('@')) {
                    pushToast({ tone: 'warning', title: '发送邮箱格式不正确' });
                    return;
                  }
                  if (!Number.isInteger(port) || port < 1 || port > 65535) {
                    pushToast({ tone: 'warning', title: '请填写有效的服务端口' });
                    return;
                  }
                  addLog({
                    module: '通用配置',
                    action: '保存通知配置',
                    target: host,
                    detail: `${mailNotify.protocol.toUpperCase()} ${host}:${port}，发送邮箱 ${sender}`,
                  });
                  pushToast({
                    tone: 'success',
                    title: '通知配置已保存',
                    description: `${mailNotify.protocol.toUpperCase()} · ${host}:${port}`,
                  });
                }}
              >
                保存
              </AegisButton>
            </div>
          </div>
        </ConfigSection>
      )}

      {/* 6. 网络配置（独立页，物理接口列表，参考截图一） */}
      {activeTab === 'network-config' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <ListIntro
            icon={Network}
            title="物理网卡"
            description="管理口与业务口的地址、掩码、速率与链路状态"
            extra={
              <span className="font-mono text-[12px] tabular-nums text-slate-400 dark:text-slate-500">
                {interfaces.filter((row) => row.connected).length}/{interfaces.length} 已接入
              </span>
            }
          />
          <AegisTable
            fillHeight
            className="flex-1 min-h-0"
            variant="glass"
            columns={networkColumns}
            data={interfaces}
            rowKey={(row) => row.name}
          />
        </div>
      )}

      {/* 7. 本机访问控制（独立页，参考截图二） */}
      {activeTab === 'host-acl' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          <ListIntro
            icon={Shield}
            title="本机访问控制"
            description="限制允许访问本机 HTTPS 443 管理控制台的源 IP"
            extra={
              <div className="flex items-center gap-3">
                <AegisSwitch
                  label="一键防护"
                  checked={oneClickProtect}
                  onChange={(checked) => {
                setOneClickProtect(checked);
                if (checked) {
                  setAclRules((prev) =>
                    prev.some((r) => r.srcIp === '0.0.0.0/0' && r.action === '禁止')
                      ? prev
                      : [
                          ...prev,
                          {
                            id: `acl-lock-${Date.now()}`,
                            srcIp: '0.0.0.0/0',
                            action: '禁止',
                            scope: 'HTTPS 443',
                            remark: '一键防护',
                            createdAt: nowStamp(),
                          },
                        ]
                  );
                } else {
                  setAclRules((prev) => prev.filter((r) => r.remark !== '一键防护'));
                }
                addLog({
                  module: '通用配置',
                  action: checked ? '开启本机访问一键防护' : '关闭本机访问一键防护',
                  target: '0.0.0.0/0 (HTTPS 443)',
                  highSensitivity: true,
                  detail: checked
                    ? '开启白名单兜底禁止策略（仅允许白名单源 IP 访问）'
                    : '移除 0.0.0.0/0 默认禁止策略',
                });
                pushToast({
                  tone: checked ? 'success' : 'info',
                  title: checked ? '已开启一键防护' : '已关闭一键防护',
                });
              }}
            />
                <AegisButton
                  variant="primary"
                  leftIcon={<Plus className="w-3.5 h-3.5" />}
                  onClick={() => {
                    setAclDraft({ srcIp: '', action: '允许', scope: 'HTTPS 443', remark: '' });
                    setAclModalOpen(true);
                  }}
                >
                  添加规则
                </AegisButton>
              </div>
            }
          />

          <AegisTable
            fillHeight
            className="flex-1 min-h-0"
            variant="glass"
            columns={aclColumns}
            data={aclRules}
            rowKey={(row) => row.id}
            emptyText="暂无本机访问控制策略"
            rowActions={(row) => [
              {
                id: 'delete',
                label: '删除',
                tone: 'danger',
                onClick: () => {
                  setAclRules((prev) => prev.filter((item) => item.id !== row.id));
                  if (row.remark === '一键防护') setOneClickProtect(false);
                  addLog({
                    module: '通用配置',
                    action: '删除本机访问控制规则',
                    target: `${row.srcIp} (${row.action})`,
                    highSensitivity: true,
                    detail: `删除本机访问控制条目 ${row.srcIp} · ${row.scope}`,
                  });
                  pushToast({ tone: 'info', title: `已删除访问控制规则 ${row.srcIp}` });
                },
              },
            ]}
          />
        </div>
      )}

      {/* 8. Syslog 配置 */}
      {activeTab === 'syslog-config' && (
        <ConfigSection
          icon={Mail}
          title="Syslog 配置"
          description="将 NTA 告警实时外发至客户侧 Syslog 接收端。仅外发告警；关闭后不补发暂停期间日志。"
          extra={
            <span
              className={`inline-flex items-center h-7 px-2.5 rounded-lg border text-[12px] font-medium ${
                syslogConfig.enabled
                  ? 'border-emerald-200/90 bg-emerald-50 text-emerald-600 dark:border-emerald-400/30 dark:bg-emerald-500/10 dark:text-emerald-300'
                  : 'border-slate-200/90 bg-white text-slate-500 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300'
              }`}
            >
              {syslogConfig.enabled ? '外发运行中' : '外发已关闭'}
            </span>
          }
          footer={
            <FormActions
              hint={
                <span className="inline-flex items-center gap-1.5">
                  <Check className="w-3.5 h-3.5 text-slate-400" />
                  {syslogDirty
                    ? '配置已修改，点击保存后才会生效'
                    : '配置已与服务器同步，修改后需点击保存才会生效'}
                </span>
              }
            >
              <AegisButton
                variant="default"
                disabled={!syslogDirty}
                onClick={() => {
                  setSyslogConfig(syslogSaved);
                  pushToast({ tone: 'info', title: '已恢复为服务器上的 Syslog 配置' });
                }}
              >
                刷新
              </AegisButton>
              <AegisButton
                variant="primary"
                disabled={!syslogDirty}
                onClick={() => {
                  const host = syslogConfig.host.trim();
                  const port = Number(syslogConfig.port);
                  if (!host) {
                    pushToast({
                      tone: 'warning',
                      title: '请填写接收端地址',
                      description: '请输入接收端 IP 或主机名',
                    });
                    return;
                  }
                  if (!Number.isInteger(port) || port < 1 || port > 65535) {
                    pushToast({ tone: 'warning', title: '请填写有效的端口' });
                    return;
                  }
                  const next = { ...syslogConfig, host, port: String(port) };
                  setSyslogConfig(next);
                  setSyslogSaved(next);
                  addLog({
                    module: '通用配置',
                    action: '保存 Syslog 配置',
                    target: host,
                    detail: `外发${next.enabled ? '开启' : '关闭'} · ${next.protocol} ${host}:${next.port} · ${next.logType}`,
                  });
                  pushToast({
                    tone: 'success',
                    title: 'Syslog 配置已保存',
                    description: next.enabled ? `${next.protocol} ${host}:${next.port}` : '外发已关闭',
                  });
                }}
              >
                保存
              </AegisButton>
            </FormActions>
          }
        >
          <div
            className={`rounded-xl border px-4 py-3.5 flex flex-wrap items-center justify-between gap-4 ${
              syslogConfig.enabled
                ? 'bg-emerald-500/[0.08] border-emerald-200/80 dark:bg-emerald-500/10 dark:border-emerald-400/25'
                : 'bg-violet-500/[0.07] border-violet-200/70 dark:bg-violet-500/10 dark:border-violet-400/20'
            }`}
          >
            <div className="min-w-0">
              <p className="text-[14px] font-semibold text-violet-700 dark:text-violet-200">外发启停</p>
              <p className="mt-1 text-[12px] text-slate-500 dark:text-slate-400 leading-relaxed">
                {syslogConfig.enabled
                  ? '已开启，告警将实时外发；关闭后不补发暂停期间日志'
                  : '已关闭，停止外发；再次开启不会补发关闭期间日志'}
              </p>
            </div>
            <div className="shrink-0 rounded-xl border border-slate-200/80 dark:border-white/10 bg-white dark:bg-[#161F33] px-3 py-2 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
              <p className="text-[12px] text-slate-500 dark:text-slate-400 mb-1.5">外发状态</p>
              <AegisSwitch
                checked={syslogConfig.enabled}
                onChange={(checked) => setSyslogConfig((prev) => ({ ...prev, enabled: checked }))}
              />
            </div>
          </div>

          <AegisInput
            label="接收端地址"
            required
            placeholder="请输入接收端 IP 或主机名"
            value={syslogConfig.host}
            onChange={(e) => setSyslogConfig((prev) => ({ ...prev, host: e.target.value }))}
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <AegisInput
              label="端口"
              required
              type="number"
              min={1}
              max={65535}
              clearable={false}
              value={syslogConfig.port}
              onChange={(e) => setSyslogConfig((prev) => ({ ...prev, port: e.target.value }))}
            />
            <AegisSelect
              label="协议"
              required
              variant="standard"
              value={syslogConfig.protocol}
              onChange={(v) => setSyslogConfig((prev) => ({ ...prev, protocol: v }))}
              options={[
                { value: 'TCP', label: 'TCP' },
                { value: 'UDP', label: 'UDP' },
              ]}
            />
            <AegisInput label="Tag (固定)" disabled value={syslogConfig.fixedTag} onChange={() => {}} />
            <AegisSelect
              label="外发日志"
              required
              variant="standard"
              value={syslogConfig.logType}
              onChange={(v) => setSyslogConfig((prev) => ({ ...prev, logType: v }))}
              options={[{ value: '告警日志', label: '告警日志' }]}
            />
          </div>
        </ConfigSection>
      )}

      {/* 弹窗 1：修改定时任务频率 */}
      <AegisModal
        open={Boolean(editingTask)}
        onClose={() => setEditingTask(null)}
        size="standard"
        title={editingTask ? `调整执行频率 · ${editingTask.name}` : '调整执行频率'}
        subtitle="支持按固定间隔分钟或每天指定时刻运行"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEditingTask(null)}>
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={handleSaveTaskFrequency}>
              保存频率
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <AegisRadioGroup
            label="调度模式"
            value={taskDraft.mode}
            onChange={(v) => setTaskDraft((prev) => ({ ...prev, mode: v as 'daily' | 'interval' }))}
            options={[
              { value: 'daily', label: '每天定时' },
              { value: 'interval', label: '固定间隔（分钟）' },
            ]}
          />

          {taskDraft.mode === 'daily' ? (
            <AegisInput
              label="每日执行时刻 (HH:mm:ss)"
              placeholder="00:00:00"
              value={taskDraft.dailyTime}
              onChange={(e) => setTaskDraft((prev) => ({ ...prev, dailyTime: e.target.value }))}
            />
          ) : (
            <AegisInput
              label="执行间隔（分钟）"
              type="number"
              min={1}
              max={1440}
              value={taskDraft.intervalMinutes}
              onChange={(e) =>
                setTaskDraft((prev) => ({ ...prev, intervalMinutes: e.target.value }))
              }
            />
          )}
        </div>
      </AegisModal>

      {/* 弹窗：添加本机访问控制策略 */}
      <AegisModal
        open={aclModalOpen}
        onClose={() => setAclModalOpen(false)}
        size="standard"
        title="添加本机访问控制策略"
        subtitle="配置允许或禁止访问本机管理接口的源 IP 策略"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setAclModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                const ip = aclDraft.srcIp.trim();
                if (!ip) {
                  pushToast({ tone: 'warning', title: '请输入源 IP 或网段' });
                  return;
                }
                const entry: HostAclRule = {
                  id: `acl-${Date.now()}`,
                  srcIp: ip,
                  action: aclDraft.action,
                  scope: aclDraft.scope,
                  remark: aclDraft.remark.trim() || '-',
                  createdAt: nowStamp(),
                };
                setAclRules((prev) => [entry, ...prev]);
                addLog({
                  module: '通用配置',
                  action: '新增本机访问控制规则',
                  target: `${ip} (${aclDraft.action})`,
                  highSensitivity: true,
                  detail: `新增规则：${aclDraft.action} ${ip} 访问 ${aclDraft.scope}`,
                });
                pushToast({ tone: 'success', title: `已添加规则 ${ip}` });
                setAclModalOpen(false);
              }}
            >
              确认添加
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <AegisInput
            label="源 IP / 网段"
            required
            placeholder="例如 10.60.66.20 或 10.60.66.0/24"
            value={aclDraft.srcIp}
            onChange={(e) => setAclDraft((prev) => ({ ...prev, srcIp: e.target.value }))}
          />
          <AegisSelect
            label="访问策略"
            variant="standard"
            value={aclDraft.action}
            onChange={(v) => setAclDraft((prev) => ({ ...prev, action: v as '允许' | '禁止' }))}
            options={[
              { value: '允许', label: '允许' },
              { value: '禁止', label: '禁止' },
            ]}
          />
          <AegisSelect
            label="控制范围"
            variant="standard"
            value={aclDraft.scope}
            onChange={(v) => setAclDraft((prev) => ({ ...prev, scope: v }))}
            options={[
              { value: 'HTTPS 443', label: 'HTTPS 443' },
              { value: 'SSH 22', label: 'SSH 22' },
              { value: '全部管理端口', label: '全部管理端口' },
            ]}
          />
          <AegisInput
            label="备注"
            placeholder="可选，如运维堡垒机"
            value={aclDraft.remark}
            onChange={(e) => setAclDraft((prev) => ({ ...prev, remark: e.target.value }))}
          />
        </div>
      </AegisModal>

    </div>
  );
}
