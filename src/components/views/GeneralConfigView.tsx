import React, { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  KeyRound,
  Loader2,
  Mail,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisCheckbox,
  AegisInput,
  AegisModal,
  AegisRadioGroup,
  AegisSelect,
  AegisSwitch,
  AegisTable,
  AegisTableColumn,
  AegisTabs,
  AegisTextarea,
} from '../ui';

type GeneralTabId =
  | 'scheduled-tasks'
  | 'time-sync'
  | 'login-policy'
  | 'password-policy'
  | 'notification'
  | 'network-config'
  | 'host-acl'
  | 'syslog-config'
  | 'hawk-maintenance'
  | 'group-open-key';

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
    name: 'ETH3',
    ip: '-',
    netmask: '-',
    mac: '24:6e:96:1b:5c:f7',
    speed: 'Unknown!',
    connected: false,
  },
  {
    seq: 2,
    name: 'ETH5',
    ip: '-',
    netmask: '-',
    mac: '90:e2:ba:9c:97:39',
    speed: 'Unknown!',
    connected: false,
  },
  {
    seq: 3,
    name: 'MGMT0',
    ip: '10.70.70.120',
    netmask: '255.255.255.0',
    mac: '24:6e:96:1b:5c:f4',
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

const DEFAULT_OEM = {
  platformName: 'AegisXDR',
  browserTitle: 'AegisXDR · 风险治理平台',
  loginTitle: '风险治理与威胁响应控制台',
  loginSubtitle: '全域资产测绘 · 旁路 NDR 检测 · 闭环风险处置',
  copyright: '© 2026 澜弧科技 · 保留所有权利',
};

export function GeneralConfigView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();
  const { hawkStatus, updateHawkStatus, pendingGeneralTab, setPendingGeneralTab } =
    useThreatEngine();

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
  const [timeConfig, setTimeConfig] = useState({
    timezone: 'Asia/Shanghai',
    ntpEnabled: true,
    primaryNtp: 'ntp1.aliyun.com',
    secondaryNtp: 'pool.ntp.org',
    syncIntervalHours: '6',
    lastSyncedAt: '2026-12-09 06:00:00',
  });

  // 3. 登录配置（含 OEM 定制）
  const [loginConfig, setLoginConfig] = useState({
    sessionTimeoutMin: '30',
    maxFailAttempts: '5',
    lockMinutes: '15',
    captchaEnabled: true,
    singleSessionOnly: false,
    mfaRequired: false,
  });
  const [oemConfig, setOemConfig] = useState(DEFAULT_OEM);

  // 4. 密码策略
  const [passwordPolicy, setPasswordPolicy] = useState({
    minLength: '10',
    requireUpper: true,
    requireLower: true,
    requireDigit: true,
    requireSpecial: true,
    expireDays: '90',
    historyCount: '5',
    forceChangeFirstLogin: true,
  });

  // 5. 通知配置（独立 Tab）
  const [notifyConfig, setNotifyConfig] = useState({
    emailEnabled: true,
    smtpHost: 'smtp.corp.local',
    smtpPort: '465',
    smtpSsl: true,
    senderEmail: 'aegis-alert@corp.local',
    alertReceivers: 'soc-team@corp.local, sec-oncall@corp.local',
    webhookEnabled: false,
    webhookUrl: 'https://hooks.corp.local/aegis-alert',
  });

  // 6. 网络配置（独立 Tab，接口列表）
  const [interfaces, setInterfaces] = useState<NetworkInterfaceRow[]>(INITIAL_INTERFACES);
  const [editingIface, setEditingIface] = useState<NetworkInterfaceRow | null>(null);
  const [ifaceDraft, setIfaceDraft] = useState({ ip: '', netmask: '' });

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

  // 8. Syslog 配置（独立 Tab，参考截图三）
  const [syslogConfig, setSyslogConfig] = useState({
    enabled: false,
    host: '',
    port: '514',
    protocol: 'TCP',
    fixedTag: 'nta_alert:',
    logType: '告警日志',
    lastSyncedAt: '2026-12-09 09:42:00',
  });

  // 9. Hawk 系统维护（与系统状态共享状态）
  const hawkServiceOnline = hawkStatus.serviceOnline;
  const hawkLicenseId = hawkStatus.licenseId;
  const hawkLicenseExpire = hawkStatus.licenseExpire;
  const [hawkChecking, setHawkChecking] = useState(false);
  const [hawkLicenseModalOpen, setHawkLicenseModalOpen] = useState(false);
  const [hawkNewKey, setHawkNewKey] = useState('');
  const [hawkPluginLatest, setHawkPluginLatest] = useState(true);
  const [hawkUserDict, setHawkUserDict] = useState(
    'user\nroot\nceshi\nsuper1\nceshi123\nadmin123\nsysadmin\ntest'
  );
  const [hawkPassDict, setHawkPassDict] = useState(
    '123456\npassword\n12345678\n1234\nadmin@123\npussy\n12345\ndragon'
  );
  const [hawkEngine, setHawkEngine] = useState({
    portRate: '1000',
    tcpTimeoutSec: '3',
    sourceIp: '',
    excludeIps: '',
    fingerprintRate: '200',
    vulnRate: '200',
    fingerprintThreads: '10',
    vulnThreads: '10',
    fingerprintTimeout: '2',
    vulnTimeout: '15',
    synRetries: '3',
    tcpRetries: '3',
    fingerprintRetries: '2',
    vulnRetries: '2',
    hostRateLimit: '0',
    dnsOrder: 'l',
    ipv4: true,
    ipv6: true,
    dnsResolvers:
      'udp:8.8.4.4:53\nudp:9.9.9.9:53\nudp:149.112.112.112:53\nudp:208.67.222.222:53',
    excludeCdn: true,
    systemDns: true,
    ptrReverse: false,
    scanAllDnsIp: false,
  });
  const [hawkAdvancedOpen, setHawkAdvancedOpen] = useState(false);

  // 10. 集团开放密钥
  const [groupOpenKey, setGroupOpenKey] = useState({
    enabled: true,
    appId: 'grp-aegis-904182a0',
    secretKey: 'ak_live_7f92c810e43b49d28a11c39f2094be81',
    allowedIps: '10.70.0.0/16',
    updatedAt: '2026-12-09 09:10:00',
  });
  const [copiedSecret, setCopiedSecret] = useState(false);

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

  return (
    <div className="space-y-4">
      <PageHeader
        title="通用配置"
        subtitle="配置系统基础参数与全局运行策略"
        actions={
          activeTab === 'host-acl' ? (
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={() => {
                setAclDraft({ srcIp: '', action: '允许', scope: 'HTTPS 443', remark: '' });
                setAclModalOpen(true);
              }}
            >
              添加
            </AegisButton>
          ) : undefined
        }
      />

      <AegisTabs
        variant="underline"
        value={activeTab}
        onChange={(v) => setActiveTab(v)}
        items={[
          { id: 'scheduled-tasks', label: '定时任务' },
          { id: 'time-sync', label: '时间配置' },
          { id: 'login-policy', label: '登录配置' },
          { id: 'password-policy', label: '密码策略' },
          { id: 'notification', label: '通知配置' },
          { id: 'network-config', label: '网络配置' },
          { id: 'host-acl', label: '本机访问控制' },
          { id: 'syslog-config', label: 'Syslog配置' },
          { id: 'hawk-maintenance', label: 'Hawk系统维护' },
          { id: 'group-open-key', label: '集团开放密钥' },
        ]}
      />

      {/* 1. 定时任务 */}
      {activeTab === 'scheduled-tasks' && (
        <section className={`${CARD_SURFACE} overflow-hidden divide-y divide-slate-200/75 dark:divide-white/[0.07]`}>
          {tasks.map((task) => (
            <div
              key={task.id}
              className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 hover:bg-slate-50/70 dark:hover:bg-white/[0.02] transition-colors"
            >
              <div className="min-w-[160px] flex-1">
                <div className="text-[13.5px] font-medium text-slate-900 dark:text-white">
                  {task.name}
                </div>
                <div className="mt-0.5 font-mono text-[11.5px] tabular-nums text-slate-400 dark:text-slate-500">
                  上次执行：{task.lastRunAt} · 耗时 {task.lastDuration}
                </div>
              </div>

              <div className="flex items-center gap-2 text-[13px] text-slate-600 dark:text-slate-300">
                <span>执行频率：</span>
                <span className="font-mono tabular-nums text-slate-800 dark:text-slate-100">
                  {formatFrequencyText(task)}
                </span>
                <button
                  type="button"
                  title="修改执行频率"
                  onClick={() => openEditTask(task)}
                  className="p-1.5 rounded-lg text-violet-600 dark:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer"
                >
                  <Pencil className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="flex items-center justify-end min-w-[100px]">
                <button
                  type="button"
                  disabled={task.running}
                  onClick={() => handleRunTaskNow(task)}
                  title="立即执行一次"
                  className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg text-[12.5px] font-medium text-violet-600 dark:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer disabled:opacity-50"
                >
                  {task.running ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Send className="w-3.5 h-3.5" />
                  )}
                  <span>{task.running ? '执行中...' : '立即执行'}</span>
                </button>
              </div>
            </div>
          ))}
        </section>
      )}

      {/* 2. 时间配置 */}
      {activeTab === 'time-sync' && (
        <section className={`${CARD_SURFACE} p-6 space-y-5`}>
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200/75 dark:border-white/[0.07]">
            <div>
              <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                系统时区与 NTP 校时
              </h2>
              <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
                确保审计日志、告警五元组与调度任务时间基准一致
              </p>
            </div>
            <div className="font-mono text-[12.5px] tabular-nums text-slate-600 dark:text-slate-300">
              当前设备时间：{nowStamp()}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <AegisSelect
              label="系统时区"
              variant="standard"
              value={timeConfig.timezone}
              onChange={(v) => setTimeConfig((prev) => ({ ...prev, timezone: v }))}
              options={[
                { value: 'Asia/Shanghai', label: 'Asia/Shanghai (UTC+08:00 北京时间)' },
                { value: 'UTC', label: 'UTC (协调世界时)' },
                { value: 'Asia/Tokyo', label: 'Asia/Tokyo (UTC+09:00)' },
              ]}
            />
            <AegisSelect
              label="自动校时周期"
              variant="standard"
              value={timeConfig.syncIntervalHours}
              onChange={(v) => setTimeConfig((prev) => ({ ...prev, syncIntervalHours: v }))}
              options={[
                { value: '1', label: '每 1 小时同步' },
                { value: '6', label: '每 6 小时同步（推荐）' },
                { value: '24', label: '每 24 小时同步' },
              ]}
            />
            <AegisInput
              label="主 NTP 服务器地址"
              value={timeConfig.primaryNtp}
              onChange={(e) => setTimeConfig((prev) => ({ ...prev, primaryNtp: e.target.value }))}
            />
            <AegisInput
              label="备用 NTP 服务器地址"
              value={timeConfig.secondaryNtp}
              onChange={(e) => setTimeConfig((prev) => ({ ...prev, secondaryNtp: e.target.value }))}
            />
          </div>

          <div className="p-3.5 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08]">
            <AegisSwitch
              label="启用 NTP 自动时间同步"
              description={`上次校时成功时间：${timeConfig.lastSyncedAt}`}
              checked={timeConfig.ntpEnabled}
              onChange={(checked) => setTimeConfig((prev) => ({ ...prev, ntpEnabled: checked }))}
            />
          </div>

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <AegisButton
              variant="default"
              onClick={() => {
                const stamp = nowStamp();
                setTimeConfig((prev) => ({ ...prev, lastSyncedAt: stamp }));
                addLog({
                  module: '通用配置',
                  action: '立即 NTP 校时',
                  target: timeConfig.primaryNtp,
                  detail: `向 ${timeConfig.primaryNtp} 校时成功，时间偏差 +2ms`,
                });
                pushToast({
                  tone: 'success',
                  title: 'NTP 校时成功',
                  description: `同步节点 ${timeConfig.primaryNtp} · 偏差 +2ms`,
                });
              }}
            >
              立即校时
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                addLog({
                  module: '通用配置',
                  action: '保存时间配置',
                  target: `${timeConfig.timezone} · ${timeConfig.primaryNtp}`,
                  detail: `时区 ${timeConfig.timezone}，NTP ${
                    timeConfig.ntpEnabled ? '开启' : '关闭'
                  }`,
                });
                pushToast({ tone: 'success', title: '时间配置已保存生效' });
              }}
            >
              保存配置
            </AegisButton>
          </div>
        </section>
      )}

      {/* 3. 登录配置（合并 OEM 品牌与门户定制） */}
      {activeTab === 'login-policy' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          {/* 左 7 列：登录安全策略 + OEM 品牌定制表单 */}
          <div className="xl:col-span-7 space-y-4">
            <section className={`${CARD_SURFACE} p-6 space-y-5`}>
              <div className="pb-3 border-b border-slate-200/75 dark:border-white/[0.07]">
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  会话与登录安全策略
                </h2>
                <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
                  控制空闲会话超时、登录失败锁定及认证方式
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <AegisInput
                  label="空闲会话超时（分钟）"
                  type="number"
                  min={5}
                  value={loginConfig.sessionTimeoutMin}
                  onChange={(e) =>
                    setLoginConfig((prev) => ({ ...prev, sessionTimeoutMin: e.target.value }))
                  }
                />
                <AegisInput
                  label="连续失败锁定阈值（次）"
                  type="number"
                  min={3}
                  value={loginConfig.maxFailAttempts}
                  onChange={(e) =>
                    setLoginConfig((prev) => ({ ...prev, maxFailAttempts: e.target.value }))
                  }
                />
                <AegisInput
                  label="账号锁定时长（分钟）"
                  type="number"
                  min={5}
                  value={loginConfig.lockMinutes}
                  onChange={(e) =>
                    setLoginConfig((prev) => ({ ...prev, lockMinutes: e.target.value }))
                  }
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 p-4 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08]">
                <AegisSwitch
                  label="登录图形验证码"
                  description="防止自动化口令爆破"
                  checked={loginConfig.captchaEnabled}
                  onChange={(checked) =>
                    setLoginConfig((prev) => ({ ...prev, captchaEnabled: checked }))
                  }
                />
                <AegisSwitch
                  label="限制单终端登录"
                  description="同账号新登录踢出旧会话"
                  checked={loginConfig.singleSessionOnly}
                  onChange={(checked) =>
                    setLoginConfig((prev) => ({ ...prev, singleSessionOnly: checked }))
                  }
                />
                <AegisSwitch
                  label="双因素认证 (MFA)"
                  description="登录校验 TOTP 动态令牌"
                  checked={loginConfig.mfaRequired}
                  onChange={(checked) =>
                    setLoginConfig((prev) => ({ ...prev, mfaRequired: checked }))
                  }
                />
              </div>
            </section>

            {/* 同页下方：OEM 品牌与登录页定制 */}
            <section className={`${CARD_SURFACE} p-6 space-y-4`}>
              <div className="pb-3 border-b border-slate-200/75 dark:border-white/[0.07]">
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  OEM 品牌与登录门户定制
                </h2>
                <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
                  自定义平台名称、登录页标题欢迎语、浏览器页签标题与页脚版权声明
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <AegisInput
                  label="平台品牌名称"
                  value={oemConfig.platformName}
                  onChange={(e) =>
                    setOemConfig((prev) => ({ ...prev, platformName: e.target.value }))
                  }
                />
                <AegisInput
                  label="浏览器标签页标题"
                  value={oemConfig.browserTitle}
                  onChange={(e) =>
                    setOemConfig((prev) => ({ ...prev, browserTitle: e.target.value }))
                  }
                />
              </div>

              <AegisInput
                label="登录页主标题"
                value={oemConfig.loginTitle}
                onChange={(e) =>
                  setOemConfig((prev) => ({ ...prev, loginTitle: e.target.value }))
                }
              />
              <AegisInput
                label="登录页副标题 / 欢迎语"
                value={oemConfig.loginSubtitle}
                onChange={(e) =>
                  setOemConfig((prev) => ({ ...prev, loginSubtitle: e.target.value }))
                }
              />
              <AegisInput
                label="页脚版权声明"
                value={oemConfig.copyright}
                onChange={(e) =>
                  setOemConfig((prev) => ({ ...prev, copyright: e.target.value }))
                }
              />

              <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2">
                <AegisButton
                  variant="default"
                  leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
                  onClick={() => {
                    setOemConfig(DEFAULT_OEM);
                    addLog({
                      module: '通用配置',
                      action: '恢复默认 OEM 配置',
                      target: '登录门户与品牌标识',
                      detail: '恢复为默认 AegisXDR 品牌与版权信息',
                    });
                    pushToast({ tone: 'info', title: '已恢复默认 OEM 品牌信息' });
                  }}
                >
                  恢复默认 OEM
                </AegisButton>
                <AegisButton
                  variant="primary"
                  onClick={() => {
                    document.title = oemConfig.browserTitle || 'AegisXDR';
                    addLog({
                      module: '通用配置',
                      action: '保存登录与 OEM 配置',
                      target: oemConfig.platformName,
                      highSensitivity: true,
                      detail: `会话超时 ${loginConfig.sessionTimeoutMin} 分钟，失败锁定 ${loginConfig.maxFailAttempts} 次，平台名称「${oemConfig.platformName}」`,
                    });
                    pushToast({
                      tone: 'success',
                      title: '登录与 OEM 配置已保存生效',
                      description: `已同步更新门户标识「${oemConfig.platformName}」`,
                    });
                  }}
                >
                  保存配置
                </AegisButton>
              </div>
            </section>
          </div>

          {/* 右 5 列：登录门户实时预览 */}
          <section className={`xl:col-span-5 ${CARD_SURFACE} p-6 space-y-4`}>
            <div className="flex items-center justify-between pb-3 border-b border-slate-200/75 dark:border-white/[0.07]">
              <h3 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                登录门户实时预览
              </h3>
              <span className="text-[11.5px] text-slate-400">所见即所得</span>
            </div>

            <div className="rounded-xl bg-[#111827] border border-white/10 p-6 space-y-5 text-white">
              <div className="text-center space-y-2.5">
                <div className="mx-auto w-10 h-10 rounded-xl bg-gradient-to-br from-violet-500 to-purple-800 flex items-center justify-center shadow-lg">
                  <ShieldCheck className="w-5 h-5 text-white" />
                </div>
                <div className="text-[15px] font-semibold tracking-tight">
                  {oemConfig.platformName || 'AegisXDR'}
                </div>
                <div className="text-[13px] text-slate-200">{oemConfig.loginTitle}</div>
                <div className="text-[11.5px] text-slate-400">{oemConfig.loginSubtitle}</div>
              </div>

              <div className="space-y-2.5 text-left">
                <div className="h-8 rounded-lg bg-white/[0.06] border border-white/10 px-3 flex items-center text-[11.5px] text-slate-400">
                  账号：admin
                </div>
                <div className="h-8 rounded-lg bg-white/[0.06] border border-white/10 px-3 flex items-center text-[11.5px] text-slate-400">
                  密码：••••••••••
                </div>
                {loginConfig.captchaEnabled && (
                  <div className="grid grid-cols-3 gap-2">
                    <div className="col-span-2 h-8 rounded-lg bg-white/[0.06] border border-white/10 px-3 flex items-center text-[11.5px] text-slate-400">
                      验证码
                    </div>
                    <div className="h-8 rounded-lg bg-violet-500/20 border border-violet-400/30 flex items-center justify-center font-mono text-[12px] tracking-widest text-violet-200">
                      7K9M
                    </div>
                  </div>
                )}
                <div className="h-8 rounded-lg bg-violet-600 flex items-center justify-center text-[12px] font-medium">
                  登录控制台
                </div>
              </div>

              <div className="pt-3 border-t border-white/10 text-center text-[11px] text-slate-500">
                {oemConfig.copyright}
              </div>
            </div>
          </section>
        </div>
      )}

      {/* 4. 密码策略 */}
      {activeTab === 'password-policy' && (
        <section className={`${CARD_SURFACE} p-6 space-y-5`}>
          <div className="pb-4 border-b border-slate-200/75 dark:border-white/[0.07]">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              口令复杂度与定期轮换策略
            </h2>
            <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
              新建账号、密码重置与用户自助改密均受此策略校验
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <AegisInput
              label="最小密码长度（位）"
              type="number"
              min={8}
              value={passwordPolicy.minLength}
              onChange={(e) =>
                setPasswordPolicy((prev) => ({ ...prev, minLength: e.target.value }))
              }
            />
            <AegisInput
              label="密码最长有效期（天）"
              type="number"
              min={30}
              value={passwordPolicy.expireDays}
              onChange={(e) =>
                setPasswordPolicy((prev) => ({ ...prev, expireDays: e.target.value }))
              }
            />
            <AegisInput
              label="历史密码禁止重复次数"
              type="number"
              min={1}
              value={passwordPolicy.historyCount}
              onChange={(e) =>
                setPasswordPolicy((prev) => ({ ...prev, historyCount: e.target.value }))
              }
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 p-4 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08]">
            <AegisSwitch
              label="必须包含大写字母"
              checked={passwordPolicy.requireUpper}
              onChange={(checked) =>
                setPasswordPolicy((prev) => ({ ...prev, requireUpper: checked }))
              }
            />
            <AegisSwitch
              label="必须包含小写字母"
              checked={passwordPolicy.requireLower}
              onChange={(checked) =>
                setPasswordPolicy((prev) => ({ ...prev, requireLower: checked }))
              }
            />
            <AegisSwitch
              label="必须包含数字"
              checked={passwordPolicy.requireDigit}
              onChange={(checked) =>
                setPasswordPolicy((prev) => ({ ...prev, requireDigit: checked }))
              }
            />
            <AegisSwitch
              label="必须包含特殊字符"
              checked={passwordPolicy.requireSpecial}
              onChange={(checked) =>
                setPasswordPolicy((prev) => ({ ...prev, requireSpecial: checked }))
              }
            />
            <AegisSwitch
              label="首次登录强制改密"
              checked={passwordPolicy.forceChangeFirstLogin}
              onChange={(checked) =>
                setPasswordPolicy((prev) => ({ ...prev, forceChangeFirstLogin: checked }))
              }
            />
          </div>

          <div className="flex justify-end pt-2">
            <AegisButton
              variant="primary"
              onClick={() => {
                addLog({
                  module: '通用配置',
                  action: '更新密码策略',
                  target: '全局口令复杂度规则',
                  highSensitivity: true,
                  detail: `最小长度 ${passwordPolicy.minLength} 位，有效期 ${passwordPolicy.expireDays} 天`,
                });
                pushToast({ tone: 'success', title: '密码策略已保存生效' });
              }}
            >
              保存配置
            </AegisButton>
          </div>
        </section>
      )}

      {/* 5. 通知配置（独立页） */}
      {activeTab === 'notification' && (
        <section className={`${CARD_SURFACE} p-6 space-y-5`}>
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200/75 dark:border-white/[0.07]">
            <div>
              <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                邮件与 Webhook 告警通知配置
              </h2>
              <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
                配置安全告警、漏洞通告与授权到期提醒的邮件及 Webhook 推送通道
              </p>
            </div>
            <AegisSwitch
              label="启用邮件告警通知"
              checked={notifyConfig.emailEnabled}
              onChange={(checked) =>
                setNotifyConfig((prev) => ({ ...prev, emailEnabled: checked }))
              }
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <AegisInput
              label="SMTP 服务器地址"
              value={notifyConfig.smtpHost}
              onChange={(e) => setNotifyConfig((prev) => ({ ...prev, smtpHost: e.target.value }))}
            />
            <AegisInput
              label="SMTP 端口"
              type="number"
              value={notifyConfig.smtpPort}
              onChange={(e) => setNotifyConfig((prev) => ({ ...prev, smtpPort: e.target.value }))}
            />
            <AegisInput
              label="发件人邮箱"
              value={notifyConfig.senderEmail}
              onChange={(e) =>
                setNotifyConfig((prev) => ({ ...prev, senderEmail: e.target.value }))
              }
            />
          </div>

          <AegisInput
            label="接收通知邮箱（多个以逗号分隔）"
            value={notifyConfig.alertReceivers}
            onChange={(e) =>
              setNotifyConfig((prev) => ({ ...prev, alertReceivers: e.target.value }))
            }
          />

          <div className="pt-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-4">
            <AegisSwitch
              label="启用 Webhook 机器人推送"
              description="支持对接企微、钉钉或飞书安全运维群机器人"
              checked={notifyConfig.webhookEnabled}
              onChange={(checked) =>
                setNotifyConfig((prev) => ({ ...prev, webhookEnabled: checked }))
              }
            />
            <AegisInput
              label="Webhook 回调地址"
              value={notifyConfig.webhookUrl}
              onChange={(e) =>
                setNotifyConfig((prev) => ({ ...prev, webhookUrl: e.target.value }))
              }
            />
          </div>

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <AegisButton
              variant="default"
              onClick={() => {
                addLog({
                  module: '通用配置',
                  action: '发送测试通知',
                  target: notifyConfig.alertReceivers,
                  detail: `向 ${notifyConfig.alertReceivers} 发送测试告警通知成功`,
                });
                pushToast({ tone: 'success', title: '测试通知发送成功' });
              }}
            >
              发送测试
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                addLog({
                  module: '通用配置',
                  action: '保存通知配置',
                  target: notifyConfig.smtpHost,
                  detail: `邮件通知${notifyConfig.emailEnabled ? '开启' : '关闭'}，Webhook ${
                    notifyConfig.webhookEnabled ? '开启' : '关闭'
                  }`,
                });
                pushToast({ tone: 'success', title: '通知配置已保存' });
              }}
            >
              保存配置
            </AegisButton>
          </div>
        </section>
      )}

      {/* 6. 网络配置（独立页，物理接口列表，参考截图一） */}
      {activeTab === 'network-config' && (
        <div className="space-y-4">
          <AegisTable
            variant="glass"
            columns={networkColumns}
            data={interfaces}
            rowKey={(row) => row.name}
            rowActions={(row) => [
              {
                id: 'edit-iface',
                label: '配置 IP',
                onClick: () => {
                  setEditingIface(row);
                  setIfaceDraft({
                    ip: row.ip === '-' ? '' : row.ip,
                    netmask: row.netmask === '-' ? '255.255.255.0' : row.netmask,
                  });
                },
              },
            ]}
          />
        </div>
      )}

      {/* 7. 本机访问控制（独立页，参考截图二） */}
      {activeTab === 'host-acl' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between px-1">
            <span className="text-[12.5px] text-slate-500 dark:text-slate-400">
              限制允许访问本机 HTTPS 443 管理控制台的源 IP 白名单策略
            </span>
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
          </div>

          <AegisTable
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

      {/* 8. Syslog 配置（独立页，参考截图三） */}
      {activeTab === 'syslog-config' && (
        <section className={`${CARD_SURFACE} max-w-4xl p-6 space-y-5`}>
          <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-200/75 dark:border-white/[0.07]">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-violet-500/10 dark:bg-violet-500/15 border border-violet-500/20 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                <Mail className="w-4 h-4" />
              </div>
              <div>
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  Syslog 配置
                </h2>
                <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
                  将 NTA 告警实时外发至客户侧 Syslog 接收端。仅外发告警；关闭后不补发暂停期间日志。
                </p>
              </div>
            </div>
            <span
              className={`inline-flex items-center gap-1.5 text-[12px] font-medium ${
                syslogConfig.enabled
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-slate-400 dark:text-slate-500'
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  syslogConfig.enabled ? 'bg-emerald-500' : 'bg-slate-400'
                }`}
              />
              <span>{syslogConfig.enabled ? '外发运行中' : '外发已关闭'}</span>
            </span>
          </div>

          <div className="p-4 rounded-xl bg-violet-500/[0.06] dark:bg-violet-500/[0.08] border border-violet-500/15 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="text-[13.5px] font-semibold text-violet-900 dark:text-violet-200">
                外发启停
              </div>
              <div className="text-[12px] text-slate-600 dark:text-slate-300 mt-0.5">
                {syslogConfig.enabled
                  ? '已开启，实时推送匹配日志至客户侧 Syslog 接收端'
                  : '已关闭，停止外发；再次开启不会补发关闭期间日志'}
              </div>
            </div>
            <AegisSwitch
              label="外发状态"
              checked={syslogConfig.enabled}
              onChange={(checked) =>
                setSyslogConfig((prev) => ({ ...prev, enabled: checked }))
              }
            />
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
                { value: 'TLS', label: 'TLS' },
              ]}
            />
            <AegisInput label="Tag（固定）" disabled value={syslogConfig.fixedTag} onChange={() => {}} />
            <AegisSelect
              label="外发日志"
              required
              variant="standard"
              value={syslogConfig.logType}
              onChange={(v) => setSyslogConfig((prev) => ({ ...prev, logType: v }))}
              options={[
                { value: '告警日志', label: '告警日志' },
                { value: '阻断日志', label: '阻断日志' },
                { value: '操作日志', label: '操作日志' },
                { value: '全部日志', label: '全部日志' },
              ]}
            />
          </div>

          <div className="pt-3 border-t border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
            <span className="text-[12px] text-slate-400 dark:text-slate-500">
              配置已与服务器同步，修改后需点击保存才会生效（上次同步 {syslogConfig.lastSyncedAt}）
            </span>
            <div className="flex items-center gap-2">
              <AegisButton
                variant="default"
                onClick={() => {
                  setSyslogConfig((prev) => ({ ...prev, lastSyncedAt: nowStamp() }));
                  pushToast({ tone: 'info', title: '已刷新 Syslog 当前同步配置' });
                }}
              >
                刷新
              </AegisButton>
              <AegisButton
                variant="primary"
                onClick={() => {
                  if (syslogConfig.enabled && !syslogConfig.host.trim()) {
                    pushToast({
                      tone: 'warning',
                      title: '请填写接收端地址',
                      description: '开启 Syslog 外发时必须指定接收端 IP 或主机名',
                    });
                    return;
                  }
                  const stamp = nowStamp();
                  setSyslogConfig((prev) => ({ ...prev, lastSyncedAt: stamp }));
                  addLog({
                    module: '通用配置',
                    action: '保存 Syslog 配置',
                    target: syslogConfig.host.trim() || '未配置接收端',
                    detail: `外发${syslogConfig.enabled ? '开启' : '关闭'} · 协议 ${
                      syslogConfig.protocol
                    } · 端口 ${syslogConfig.port} · 类型 ${syslogConfig.logType}`,
                  });
                  pushToast({ tone: 'success', title: 'Syslog 配置已保存生效' });
                }}
              >
                保存
              </AegisButton>
            </div>
          </div>
        </section>
      )}

      {/* 9. Hawk 系统维护（优化双栏密度与参数分组，完整保留原功能数据） */}
      {activeTab === 'hawk-maintenance' && (
        <div className="space-y-4">
          {/* 顶部服务状态与核心摘要条 */}
          <section
            className={`${CARD_SURFACE} px-5 py-3 flex flex-wrap items-center justify-between gap-3`}
          >
            <div className="flex flex-wrap items-center gap-3 text-[13px]">
              <span
                className={`inline-flex items-center gap-1.5 font-mono text-[11.5px] font-semibold ${
                  hawkChecking
                    ? 'text-violet-600 dark:text-violet-300'
                    : hawkServiceOnline
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-rose-600 dark:text-rose-400'
                }`}
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    hawkChecking
                      ? 'bg-violet-500 animate-pulse'
                      : hawkServiceOnline
                        ? 'bg-emerald-500'
                        : 'bg-rose-500'
                  }`}
                />
                <span>LIVE</span>
              </span>
              <span className="text-slate-300 dark:text-slate-700">|</span>
              <span className="font-semibold text-slate-900 dark:text-white">Hawk 服务</span>
              <span className="text-slate-600 dark:text-slate-300">
                {hawkChecking ? '正在检测服务...' : hawkServiceOnline ? '服务运行正常' : '服务异常'}
              </span>
              <span className="hidden md:inline text-slate-300 dark:text-slate-700">·</span>
              <span className="hidden md:inline font-mono text-[11.5px] text-slate-400 dark:text-slate-500 tabular-nums">
                到期 {hawkLicenseExpire} · {hawkPluginLatest ? '插件已是最新' : '有可用更新'}
              </span>
            </div>
            <button
              type="button"
              disabled={hawkChecking}
              onClick={() => {
                setHawkChecking(true);
                window.setTimeout(() => {
                  setHawkChecking(false);
                  updateHawkStatus({ serviceOnline: true });
                  addLog({
                    module: '通用配置',
                    action: '检测 Hawk 服务状态',
                    target: 'Hawk 扫描引擎',
                    detail: 'Hawk 核心服务状态检测正常',
                  });
                  pushToast({ tone: 'success', title: 'Hawk 服务运行正常' });
                }, 420);
              }}
              className="text-[12.5px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer disabled:opacity-50"
            >
              重新检测
            </button>
          </section>

          {/* 第一行：授权激活 (7列) + 插件更新 (5列) 并排卡片 */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
            <section className={`lg:col-span-7 ${CARD_SURFACE} p-5 flex flex-col justify-between gap-4`}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <h3 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                    授权激活
                  </h3>
                  <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-emerald-600 dark:text-emerald-400">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                    <span>有效</span>
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <AegisButton
                    variant="default"
                    size="table"
                    leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                    onClick={() =>
                      pushToast({
                        tone: 'success',
                        title: 'Hawk 授权有效',
                        description: `到期时间 ${hawkLicenseExpire}`,
                      })
                    }
                  >
                    查询状态
                  </AegisButton>
                  <AegisButton
                    variant="primary"
                    size="table"
                    onClick={() => {
                      setHawkNewKey('');
                      setHawkLicenseModalOpen(true);
                    }}
                  >
                    激活授权
                  </AegisButton>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-12 rounded-xl border border-slate-200/80 dark:border-white/[0.08] divide-y sm:divide-y-0 sm:divide-x divide-slate-200/75 dark:divide-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02]">
                <div className="sm:col-span-7 px-4 py-2.5 flex items-center justify-between gap-2 text-[12.5px]">
                  <span className="text-slate-500 dark:text-slate-400 shrink-0">授权 ID</span>
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono text-slate-900 dark:text-white truncate">
                      {hawkLicenseId}
                    </span>
                    <button
                      type="button"
                      title="复制授权 ID"
                      onClick={async () => {
                        await navigator.clipboard.writeText(hawkLicenseId);
                        pushToast({ tone: 'success', title: '授权 ID 已复制' });
                      }}
                      className="p-1 rounded-md text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 cursor-pointer shrink-0"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
                <div className="sm:col-span-5 px-4 py-2.5 flex items-center justify-between gap-2 text-[12.5px]">
                  <span className="text-slate-500 dark:text-slate-400 shrink-0">到期时间</span>
                  <span className="font-mono tabular-nums text-slate-900 dark:text-white">
                    {hawkLicenseExpire}
                  </span>
                </div>
              </div>
            </section>

            <section className={`lg:col-span-5 ${CARD_SURFACE} p-5 flex flex-col justify-between gap-4`}>
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h3 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                  插件更新
                </h3>
                <div className="flex items-center gap-2">
                  <AegisButton
                    variant="default"
                    size="table"
                    leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                    onClick={() => {
                      setHawkPluginLatest(true);
                      pushToast({ tone: 'success', title: '检查完成，当前已是最新版本' });
                    }}
                  >
                    检查更新
                  </AegisButton>
                  <AegisButton
                    variant="default"
                    size="table"
                    disabled={hawkPluginLatest}
                    onClick={() => pushToast({ tone: 'info', title: '当前无需升级插件' })}
                  >
                    执行更新
                  </AegisButton>
                </div>
              </div>
              <div className="px-4 py-2.5 rounded-xl bg-emerald-50/80 dark:bg-emerald-500/[0.08] border border-emerald-200/80 dark:border-emerald-500/20 flex items-center gap-2 text-[12.5px] text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>已是最新版本</span>
              </div>
            </section>
          </div>

          {/* 第二行：弱口令字典 (5列) + 引擎配置 (7列) 双栏工作区 */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            {/* 左栏：弱口令字典 */}
            <section className={`xl:col-span-5 ${CARD_SURFACE} p-5 space-y-4`}>
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.07]">
                <div className="flex items-baseline gap-2">
                  <h3 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                    弱口令字典
                  </h3>
                  <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                    {hawkUserDict.split('\n').filter((x) => x.trim()).length} 用户名 ·{' '}
                    {hawkPassDict.split('\n').filter((x) => x.trim()).length} 密码
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <AegisButton
                    variant="default"
                    size="table"
                    leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                    onClick={() => pushToast({ tone: 'info', title: '已同步服务器最新字典' })}
                  >
                    刷新
                  </AegisButton>
                  <AegisButton
                    variant="primary"
                    size="table"
                    onClick={() => {
                      const userCnt = hawkUserDict.split('\n').filter((x) => x.trim()).length;
                      const passCnt = hawkPassDict.split('\n').filter((x) => x.trim()).length;
                      addLog({
                        module: '通用配置',
                        action: '保存 Hawk 弱口令字典',
                        target: '用户名与密码字典',
                        detail: `保存弱口令字典（用户名 ${userCnt} 条 / 密码 ${passCnt} 条）`,
                      });
                      pushToast({
                        tone: 'success',
                        title: '弱口令字典已保存',
                        description: `用户名 ${userCnt} 条 · 密码 ${passCnt} 条（重启引擎后生效）`,
                      });
                    }}
                  >
                    保存字典
                  </AegisButton>
                  <AegisButton
                    variant="default"
                    size="table"
                    onClick={() => {
                      addLog({
                        module: '通用配置',
                        action: '重启 Hawk 引擎',
                        target: 'Hawk 扫描服务',
                        highSensitivity: true,
                        detail: '触发 Hawk 引擎平滑重启并重新加载弱口令字典',
                      });
                      pushToast({ tone: 'success', title: 'Hawk 引擎已重启，新字典已生效' });
                    }}
                  >
                    重启引擎
                  </AegisButton>
                </div>
              </div>

              <div className="px-3.5 py-2.5 rounded-xl bg-amber-50/85 dark:bg-amber-500/[0.08] border border-amber-200/80 dark:border-amber-500/20 flex items-start gap-2 text-[12px] leading-relaxed text-amber-800 dark:text-amber-300">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  修改字典后需手动点击「重启引擎」才会生效；重启期间当前扫描任务会暂停，且成功重启时 HTTP 连接将被短暂断开。
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <AegisTextarea
                  label="用户名字典"
                  rows={10}
                  className="font-mono text-[12.5px] leading-relaxed"
                  value={hawkUserDict}
                  onChange={(e) => setHawkUserDict(e.target.value)}
                />
                <AegisTextarea
                  label="密码字典"
                  rows={10}
                  className="font-mono text-[12.5px] leading-relaxed"
                  value={hawkPassDict}
                  onChange={(e) => setHawkPassDict(e.target.value)}
                />
              </div>
            </section>

            {/* 右栏：引擎配置 */}
            <section className={`xl:col-span-7 ${CARD_SURFACE} p-5 space-y-5`}>
              <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200/75 dark:border-white/[0.07]">
                <h3 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                  引擎配置
                </h3>
                <div className="flex items-center gap-2">
                  <AegisButton
                    variant="default"
                    size="table"
                    leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                    onClick={() => pushToast({ tone: 'info', title: '已刷新引擎配置参数' })}
                  >
                    刷新配置
                  </AegisButton>
                  <AegisButton
                    variant="primary"
                    size="table"
                    onClick={() => {
                      addLog({
                        module: '通用配置',
                        action: '保存 Hawk 引擎配置',
                        target: 'Hawk 扫描引擎参数',
                        detail: `端口扫描速率 ${hawkEngine.portRate}，TCP 超时 ${hawkEngine.tcpTimeoutSec}s，指纹速率 ${hawkEngine.fingerprintRate}，漏洞速率 ${hawkEngine.vulnRate}`,
                      });
                      pushToast({ tone: 'success', title: 'Hawk 引擎配置已保存' });
                    }}
                  >
                    保存配置
                  </AegisButton>
                </div>
              </div>

              {/* 分组一：核心参数 */}
              <div className="space-y-3.5">
                <div className="flex items-center gap-2">
                  <span className="w-1 h-3.5 rounded-full bg-violet-500" />
                  <h4 className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">
                    核心参数
                  </h4>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                  <AegisInput
                    label="端口扫描速率"
                    required
                    type="number"
                    value={hawkEngine.portRate}
                    onChange={(e) =>
                      setHawkEngine((prev) => ({ ...prev, portRate: e.target.value }))
                    }
                  />
                  <AegisInput
                    label="tcp连接超时时间（秒）"
                    required
                    type="number"
                    value={hawkEngine.tcpTimeoutSec}
                    onChange={(e) =>
                      setHawkEngine((prev) => ({ ...prev, tcpTimeoutSec: e.target.value }))
                    }
                  />
                  <AegisInput
                    label="指定源 IP"
                    placeholder="可空；多网卡时指定发包源 IP"
                    value={hawkEngine.sourceIp}
                    onChange={(e) =>
                      setHawkEngine((prev) => ({ ...prev, sourceIp: e.target.value }))
                    }
                  />
                </div>

                <AegisTextarea
                  label="排除 IP 列表"
                  rows={2}
                  placeholder="可空；不想扫描的 IP/网段，支持换行或逗号分隔"
                  value={hawkEngine.excludeIps}
                  onChange={(e) =>
                    setHawkEngine((prev) => ({ ...prev, excludeIps: e.target.value }))
                  }
                />
              </div>

              {/* 分组二：高级设置（按速率线程 / 超时重试 / DNS 与扫描选项分块排版） */}
              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
                <button
                  type="button"
                  onClick={() => setHawkAdvancedOpen((v) => !v)}
                  className="w-full px-4 py-2.5 bg-slate-50/70 dark:bg-white/[0.025] flex items-center justify-between text-[12.5px] text-slate-700 dark:text-slate-200 hover:bg-slate-100/70 dark:hover:bg-white/[0.04] transition-colors cursor-pointer"
                >
                  <span className="flex items-center gap-2">
                    <span className="font-semibold">高级设置</span>
                    <span className="text-slate-400 dark:text-slate-500">
                      {hawkAdvancedOpen
                        ? '速率与线程 · 超时与重试 · DNS 与扫描选项'
                        : '点击展开速率线程、超时重试与 DNS 参数'}
                    </span>
                  </span>
                  <ChevronDown
                    className={`w-4 h-4 text-slate-400 transition-transform duration-200 ${
                      hawkAdvancedOpen ? 'rotate-180 text-violet-500' : ''
                    }`}
                  />
                </button>

                {hawkAdvancedOpen && (
                  <div className="p-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-5 bg-slate-50/35 dark:bg-white/[0.01]">
                    {/* 速率与线程 */}
                    <div className="space-y-3">
                      <div className="flex items-center gap-2">
                        <span className="w-1 h-3 rounded-full bg-violet-500" />
                        <span className="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
                          速率与线程
                        </span>
                      </div>
                      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                        <AegisInput
                          label="指纹识别速率"
                          required
                          type="number"
                          value={hawkEngine.fingerprintRate}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, fingerprintRate: e.target.value }))
                          }
                        />
                        <AegisInput
                          label="漏洞检测速率"
                          required
                          type="number"
                          value={hawkEngine.vulnRate}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, vulnRate: e.target.value }))
                          }
                        />
                        <AegisInput
                          label="指纹插件线程数"
                          required
                          type="number"
                          value={hawkEngine.fingerprintThreads}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({
                              ...prev,
                              fingerprintThreads: e.target.value,
                            }))
                          }
                        />
                        <AegisInput
                          label="漏洞插件线程数"
                          required
                          type="number"
                          value={hawkEngine.vulnThreads}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, vulnThreads: e.target.value }))
                          }
                        />
                      </div>
                    </div>

                    {/* 超时与重试 */}
                    <div className="pt-4 border-t border-slate-200/70 dark:border-white/[0.07] space-y-3">
                      <div className="flex items-center gap-2">
                        <span className="w-1 h-3 rounded-full bg-violet-500" />
                        <span className="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
                          超时与重试
                        </span>
                      </div>
                      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                        <AegisInput
                          label="指纹识别超时（秒）"
                          required
                          type="number"
                          value={hawkEngine.fingerprintTimeout}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({
                              ...prev,
                              fingerprintTimeout: e.target.value,
                            }))
                          }
                        />
                        <AegisInput
                          label="漏洞检测超时（秒）"
                          required
                          type="number"
                          value={hawkEngine.vulnTimeout}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, vulnTimeout: e.target.value }))
                          }
                        />
                        <AegisInput
                          label="SYN 重试次数"
                          required
                          type="number"
                          value={hawkEngine.synRetries}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, synRetries: e.target.value }))
                          }
                        />
                        <AegisInput
                          label="tcp连接重试次数"
                          required
                          type="number"
                          value={hawkEngine.tcpRetries}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, tcpRetries: e.target.value }))
                          }
                        />
                        <AegisInput
                          label="指纹识别重试次数"
                          required
                          type="number"
                          value={hawkEngine.fingerprintRetries}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({
                              ...prev,
                              fingerprintRetries: e.target.value,
                            }))
                          }
                        />
                        <AegisInput
                          label="漏洞检测重试次数"
                          required
                          type="number"
                          value={hawkEngine.vulnRetries}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, vulnRetries: e.target.value }))
                          }
                        />
                        <AegisInput
                          label="主机限速"
                          required
                          type="number"
                          value={hawkEngine.hostRateLimit}
                          onChange={(e) =>
                            setHawkEngine((prev) => ({ ...prev, hostRateLimit: e.target.value }))
                          }
                        />
                      </div>
                    </div>

                    {/* DNS 与扫描选项 */}
                    <div className="pt-4 border-t border-slate-200/70 dark:border-white/[0.07] space-y-3">
                      <div className="flex items-center gap-2">
                        <span className="w-1 h-3 rounded-full bg-violet-500" />
                        <span className="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
                          DNS 与扫描选项
                        </span>
                      </div>

                      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
                        <div className="lg:col-span-7 space-y-3">
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
                            <AegisSelect
                              label="DNS 解析顺序"
                              variant="standard"
                              value={hawkEngine.dnsOrder}
                              onChange={(v) => setHawkEngine((prev) => ({ ...prev, dnsOrder: v }))}
                              options={[
                                { value: 'l', label: '仅本地 DNS (l)' },
                                { value: 'ls', label: '本地优先于系统 (ls)' },
                                { value: 's', label: '仅系统 DNS (s)' },
                              ]}
                            />
                            <div className="space-y-1.5">
                              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                                IP协议版本
                              </span>
                              <div className="h-9 px-3 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-slate-900/60 flex items-center gap-4">
                                <AegisCheckbox
                                  label="IPv4"
                                  checked={hawkEngine.ipv4}
                                  onChange={(checked) =>
                                    setHawkEngine((prev) => ({ ...prev, ipv4: checked }))
                                  }
                                />
                                <AegisCheckbox
                                  label="IPv6"
                                  checked={hawkEngine.ipv6}
                                  onChange={(checked) =>
                                    setHawkEngine((prev) => ({ ...prev, ipv6: checked }))
                                  }
                                />
                              </div>
                            </div>
                          </div>

                          <AegisTextarea
                            label="DNS 解析器"
                            rows={4}
                            className="font-mono text-[12px] leading-relaxed"
                            value={hawkEngine.dnsResolvers}
                            onChange={(e) =>
                              setHawkEngine((prev) => ({ ...prev, dnsResolvers: e.target.value }))
                            }
                          />
                        </div>

                        <div className="lg:col-span-5 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white/80 dark:bg-slate-900/50 divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                          <div className="px-3.5 py-2.5">
                            <AegisSwitch
                              label="排除 CDN 节点"
                              checked={hawkEngine.excludeCdn}
                              onChange={(checked) =>
                                setHawkEngine((prev) => ({ ...prev, excludeCdn: checked }))
                              }
                            />
                          </div>
                          <div className="px-3.5 py-2.5">
                            <AegisSwitch
                              label="系统DNS解析器"
                              checked={hawkEngine.systemDns}
                              onChange={(checked) =>
                                setHawkEngine((prev) => ({ ...prev, systemDns: checked }))
                              }
                            />
                          </div>
                          <div className="px-3.5 py-2.5">
                            <AegisSwitch
                              label="IP进行PTR反向解析"
                              checked={hawkEngine.ptrReverse}
                              onChange={(checked) =>
                                setHawkEngine((prev) => ({ ...prev, ptrReverse: checked }))
                              }
                            />
                          </div>
                          <div className="px-3.5 py-2.5">
                            <AegisSwitch
                              label="扫描DNS全部IP"
                              checked={hawkEngine.scanAllDnsIp}
                              onChange={(checked) =>
                                setHawkEngine((prev) => ({ ...prev, scanAllDnsIp: checked }))
                              }
                            />
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </section>
          </div>
        </div>
      )}

      {/* 10. 集团开放密钥 */}
      {activeTab === 'group-open-key' && (
        <section className={`${CARD_SURFACE} max-w-4xl p-6 space-y-5`}>
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200/75 dark:border-white/[0.07]">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-violet-500/10 dark:bg-violet-500/15 border border-violet-500/20 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                <KeyRound className="w-4 h-4" />
              </div>
              <div>
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  集团级开放 API 密钥
                </h2>
                <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
                  用于集团态势汇总平台或三方 SOC 平台拉取资产、风险与告警数据
                </p>
              </div>
            </div>
            <AegisSwitch
              label={groupOpenKey.enabled ? '已启用' : '已停用'}
              checked={groupOpenKey.enabled}
              onChange={(checked) =>
                setGroupOpenKey((prev) => ({ ...prev, enabled: checked }))
              }
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <AegisInput label="AppID" disabled value={groupOpenKey.appId} onChange={() => {}} />
            <div className="space-y-1.5">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                AppSecret
              </span>
              <div className="flex items-center gap-2">
                <input
                  readOnly
                  value={groupOpenKey.secretKey}
                  className="flex-1 h-9 px-3 rounded-xl bg-slate-100/80 dark:bg-slate-800/55 border border-slate-200/80 dark:border-slate-700/60 font-mono text-[12.5px] text-slate-700 dark:text-slate-200"
                />
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(groupOpenKey.secretKey);
                    setCopiedSecret(true);
                    window.setTimeout(() => setCopiedSecret(false), 1500);
                    pushToast({ tone: 'success', title: 'AppSecret 已复制' });
                  }}
                  className="h-9 px-3 rounded-xl border border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-900 hover:border-violet-400 inline-flex items-center gap-1.5 text-[12px] text-slate-700 dark:text-slate-200 cursor-pointer"
                >
                  {copiedSecret ? (
                    <Check className="w-3.5 h-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  <span>复制</span>
                </button>
              </div>
            </div>
          </div>

          <AegisInput
            label="允许调用源 IP / 网段白名单"
            value={groupOpenKey.allowedIps}
            onChange={(e) =>
              setGroupOpenKey((prev) => ({ ...prev, allowedIps: e.target.value }))
            }
          />

          <div className="flex items-center justify-between gap-3 pt-2">
            <span className="font-mono text-[11.5px] text-slate-400 dark:text-slate-500">
              最近轮换：{groupOpenKey.updatedAt}
            </span>
            <div className="flex items-center gap-2">
              <AegisButton
                variant="default"
                leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                onClick={() => {
                  const nextSecret = `ak_live_${Math.random().toString(36).slice(2, 10)}${Date.now()
                    .toString(36)
                    .slice(-8)}`;
                  setGroupOpenKey((prev) => ({
                    ...prev,
                    secretKey: nextSecret,
                    updatedAt: nowStamp(),
                  }));
                  addLog({
                    module: '通用配置',
                    action: '轮换集团开放密钥',
                    target: groupOpenKey.appId,
                    highSensitivity: true,
                    detail: '重新签发集团开放 API AppSecret',
                  });
                  pushToast({ tone: 'success', title: '集团开放密钥已轮换' });
                }}
              >
                轮换密钥
              </AegisButton>
              <AegisButton
                variant="primary"
                onClick={() => {
                  addLog({
                    module: '通用配置',
                    action: '保存集团开放密钥配置',
                    target: groupOpenKey.appId,
                    detail: `调用源白名单 ${groupOpenKey.allowedIps}，状态 ${
                      groupOpenKey.enabled ? '启用' : '停用'
                    }`,
                  });
                  pushToast({ tone: 'success', title: '集团开放密钥配置已保存' });
                }}
              >
                保存配置
              </AegisButton>
            </div>
          </div>
        </section>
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

      {/* 弹窗 2：配置网卡接口 IP */}
      <AegisModal
        open={Boolean(editingIface)}
        onClose={() => setEditingIface(null)}
        size="standard"
        title={editingIface ? `配置网络接口 · ${editingIface.name}` : '配置网络接口'}
        subtitle={editingIface ? `MAC：${editingIface.mac}` : undefined}
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEditingIface(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                if (!editingIface) return;
                const nextIp = ifaceDraft.ip.trim() || '-';
                const nextMask = ifaceDraft.netmask.trim() || '-';
                setInterfaces((prev) =>
                  prev.map((row) =>
                    row.name === editingIface.name
                      ? {
                          ...row,
                          ip: nextIp,
                          netmask: nextMask,
                          connected: nextIp !== '-',
                          speed: nextIp !== '-' ? '1000Mb/s' : 'Unknown!',
                        }
                      : row
                  )
                );
                addLog({
                  module: '通用配置',
                  action: '修改网卡 IP 配置',
                  target: editingIface.name,
                  highSensitivity: true,
                  detail: `接口 ${editingIface.name} IP ${nextIp} / 掩码 ${nextMask}`,
                });
                pushToast({ tone: 'success', title: `接口 ${editingIface.name} 配置已更新` });
                setEditingIface(null);
              }}
            >
              保存
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <AegisInput
            label="IPv4 地址"
            placeholder="例如 10.70.70.120"
            value={ifaceDraft.ip}
            onChange={(e) => setIfaceDraft((prev) => ({ ...prev, ip: e.target.value }))}
          />
          <AegisInput
            label="子网掩码"
            placeholder="例如 255.255.255.0"
            value={ifaceDraft.netmask}
            onChange={(e) => setIfaceDraft((prev) => ({ ...prev, netmask: e.target.value }))}
          />
        </div>
      </AegisModal>

      {/* 弹窗 3：添加本机访问控制策略 */}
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

      {/* 弹窗 4：激活 Hawk 授权 */}
      <AegisModal
        open={hawkLicenseModalOpen}
        onClose={() => setHawkLicenseModalOpen(false)}
        size="standard"
        title="激活 Hawk 扫描引擎授权"
        subtitle="输入新的 Hawk 离线激活码以刷新授权到期时间"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setHawkLicenseModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                const nextId = hawkNewKey.trim() || hawkLicenseId;
                updateHawkStatus({
                  licenseValid: true,
                  licenseId: nextId,
                  licenseExpire: '2027-12-31 23:59:59',
                });
                addLog({
                  module: '通用配置',
                  action: '激活 Hawk 授权',
                  target: nextId,
                  highSensitivity: true,
                  detail: '更新 Hawk 扫描引擎授权有效期至 2027-12-31',
                });
                pushToast({ tone: 'success', title: 'Hawk 授权已激活生效' });
                setHawkLicenseModalOpen(false);
              }}
            >
              确认激活
            </AegisButton>
          </>
        }
      >
        <AegisInput
          label="Hawk 授权激活码"
          placeholder="请输入授权 ID 或激活序列号"
          value={hawkNewKey}
          onChange={(e) => setHawkNewKey(e.target.value)}
        />
      </AegisModal>
    </div>
  );
}
