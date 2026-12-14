import React, { useMemo, useState } from 'react';
import { LayoutGrid, RotateCcw, Search, Table2 } from 'lucide-react';
import { AegisButton, AegisInput, AegisSelect, type AegisSelectOption } from '../../ui';

const MODULE_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: '所属模块：全部' },
  { value: '威胁告警', label: '威胁告警' },
  { value: '资产与策略', label: '资产与策略' },
  { value: '检测规则库', label: '检测规则库' },
];

const RESULT_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: '执行结果：全部' },
  { value: '成功', label: '仅看成功' },
  { value: '失败', label: '仅看失败' },
];

const LOG_TIME_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: '时间：全部' },
  { value: 'today', label: '今天' },
  { value: '7d', label: '近 7 天' },
];

const DOMAIN_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: '安全域：全部' },
  { value: 'prod-core', label: 'prod-core（核心区）' },
  { value: 'dmz-edge', label: 'dmz-edge（边缘区）' },
  { value: 'k8s-mesh', label: 'k8s-mesh（容器网）' },
];

const SEVERITY_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: '风险等级：全部' },
  { value: '严重', label: '严重 (Critical)' },
  { value: '高危', label: '高危 (High)' },
  { value: '中危', label: '中危 (Medium)' },
  { value: '低危', label: '低危 (Low)' },
];

const OS_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: '操作系统：全部' },
  { value: 'Ubuntu 22.04', label: 'Ubuntu 22.04' },
  { value: 'CentOS 7.9', label: 'CentOS 7.9' },
  { value: 'Alpine 3.19', label: 'Alpine 3.19' },
];

const AGENT_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: 'Agent：全部' },
  { value: 'online', label: 'Agent 在线' },
  { value: 'offline', label: 'Agent 离线' },
  { value: 'uninstalled', label: '未安装 Agent' },
];

const TIME_OPTIONS: AegisSelectOption[] = [
  { value: 'all', label: '发现时间：全部' },
  { value: '24h', label: '近 24 小时' },
  { value: '7d', label: '近 7 天' },
  { value: '30d', label: '近 30 天' },
];

const FILTER_SURFACE =
  'rounded-2xl bg-white/95 dark:bg-[#161F33]/92 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.03)]';

const RESET_BUTTON =
  'inline-flex items-center gap-1 h-[31px] px-2.5 rounded-xl text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.07] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer';

const LOG_ROWS = [
  {
    time: '2026-12-14 10:24:18',
    actor: '林致远',
    module: '威胁告警',
    action: '下发旁路封禁源 IP 185.220.101.47',
    result: '成功' as const,
    day: 'today',
  },
  {
    time: '2026-12-14 09:41:05',
    actor: '陈思琪',
    module: '检测规则库',
    action: '启用 CVE-2026-21409 漏洞利用拦截规则',
    result: '成功' as const,
    day: 'today',
  },
  {
    time: '2026-12-13 18:12:49',
    actor: '系统自动',
    module: '资产与策略',
    action: '同步 k8s-mesh 容器集群资产指纹',
    result: '失败' as const,
    day: '7d',
  },
  {
    time: '2026-12-12 16:08:22',
    actor: '周衡',
    module: '威胁告警',
    action: '确认弱口令告警并关闭工单',
    result: '成功' as const,
    day: '7d',
  },
];

type VulnStatus = 'pending' | 'resolved' | 'ignored';

const VULN_ROWS: {
  name: string;
  flow: string;
  src: string;
  dst: string;
  port: string;
  domain: string;
  os: string;
  agent: string;
  severity: string;
  status: VulnStatus;
  found: string;
}[] = [
  {
    name: 'Ingress-NGINX Auth-URL 注解注入漏洞 (CVE-2026-21409)',
    flow: '185.220.101.47 → 10.24.18.14:443',
    src: '185.220',
    dst: '10.24.18',
    port: '443',
    domain: 'dmz-edge',
    os: 'Ubuntu 22.04',
    agent: 'online',
    severity: '严重',
    status: 'pending',
    found: '24h',
  },
  {
    name: 'Redis 未授权绑定公网监听 (6379/TCP)',
    flow: '45.155.205.91 → 10.24.92.11:6379',
    src: '45.155',
    dst: '10.24.92',
    port: '6379',
    domain: 'prod-core',
    os: 'CentOS 7.9',
    agent: 'offline',
    severity: '高危',
    status: 'pending',
    found: '7d',
  },
  {
    name: 'OpenSSH 9.6 反向隧道异常外连探测',
    flow: '91.240.118.172 → 10.24.18.14:2244',
    src: '91.240',
    dst: '10.24.18',
    port: '2244',
    domain: 'prod-core',
    os: 'Ubuntu 22.04',
    agent: 'uninstalled',
    severity: '严重',
    status: 'pending',
    found: '24h',
  },
  {
    name: 'kubelet 匿名认证未关闭',
    flow: '10.24.8.16 → 10.24.8.16:10250',
    src: '10.24.8',
    dst: '10.24.8',
    port: '10250',
    domain: 'k8s-mesh',
    os: 'Alpine 3.19',
    agent: 'online',
    severity: '中危',
    status: 'pending',
    found: '30d',
  },
  {
    name: '历史 Jenkins 未授权入口已下线',
    flow: '10.24.3.8 → 10.24.3.8:8080',
    src: '10.24.3',
    dst: '10.24.3',
    port: '8080',
    domain: 'prod-core',
    os: 'CentOS 7.9',
    agent: 'online',
    severity: '低危',
    status: 'resolved',
    found: '30d',
  },
  {
    name: '内网 NTP 放大扫描已忽略',
    flow: '10.24.1.2 → 10.24.1.9:123',
    src: '10.24.1',
    dst: '10.24.1',
    port: '123',
    domain: 'dmz-edge',
    os: 'Ubuntu 22.04',
    agent: 'offline',
    severity: '低危',
    status: 'ignored',
    found: '30d',
  },
];

const STATUS_LABEL: Record<VulnStatus, string> = {
  pending: '待处置',
  resolved: '已闭环',
  ignored: '已忽略',
};

const SEVERITY_CLASS: Record<string, string> = {
  严重: 'text-rose-600 dark:text-rose-400',
  高危: 'text-orange-600 dark:text-orange-400',
  中危: 'text-amber-600 dark:text-amber-400',
  低危: 'text-slate-500 dark:text-slate-400',
};

function SpecTable({
  headers,
  children,
}: {
  headers: string[];
  children: React.ReactNode;
}) {
  return (
    <div className={`${FILTER_SURFACE} overflow-hidden`}>
      <table className="w-full text-left text-[13px]">
        <thead>
          <tr className="h-10 text-[12px] text-slate-400 dark:text-slate-500 border-b border-slate-200/70 dark:border-white/[0.06]">
            {headers.map((header) => (
              <th key={header} className="px-4 font-medium whitespace-nowrap">
                {header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

function SimpleFilterDemo() {
  const [search, setSearch] = useState('');
  const [moduleFilter, setModuleFilter] = useState('all');
  const [resultFilter, setResultFilter] = useState('all');
  const [timeFilter, setTimeFilter] = useState('all');

  const hasFilters =
    Boolean(search.trim()) || moduleFilter !== 'all' || resultFilter !== 'all' || timeFilter !== 'all';

  const rows = LOG_ROWS.filter((row) => {
    const keyword = search.trim();
    if (keyword && !`${row.actor}${row.module}${row.action}`.includes(keyword)) return false;
    if (moduleFilter !== 'all' && row.module !== moduleFilter) return false;
    if (resultFilter !== 'all' && row.result !== resultFilter) return false;
    if (timeFilter === 'today' && row.day !== 'today') return false;
    return true;
  });

  return (
    <div className="space-y-3">
      <div className={`${FILTER_SURFACE} px-4 py-3 flex flex-wrap items-center justify-between gap-2.5`}>
        <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">
          <AegisInput
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onClear={() => setSearch('')}
            prefixIcon={<Search className="w-3.5 h-3.5" />}
            placeholder="搜索操作人、模块或动作内容..."
            containerClassName="w-full sm:w-64"
          />
          <AegisSelect
            value={moduleFilter}
            active={moduleFilter !== 'all'}
            onChange={setModuleFilter}
            options={MODULE_OPTIONS}
            className="w-[152px]"
          />
          <AegisSelect
            value={resultFilter}
            active={resultFilter !== 'all'}
            onChange={setResultFilter}
            options={RESULT_OPTIONS}
            className="w-[138px]"
          />
          <AegisSelect
            value={timeFilter}
            active={timeFilter !== 'all'}
            onChange={setTimeFilter}
            options={LOG_TIME_OPTIONS}
            className="w-[118px]"
          />
        </div>
        <div className="flex items-center gap-3 shrink-0 ml-auto">
          <span className="font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500">
            共 {rows.length} / {LOG_ROWS.length} 条
          </span>
          <button
            type="button"
            disabled={!hasFilters}
            onClick={() => {
              setSearch('');
              setModuleFilter('all');
              setResultFilter('all');
              setTimeFilter('all');
            }}
            className={RESET_BUTTON}
          >
            <RotateCcw className="w-3 h-3" />
            <span>重置</span>
          </button>
        </div>
      </div>

      <SpecTable headers={['操作时间', '操作人', '所属模块', '操作内容', '结果']}>
        {rows.map((row) => (
          <tr key={row.time} className="h-11 border-b last:border-b-0 border-slate-100 dark:border-white/[0.04]">
            <td className="px-4 font-mono text-[12px] tabular-nums text-slate-500">{row.time}</td>
            <td className="px-4 text-slate-800 dark:text-slate-100">{row.actor}</td>
            <td className="px-4 text-slate-600 dark:text-slate-300">{row.module}</td>
            <td className="px-4 text-slate-700 dark:text-slate-200">{row.action}</td>
            <td className={`px-4 font-medium ${row.result === '成功' ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}`}>
              {row.result}
            </td>
          </tr>
        ))}
        {rows.length === 0 && (
          <tr>
            <td colSpan={5} className="px-4 py-8 text-center text-[13px] text-slate-400">
              当前筛选没有命中记录
            </td>
          </tr>
        )}
      </SpecTable>
    </div>
  );
}

function ComplexFilterDemo() {
  const [scenario, setScenario] = useState<'asset' | 'traffic'>('asset');
  const [status, setStatus] = useState<'all' | VulnStatus>('all');
  const [keyword, setKeyword] = useState('');
  const [viewMode, setViewMode] = useState<'table' | 'cards'>('table');
  const [domain, setDomain] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [os, setOs] = useState('all');
  const [agent, setAgent] = useState('all');
  const [timeRange, setTimeRange] = useState('all');
  const [srcIp, setSrcIp] = useState('');
  const [dstIp, setDstIp] = useState('');
  const [port, setPort] = useState('');

  const statusCounts = useMemo(
    () => ({
      all: VULN_ROWS.length,
      pending: VULN_ROWS.filter((row) => row.status === 'pending').length,
      resolved: VULN_ROWS.filter((row) => row.status === 'resolved').length,
      ignored: VULN_ROWS.filter((row) => row.status === 'ignored').length,
    }),
    []
  );

  const rows = VULN_ROWS.filter((row) => {
    if (status !== 'all' && row.status !== status) return false;
    const q = keyword.trim();
    if (q && !`${row.name}${row.flow}${row.domain}`.includes(q)) return false;
    if (domain !== 'all' && row.domain !== domain) return false;
    if (severity !== 'all' && row.severity !== severity) return false;
    if (timeRange !== 'all' && row.found !== timeRange && !(timeRange === '7d' && row.found === '24h') && !(timeRange === '30d')) {
      return false;
    }
    if (scenario === 'asset') {
      if (os !== 'all' && row.os !== os) return false;
      if (agent !== 'all' && row.agent !== agent) return false;
    } else {
      if (srcIp.trim() && !row.src.includes(srcIp.trim())) return false;
      if (dstIp.trim() && !row.dst.includes(dstIp.trim())) return false;
      if (port.trim() && row.port !== port.trim()) return false;
    }
    return true;
  });

  const activeFilterCount =
    (status !== 'all' ? 1 : 0) +
    (keyword.trim() ? 1 : 0) +
    (domain !== 'all' ? 1 : 0) +
    (severity !== 'all' ? 1 : 0) +
    (timeRange !== 'all' ? 1 : 0) +
    (scenario === 'asset'
      ? (os !== 'all' ? 1 : 0) + (agent !== 'all' ? 1 : 0)
      : (srcIp.trim() ? 1 : 0) + (dstIp.trim() ? 1 : 0) + (port.trim() ? 1 : 0));

  const reset = () => {
    setStatus('all');
    setKeyword('');
    setDomain('all');
    setSeverity('all');
    setOs('all');
    setAgent('all');
    setTimeRange('all');
    setSrcIp('');
    setDstIp('');
    setPort('');
  };

  const tabs = [
    { id: 'all' as const, label: '全部', count: statusCounts.all },
    { id: 'pending' as const, label: '待处置', count: statusCounts.pending },
    { id: 'resolved' as const, label: '已闭环', count: statusCounts.resolved },
    { id: 'ignored' as const, label: '已忽略', count: statusCounts.ignored },
  ];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[12px] text-slate-400">预览业务形态</p>
        <div className="inline-flex items-center gap-1">
          {(
            [
              { id: 'asset' as const, label: '台账多维下拉（资产 / 漏洞）' },
              { id: 'traffic' as const, label: '多 IP / 端口研判（监测 / 防御）' },
            ]
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setScenario(item.id)}
              className={`h-7 px-2.5 rounded-lg text-[12px] transition-colors ${
                scenario === item.id
                  ? 'bg-violet-600 text-white'
                  : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-white/[0.06]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      <div className={`${FILTER_SURFACE} overflow-hidden`}>
        <div className="px-4 py-2.5 border-b border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-xs text-slate-400 dark:text-slate-500 whitespace-nowrap mr-0.5">状态：</span>
            {tabs.map((tab) => {
              const active = status === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStatus(tab.id)}
                  className={`h-[27px] px-2.5 rounded-lg text-xs inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
                    active
                      ? 'bg-violet-500/12 dark:bg-violet-500/20 text-violet-700 dark:text-violet-300 font-semibold'
                      : 'font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-white/[0.06]'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono text-[11px] tabular-nums opacity-75">{tab.count}</span>
                </button>
              );
            })}
          </div>
          <div className="flex flex-wrap items-center gap-2.5 ml-auto">
            <AegisInput
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              onClear={() => setKeyword('')}
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="搜索漏洞名称、资产或关键字..."
              containerClassName="w-56"
            />
            <div className="inline-flex items-center rounded-xl border border-slate-200/90 dark:border-white/[0.09] bg-white dark:bg-slate-900/70 p-0.5 h-[31px]">
              {(
                [
                  { id: 'table' as const, icon: Table2, label: '表格视图' },
                  { id: 'cards' as const, icon: LayoutGrid, label: '卡片视图' },
                ]
              ).map(({ id, icon: Icon, label }) => (
                <button
                  key={id}
                  type="button"
                  aria-label={label}
                  title={label}
                  onClick={() => setViewMode(id)}
                  className={`w-7 h-[25px] rounded-lg inline-flex items-center justify-center transition-colors cursor-pointer ${
                    viewMode === id
                      ? 'bg-violet-500/12 text-violet-700 dark:text-violet-300'
                      : 'text-slate-400 hover:text-slate-700 dark:hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                </button>
              ))}
            </div>
          </div>
        </div>
        <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <AegisSelect value={domain} active={domain !== 'all'} onChange={setDomain} options={DOMAIN_OPTIONS} className="w-[156px]" />
            <AegisSelect value={severity} active={severity !== 'all'} onChange={setSeverity} options={SEVERITY_OPTIONS} className="w-[144px]" />
            {scenario === 'asset' ? (
              <>
                <AegisSelect value={os} active={os !== 'all'} onChange={setOs} options={OS_OPTIONS} className="w-[152px]" />
                <AegisSelect value={agent} active={agent !== 'all'} onChange={setAgent} options={AGENT_OPTIONS} className="w-[138px]" />
              </>
            ) : (
              <>
                <AegisInput value={srcIp} onChange={(e) => setSrcIp(e.target.value)} onClear={() => setSrcIp('')} placeholder="源 IP（如 185.220）" containerClassName="w-36" />
                <AegisInput value={dstIp} onChange={(e) => setDstIp(e.target.value)} onClear={() => setDstIp('')} placeholder="目的 IP（如 10.24）" containerClassName="w-36" />
                <AegisInput value={port} onChange={(e) => setPort(e.target.value)} onClear={() => setPort('')} placeholder="目的端口" containerClassName="w-28" />
              </>
            )}
            <AegisSelect value={timeRange} active={timeRange !== 'all'} onChange={setTimeRange} options={TIME_OPTIONS} className="w-[138px]" />
          </div>
          <div className="flex items-center gap-2.5 ml-auto shrink-0">
            <span className="font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500">
              命中 {rows.length} / {VULN_ROWS.length}
            </span>
            <button type="button" disabled={activeFilterCount === 0} onClick={reset} className={RESET_BUTTON}>
              <RotateCcw className="w-3 h-3" />
              <span>重置{activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}</span>
            </button>
          </div>
        </div>
      </div>

      {viewMode === 'table' ? (
        <SpecTable headers={['风险 / 漏洞名称', '源 IP → 目的 IP:端口', '安全域 / 系统', '等级', '状态']}>
          {rows.map((row) => (
            <tr key={row.name} className="h-12 border-b last:border-b-0 border-slate-100 dark:border-white/[0.04]">
              <td className="px-4 font-medium text-slate-800 dark:text-slate-100">{row.name}</td>
              <td className="px-4 font-mono text-[12px] text-slate-500">{row.flow}</td>
              <td className="px-4 text-slate-600 dark:text-slate-300">{row.domain}</td>
              <td className={`px-4 font-medium ${SEVERITY_CLASS[row.severity]}`}>{row.severity}</td>
              <td className="px-4 text-violet-600 dark:text-violet-300">{STATUS_LABEL[row.status]}</td>
            </tr>
          ))}
          {rows.length === 0 && (
            <tr>
              <td colSpan={5} className="px-4 py-8 text-center text-[13px] text-slate-400">
                当前筛选没有命中记录
              </td>
            </tr>
          )}
        </SpecTable>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {rows.map((row) => (
            <article key={row.name} className={`${FILTER_SURFACE} p-4 space-y-1.5`}>
              <div className="flex items-center justify-between gap-3">
                <span className={`text-[12px] font-medium ${SEVERITY_CLASS[row.severity]}`}>{row.severity}</span>
                <span className="text-[12px] text-violet-600 dark:text-violet-300">{STATUS_LABEL[row.status]}</span>
              </div>
              <p className="text-[13px] font-medium text-slate-800 dark:text-slate-100">{row.name}</p>
              <p className="font-mono text-[12px] text-slate-400">{row.flow}</p>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}

const SPEC_TEXT = `AegisXDR 列表过滤区域规范 · 方案一：清透磨砂独立区

约束
- 过滤区始终独立于下方列表，容器 rounded-2xl，两者间距 gap-3（12px），不融合粘连
- 控件高度 h-[31px]，圆角 rounded-xl，计数 font-mono tabular-nums
- 依赖 AegisInput、AegisSelect

适配 1A · 少过滤（1~4 个条件，单行）
适用：操作日志、安全事件、模型管理、Agent 管理、扫描任务
单行独立区高度约 55px

适配 1B · 多过滤（5~8+ 个条件，双层全显）
适用：资产列表、漏洞利用监测、扫描防御、暴露面、攻击面、二高一弱
上层：状态快筛 + 主检索 + 表格/卡片视图
下层：安全域、等级，以及台账下拉或源/目的 IP 与端口
`;

export const LIST_FILTER_PICK = '方案一 · 清透磨砂独立区';

export function ListFilterSpec({
  selected,
  onPick,
}: {
  selected: boolean;
  onPick: () => void;
}) {
  const download = () => {
    const blob = new Blob([SPEC_TEXT], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'list-filter-scheme-1.txt';
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="space-y-5">
      <div className="rounded-2xl border border-violet-200/80 dark:border-violet-400/20 bg-violet-500/[0.06] dark:bg-violet-500/10 px-5 py-4 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 max-w-3xl">
          <p className="text-[12px] font-semibold text-violet-600 dark:text-violet-300">方案一 · 双层全显</p>
          <h2 className="mt-1 text-[16px] font-semibold text-slate-900 dark:text-white font-display">
            清透磨砂独立区（单行轻量版 + 双层全显复杂版）
          </h2>
          <p className="mt-1.5 text-[13px] leading-relaxed text-slate-500 dark:text-slate-400">
            过滤区始终保持独立于下方列表的 rounded-2xl 容器，去掉内部多余色托盘与嵌套描边；少条件单行直排，多条件双层整齐平铺。
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <AegisButton variant="default" onClick={download}>
            下载代码 (.txt)
          </AegisButton>
          <AegisButton variant={selected ? 'primary' : 'default'} onClick={onPick}>
            {selected ? '已选此规范' : '选用此规范'}
          </AegisButton>
        </div>
      </div>

      <div className="space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white">
              适配 1A · 少过滤页面（1~4 个条件）
            </h3>
            <p className="mt-0.5 text-[12px] text-slate-400">
              适用：操作日志、安全事件、模型管理、Agent 管理、扫描任务
            </p>
          </div>
          <p className="text-[12px] text-slate-400">单行独立区 · 高度 55px · 与下方表格间距 12px</p>
        </div>
        <SimpleFilterDemo />
      </div>

      <div className="space-y-3">
        <div>
          <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white">
            适配 1B · 多过滤页面（5~8+ 个条件）
          </h3>
          <p className="mt-0.5 text-[12px] text-slate-400">
            适用：资产列表、漏洞利用监测、扫描防御、暴露面、攻击面、二高一弱
          </p>
        </div>
        <ComplexFilterDemo />
      </div>
    </section>
  );
}
