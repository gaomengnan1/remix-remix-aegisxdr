import React, { useMemo, useState } from 'react';
import { Download, Eye, RotateCcw, Search } from 'lucide-react';
import {
  AuditModule,
  AuditResult,
  OperationLogRecord,
  useAuditLog,
} from '../../context/AuditLogContext';
import { AegisSelect as FilterSelect } from '../aegis/AegisSelect';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisPagination,
  AegisTable,
  AegisTableColumn,
} from '../ui';

const MODULE_OPTIONS: { value: 'all' | AuditModule; label: string }[] = [
  { value: 'all', label: '模块：全部' },
  { value: '组件监控', label: '组件监控' },
  { value: '通用配置', label: '通用配置' },
  { value: '用户管理', label: '用户管理' },
  { value: '模型管理', label: '模型管理' },
  { value: 'NDR 配置', label: 'NDR 配置' },
  { value: '系统状态', label: '系统状态' },
  { value: 'Agent 管理', label: 'Agent 管理' },
  { value: 'Hawk 管理', label: 'Hawk 管理' },
  { value: '威胁告警', label: '威胁告警' },
  { value: '阻断日志', label: '阻断日志' },
  { value: '扫描任务', label: '扫描任务' },
  { value: '漏洞情报', label: '漏洞情报' },
  { value: '资产与策略', label: '资产与策略' },
  { value: '检测规则库', label: '检测规则库' },
  { value: '登录认证', label: '登录认证' },
];

const CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

export function OperationLogsView() {
  const { logs, addLog } = useAuditLog();
  const { pushToast } = useAegisToast();

  const [keyword, setKeyword] = useState('');
  const [moduleFilter, setModuleFilter] = useState<'all' | AuditModule>('all');
  const [resultFilter, setResultFilter] = useState<'all' | AuditResult>('all');
  const [rangeFilter, setRangeFilter] = useState<'all' | 'today' | '7d'>('all');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [activeLog, setActiveLog] = useState<OperationLogRecord | null>(null);

  const todayPrefix = '2026-12-09';

  const summary = useMemo(() => {
    const todayLogs = logs.filter((l) => l.timestamp.startsWith(todayPrefix));
    const successCount = logs.filter((l) => l.result === '成功').length;
    const failCount = logs.filter((l) => l.result === '失败').length;
    const highSensCount = logs.filter((l) => l.highSensitivity).length;
    return {
      total: logs.length,
      today: todayLogs.length,
      successRate: logs.length ? Math.round((successCount / logs.length) * 100) : 100,
      failCount,
      highSensCount,
    };
  }, [logs]);

  const filteredLogs = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return logs.filter((item) => {
      if (moduleFilter !== 'all' && item.module !== moduleFilter) return false;
      if (resultFilter !== 'all' && item.result !== resultFilter) return false;
      if (rangeFilter === 'today' && !item.timestamp.startsWith(todayPrefix)) return false;
      if (!q) return true;
      return (
        item.operator.toLowerCase().includes(q) ||
        item.role.toLowerCase().includes(q) ||
        item.module.toLowerCase().includes(q) ||
        item.action.toLowerCase().includes(q) ||
        item.target.toLowerCase().includes(q) ||
        item.clientIp.toLowerCase().includes(q) ||
        item.detail.toLowerCase().includes(q)
      );
    });
  }, [logs, keyword, moduleFilter, resultFilter, rangeFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredLogs.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedLogs = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredLogs.slice(start, start + pageSize);
  }, [filteredLogs, safePage, pageSize]);

  const hasFilters =
    Boolean(keyword.trim()) ||
    moduleFilter !== 'all' ||
    resultFilter !== 'all' ||
    rangeFilter !== 'all';

  const handleExportCsv = () => {
    const headers = ['日志ID', '操作时间', '操作人', '所属角色', '所属模块', '操作动作', '操作对象', '来源IP', '结果', '详情'];
    const escapeCell = (v: string) => `"${v.replace(/"/g, '""')}"`;
    const rows = filteredLogs.map((l) =>
      [
        l.id,
        l.timestamp,
        l.operator,
        l.role,
        l.module,
        l.action,
        l.target,
        l.clientIp,
        l.result,
        l.detail,
      ]
        .map(escapeCell)
        .join(',')
    );
    const csvContent = `\uFEFF${[headers.map(escapeCell).join(','), ...rows].join('\n')}`;
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-operation-logs-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);

    addLog({
      module: '系统状态',
      action: '导出操作日志',
      target: `审计报表 (${filteredLogs.length} 条)`,
      detail: `导出当前筛选范围内的全平台操作审计日志 CSV`,
    });
    pushToast({
      tone: 'success',
      title: '操作日志已导出',
      description: `共导出 ${filteredLogs.length} 条审计记录`,
    });
  };

  const columns: AegisTableColumn<OperationLogRecord>[] = [
    {
      key: 'timestamp',
      header: '操作时间',
      render: (row) => (
        <span className="font-mono text-[12px] tabular-nums text-slate-600 dark:text-slate-300 whitespace-nowrap">
          {row.timestamp}
        </span>
      ),
    },
    {
      key: 'operator',
      header: '操作人 / 角色',
      render: (row) => (
        <div className="whitespace-nowrap">
          <span className="text-[13px] font-medium text-slate-900 dark:text-white">
            {row.operator}
          </span>
          <span className="ml-1.5 text-[11.5px] text-slate-400 dark:text-slate-500">
            · {row.role}
          </span>
        </div>
      ),
    },
    {
      key: 'module',
      header: '所属模块',
      render: (row) => (
        <span className="text-[12.5px] font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap">
          {row.module}
        </span>
      ),
    },
    {
      key: 'action',
      header: '操作动作',
      render: (row) => (
        <div className="flex items-center gap-1.5 whitespace-nowrap">
          {row.highSensitivity && (
            <span
              title="高敏感配置变更"
              className="w-1.5 h-1.5 rounded-full bg-amber-500 shrink-0"
            />
          )}
          <span className="text-[13px] text-slate-800 dark:text-slate-100">{row.action}</span>
        </div>
      ),
    },
    {
      key: 'target',
      header: '操作对象',
      render: (row) => (
        <span
          className="text-[12.5px] font-mono text-slate-700 dark:text-slate-300 block max-w-[200px] truncate"
          title={row.target}
        >
          {row.target}
        </span>
      ),
    },
    {
      key: 'clientIp',
      header: '来源 IP',
      render: (row) => (
        <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
          {row.clientIp}
        </span>
      ),
    },
    {
      key: 'result',
      header: '结果',
      render: (row) => (
        <span
          className={`inline-flex items-center gap-1.5 text-[12.5px] font-semibold whitespace-nowrap ${
            row.result === '成功'
              ? 'text-emerald-600 dark:text-emerald-400'
              : 'text-rose-600 dark:text-rose-400'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
              row.result === '成功' ? 'bg-emerald-500' : 'bg-rose-500'
            }`}
          />
          <span>{row.result}</span>
        </span>
      ),
    },
    {
      key: 'detail',
      header: '操作摘要',
      render: (row) => (
        <span
          className="text-[12.5px] text-slate-500 dark:text-slate-400 block max-w-[240px] truncate"
          title={row.detail}
        >
          {row.detail}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      <PageHeader
        title="操作日志"
        subtitle="全平台跨模块安全操作、配置变更与权限审计追踪（实时汇总各业务与系统模块操作）"
        actions={
          <AegisButton
            variant="default"
            size="default"
            leftIcon={<Download className="w-3.5 h-3.5" />}
            onClick={handleExportCsv}
          >
            导出 CSV
          </AegisButton>
        }
      />

      {/* 单容器统一审计概览条 */}
      <section className={`${CARD_SURFACE} grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-slate-200/75 dark:divide-white/[0.07] overflow-hidden`}>
        <div className="px-5 py-3.5">
          <div className="text-[12px] text-slate-500 dark:text-slate-400">累计审计记录</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="font-mono text-[22px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
              {summary.total}
            </span>
            <span className="text-[11.5px] text-slate-400 dark:text-slate-500 font-mono tabular-nums">
              今日 +{summary.today}
            </span>
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-[12px] text-slate-500 dark:text-slate-400">执行成功率</div>
          <div className="mt-1 font-mono text-[22px] font-semibold tabular-nums text-emerald-600 dark:text-emerald-400 leading-none">
            {summary.successRate}%
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-[12px] text-slate-500 dark:text-slate-400">高敏配置变更</div>
          <div className="mt-1 font-mono text-[22px] font-semibold tabular-nums text-amber-600 dark:text-amber-400 leading-none">
            {summary.highSensCount}
          </div>
        </div>
        <div className="px-5 py-3.5">
          <div className="text-[12px] text-slate-500 dark:text-slate-400">异常 / 失败事件</div>
          <div className="mt-1 font-mono text-[22px] font-semibold tabular-nums text-rose-600 dark:text-rose-400 leading-none">
            {summary.failCount}
          </div>
        </div>
      </section>

      {/* 筛选栏 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[260px]">
          <div className="relative w-full sm:w-72">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
              placeholder="搜索操作人、来源 IP、对象或摘要..."
              className="w-full h-8 pl-8 pr-3 rounded-[10px] bg-white/90 dark:bg-slate-900/80 border border-slate-200/90 dark:border-white/[0.1] text-[12.5px] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500"
            />
          </div>

          <FilterSelect
            groupLabel="所属模块"
            value={moduleFilter}
            onChange={(v) => {
              setModuleFilter(v as 'all' | AuditModule);
              setPage(1);
            }}
            options={MODULE_OPTIONS}
          />

          <FilterSelect
            groupLabel="执行结果"
            value={resultFilter}
            onChange={(v) => {
              setResultFilter(v as 'all' | AuditResult);
              setPage(1);
            }}
            options={[
              { value: 'all', label: '结果：全部' },
              { value: '成功', label: '仅成功' },
              { value: '失败', label: '仅失败' },
            ]}
          />

          <FilterSelect
            groupLabel="时间范围"
            value={rangeFilter}
            onChange={(v) => {
              setRangeFilter(v as 'all' | 'today' | '7d');
              setPage(1);
            }}
            options={[
              { value: 'all', label: '时间：全部' },
              { value: 'today', label: '今天' },
              { value: '7d', label: '近 7 天' },
            ]}
          />

          {hasFilters && (
            <button
              type="button"
              onClick={() => {
                setKeyword('');
                setModuleFilter('all');
                setResultFilter('all');
                setRangeFilter('all');
                setPage(1);
              }}
              className="inline-flex items-center gap-1 h-8 px-2.5 text-[12px] text-slate-500 hover:text-violet-600 dark:text-slate-400 dark:hover:text-violet-300 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              <span>重置</span>
            </button>
          )}
        </div>

        <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400">
          匹配 {filteredLogs.length} 条
        </span>
      </div>

      {/* 审计日志表格 */}
      <AegisTable
        variant="glass"
        compact
        columns={columns}
        data={pagedLogs}
        rowKey={(row) => row.id}
        onRowClick={(row) => setActiveLog(row)}
        emptyText="暂无符合条件的操作日志"
        rowActions={[
          {
            id: 'detail',
            label: '详情',
            icon: <Eye className="w-3 h-3" />,
            onClick: (row) => setActiveLog(row),
          },
        ]}
      />

      <AegisPagination
        variant="capsule-bar"
        currentPage={safePage}
        totalPages={totalPages}
        totalItems={filteredLogs.length}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={(size) => {
          setPageSize(size);
          setPage(1);
        }}
      />

      {/* 日志详情抽屉 */}
      <AegisDrawer
        open={Boolean(activeLog)}
        onClose={() => setActiveLog(null)}
        size="md"
        title={activeLog ? `操作审计详情 · ${activeLog.action}` : '操作审计详情'}
        subtitle={activeLog ? `${activeLog.id} · ${activeLog.timestamp}` : undefined}
        footer={
          <AegisButton variant="default" onClick={() => setActiveLog(null)}>
            关闭
          </AegisButton>
        }
      >
        {activeLog && (
          <div className="space-y-5">
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.06] overflow-hidden">
              {[
                ['操作人 / 角色', `${activeLog.operator} · ${activeLog.role}`],
                ['所属模块', activeLog.module],
                ['操作动作', activeLog.action],
                ['操作对象', activeLog.target],
                ['来源 IP', activeLog.clientIp],
                ['执行结果', activeLog.result],
              ].map(([k, v]) => (
                <div key={k} className="px-4 py-2.5 flex items-center justify-between gap-4">
                  <span className="text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                    {k}
                  </span>
                  <span className="font-mono text-[12.5px] text-slate-900 dark:text-white text-right break-all">
                    {v}
                  </span>
                </div>
              ))}
            </div>

            <div className="space-y-1.5">
              <div className="text-[12px] font-medium text-slate-500 dark:text-slate-400">
                操作详情描述
              </div>
              <p className="p-3.5 rounded-xl bg-slate-50/90 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08] text-[13px] text-slate-700 dark:text-slate-200 leading-relaxed">
                {activeLog.detail}
              </p>
            </div>

            {activeLog.diffs && activeLog.diffs.length > 0 && (
              <div className="space-y-2">
                <div className="text-[12px] font-medium text-slate-500 dark:text-slate-400">
                  参数变更前后对比
                </div>
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] divide-y divide-slate-200/70 dark:divide-white/[0.06] overflow-hidden">
                  {activeLog.diffs.map((diff) => (
                    <div key={diff.field} className="px-4 py-2.5 space-y-1">
                      <div className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                        {diff.field}
                      </div>
                      <div className="grid grid-cols-2 gap-3 font-mono text-[12px]">
                        <div className="text-slate-500 dark:text-slate-400">
                          变更前：{diff.before}
                        </div>
                        <div className="text-violet-700 dark:text-violet-300 font-medium">
                          变更后：{diff.after}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </AegisDrawer>
    </div>
  );
}
