import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  RotateCcw,
  Search,
  XCircle,
} from 'lucide-react';
import {
  AuditModule,
  AuditResult,
  OperationLogRecord,
  useAuditLog,
} from '../../context/AuditLogContext';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisPagination,
  AegisSelect,
  AegisTable,
  AegisTableColumn,
  AegisTabs,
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

const INITIAL_DATE_FALLBACK = '2026-12-09';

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

  const latestDatePrefix = useMemo(
    () => logs[0]?.timestamp.slice(0, 10) || INITIAL_DATE_FALLBACK,
    [logs]
  );

  const filteredLogs = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    const anchorMs = Date.parse(`${latestDatePrefix}T23:59:59`);
    return logs.filter((item) => {
      if (moduleFilter !== 'all' && item.module !== moduleFilter) return false;
      if (resultFilter !== 'all' && item.result !== resultFilter) return false;
      if (rangeFilter === 'today' && !item.timestamp.startsWith(latestDatePrefix)) return false;
      if (rangeFilter === '7d' && Number.isFinite(anchorMs)) {
        const itemMs = Date.parse(item.timestamp.replace(' ', 'T'));
        if (Number.isFinite(itemMs) && anchorMs - itemMs > 7 * 86400 * 1000) return false;
      }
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
  }, [logs, keyword, moduleFilter, resultFilter, rangeFilter, latestDatePrefix]);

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

  const resetFilters = () => {
    setKeyword('');
    setModuleFilter('all');
    setResultFilter('all');
    setRangeFilter('all');
    setPage(1);
  };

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
            <span title="高敏感配置变更" className="inline-flex shrink-0">
              <AlertTriangle className="w-3.5 h-3.5 text-amber-500" />
            </span>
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
          {row.result === '成功' ? (
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          ) : (
            <XCircle className="w-3.5 h-3.5 shrink-0" />
          )}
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
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      <PageHeader
        title="操作日志"
        subtitle="全平台跨模块安全操作、配置变更与权限审计追踪（实时汇总各业务与系统模块操作）"
        actions={
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <AegisButton
              variant="default"
              size="default"
              leftIcon={<Download className="w-3.5 h-3.5" />}
              onClick={handleExportCsv}
            >
              导出 CSV
            </AegisButton>
            <AegisTabs
              variant="segmented"
              size="compact"
              value={rangeFilter}
              onChange={(val) => {
                setRangeFilter(val as 'all' | 'today' | '7d');
                setPage(1);
              }}
              ariaLabel="操作日志时间范围"
              items={[
                { id: 'all', label: '全部' },
                { id: 'today', label: '当天' },
                { id: '7d', label: '近 7 天' },
              ]}
            />
          </div>
        }
      />

      {/* 磨砂过滤工具栏（无顶部概览卡片） */}
      <div className="shrink-0 rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[260px]">
          <div className="flex-1 min-w-[220px] max-w-sm">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
              placeholder="搜索操作人、来源 IP、对象或摘要..."
            />
          </div>

          <div className="w-36 shrink-0">
            <AegisSelect
              variant="standard"
              active={moduleFilter !== 'all'}
              value={moduleFilter}
              onChange={(v) => {
                setModuleFilter(v as 'all' | AuditModule);
                setPage(1);
              }}
              options={MODULE_OPTIONS}
            />
          </div>

          <div className="w-32 shrink-0">
            <AegisSelect
              variant="standard"
              active={resultFilter !== 'all'}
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
          </div>

          {hasFilters && (
            <button
              type="button"
              onClick={resetFilters}
              className="inline-flex items-center gap-1 h-[31px] px-2.5 text-[12px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              <span>重置</span>
            </button>
          )}
        </div>

        <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
          {hasFilters ? `命中 ${filteredLogs.length} / ${logs.length}` : `共 ${logs.length} 条`}
        </span>
      </div>

      {/* 审计日志表格与底部分页（遵循单行 48px 高度规范） */}
      <div className="flex-1 min-h-0 flex flex-col gap-3">
        {filteredLogs.length === 0 ? (
          <div className="flex-1 min-h-0 flex flex-col justify-center">
            <AegisEmptyState
              variant="glass"
              title="暂无符合条件的操作日志"
              description="当前筛选条件未命中任何审计记录，可重置筛选查看全量操作日志。"
              actionLabel={hasFilters ? '重置全部筛选' : undefined}
              onAction={hasFilters ? resetFilters : undefined}
            />
          </div>
        ) : (
          <>
            <div className="flex-1 min-h-0 flex flex-col">
              <AegisTable
                variant="glass"
                fillHeight
                rowLines={1}
                columns={columns}
                data={pagedLogs}
                rowKey={(row) => row.id}
                onRowClick={(row) => setActiveLog(row)}
                rowActions={[
                  {
                    id: 'detail',
                    label: '详情',
                    icon: <Eye className="w-3 h-3" />,
                    onClick: (row) => setActiveLog(row),
                  },
                ]}
              />
            </div>

            <div className="shrink-0">
              <AegisPagination
                variant="capsule-bar"
                currentPage={safePage}
                totalPages={totalPages}
                totalItems={filteredLogs.length}
                pageSize={pageSize}
                pageSizeOptions={[10, 20, 50]}
                onPageChange={setPage}
                onPageSizeChange={(size) => {
                  setPageSize(size);
                  setPage(1);
                }}
              />
            </div>
          </>
        )}
      </div>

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
