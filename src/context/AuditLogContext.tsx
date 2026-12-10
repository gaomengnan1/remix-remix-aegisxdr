import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';

export type AuditModule =
  | '系统状态'
  | '组件监控'
  | 'NDR 配置'
  | 'Agent 管理'
  | 'Hawk 管理'
  | '通用配置'
  | '模型管理'
  | '用户管理'
  | '威胁告警'
  | '阻断日志'
  | '扫描任务'
  | '漏洞情报'
  | '资产与策略'
  | '检测规则库'
  | '登录认证';

export type AuditResult = '成功' | '失败';

export interface AuditDiffItem {
  field: string;
  before: string;
  after: string;
}

export interface OperationLogRecord {
  id: string;
  timestamp: string;
  operator: string;
  role: string;
  module: AuditModule;
  action: string;
  target: string;
  clientIp: string;
  result: AuditResult;
  detail: string;
  highSensitivity?: boolean;
  diffs?: AuditDiffItem[];
}

export interface NewOperationLogInput {
  module: AuditModule;
  action: string;
  target: string;
  detail: string;
  result?: AuditResult;
  operator?: string;
  role?: string;
  clientIp?: string;
  highSensitivity?: boolean;
  diffs?: AuditDiffItem[];
}

function formatAuditTimestamp(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

const INITIAL_OPERATION_LOGS: OperationLogRecord[] = [
  {
    id: 'LOG-20261209-018',
    timestamp: '2026-12-09 09:42:18',
    operator: '林致远',
    role: '超级管理员',
    module: '组件监控',
    action: '探活检查',
    target: 'NDR 流量服务 (eth2)',
    clientIp: '10.10.12.88',
    result: '成功',
    detail: '旁路镜像流量服务状态正常，采样链路延迟 1.4ms，丢包率 0.00%',
  },
  {
    id: 'LOG-20261209-017',
    timestamp: '2026-12-09 09:36:05',
    operator: '林致远',
    role: '超级管理员',
    module: '通用配置',
    action: '更新登录配置',
    target: '会话与认证策略',
    clientIp: '10.10.12.88',
    result: '成功',
    highSensitivity: true,
    detail: '调整会话空闲超时与连续失败锁定阈值',
    diffs: [
      { field: '会话超时时间', before: '60 分钟', after: '30 分钟' },
      { field: '失败锁定阈值', before: '10 次', after: '5 次' },
    ],
  },
  {
    id: 'LOG-20261209-016',
    timestamp: '2026-12-09 09:24:41',
    operator: '陈思远',
    role: '安全管理员',
    module: '阻断日志',
    action: '旁路封禁源 IP',
    target: '185.220.101.44',
    clientIp: '10.10.18.23',
    result: '成功',
    highSensitivity: true,
    detail: '针对暴力扫描源 IP 下发旁路 Drop 阻断规则并同步自定义策略',
  },
  {
    id: 'LOG-20261209-015',
    timestamp: '2026-12-09 09:15:12',
    operator: '周明',
    role: '系统管理员',
    module: '用户管理',
    action: '新建系统账号',
    target: 'sec_ops_wang (王晓晨)',
    clientIp: '10.10.12.54',
    result: '成功',
    highSensitivity: true,
    detail: '创建安全管理员账号并分配安全运营中心默认权限',
    diffs: [
      { field: '所属角色', before: '无', after: '安全管理员' },
      { field: '账号状态', before: '无', after: '启用' },
    ],
  },
  {
    id: 'LOG-20261209-014',
    timestamp: '2026-12-09 09:02:30',
    operator: '陈思远',
    role: '安全管理员',
    module: '扫描任务',
    action: '新建并启动扫描',
    target: '核心业务区脆弱性周检',
    clientIp: '10.10.18.23',
    result: '成功',
    detail: '目标子网 10.20.0.0/16 · 常用端口模板 (1010 个端口)',
  },
  {
    id: 'LOG-20261209-013',
    timestamp: '2026-12-09 08:50:19',
    operator: '赵敏',
    role: '审计管理员',
    module: '检测规则库',
    action: '导出审计记录',
    target: '规则变更审计报表 (近7天)',
    clientIp: '10.10.15.102',
    result: '成功',
    detail: '只读审计导出 42 条检测规则历史变更记录（CSV）',
  },
  {
    id: 'LOG-20261209-012',
    timestamp: '2026-12-09 08:38:07',
    operator: '周明',
    role: '系统管理员',
    module: '模型管理',
    action: '更新模型参数',
    target: 'NDR 异常流量基线模型 v3.4.2',
    clientIp: '10.10.12.54',
    result: '成功',
    detail: '调整置信度告警阈值为 0.85，开启 GPU 批处理加速',
    diffs: [
      { field: '置信度阈值', before: '0.80', after: '0.85' },
      { field: '批处理规模', before: '64', after: '128' },
    ],
  },
  {
    id: 'LOG-20261209-011',
    timestamp: '2026-12-09 08:12:44',
    operator: '陈思远',
    role: '安全管理员',
    module: '威胁告警',
    action: 'Agent 端口收敛',
    target: '10.20.14.32:445',
    clientIp: '10.10.18.23',
    result: '成功',
    highSensitivity: true,
    detail: '对横向 SMB 探测源主机下发微隔离出向端口收敛策略',
  },
  {
    id: 'LOG-20261209-010',
    timestamp: '2026-12-09 07:58:11',
    operator: '周明',
    role: '系统管理员',
    module: 'NDR 配置',
    action: '更新旁路采集配置',
    target: 'eth2 / eth3 镜像口与留存周期',
    clientIp: '10.10.12.54',
    result: '成功',
    highSensitivity: true,
    detail: '确认防护网段 10.0.0.0/8，历史告警日志留存保持 180 天',
  },
  {
    id: 'LOG-20261208-009',
    timestamp: '2026-12-08 21:14:52',
    operator: '未知用户 (ops_test)',
    role: '未分配',
    module: '登录认证',
    action: '控制台登录校验',
    target: 'ops_test',
    clientIp: '192.168.44.19',
    result: '失败',
    highSensitivity: true,
    detail: '口令校验失败（连续第 3 次失败，已记录源 IP 并触发安全提醒）',
  },
  {
    id: 'LOG-20261208-008',
    timestamp: '2026-12-08 18:40:26',
    operator: '林致远',
    role: '超级管理员',
    module: '系统状态',
    action: '校验产品授权',
    target: '4c4c4544-0057-5910-804c-b7c04f374a32',
    clientIp: '10.10.12.88',
    result: '成功',
    highSensitivity: true,
    detail: '正式授权有效（剩余 387 天），mGuard Agent 上限 1000',
  },
  {
    id: 'LOG-20261208-007',
    timestamp: '2026-12-08 17:22:09',
    operator: '周明',
    role: '系统管理员',
    module: 'Agent 管理',
    action: '推送版本升级',
    target: '生产集群 Linux Agent (18 台)',
    clientIp: '10.10.12.54',
    result: '成功',
    detail: '灰度下发 Agent v2.5.9 安装包，18/18 节点心跳恢复正常',
  },
  {
    id: 'LOG-20261208-006',
    timestamp: '2026-12-08 16:05:33',
    operator: '陈思远',
    role: '安全管理员',
    module: '漏洞情报',
    action: '关联资产排查',
    target: 'CVE-2026-21409 (Apache Struts2)',
    clientIp: '10.10.18.23',
    result: '成功',
    detail: '一键核查暴露资产 12 台，已派发 4 条应急补丁工单',
  },
  {
    id: 'LOG-20261208-005',
    timestamp: '2026-12-08 14:48:15',
    operator: '陈思远',
    role: '安全管理员',
    module: '资产与策略',
    action: '调整微隔离策略',
    target: '核心数据库域 3306/TCP 入向白名单',
    clientIp: '10.10.18.23',
    result: '成功',
    detail: '限制仅 10.20.10.0/24 应用服务器可访问生产 MySQL 实例',
  },
  {
    id: 'LOG-20261208-004',
    timestamp: '2026-12-08 11:30:00',
    operator: '系统调度器',
    role: '内置服务',
    module: '通用配置',
    action: '定时任务执行',
    target: '情报同步',
    clientIp: '127.0.0.1',
    result: '成功',
    detail: '增量同步最新漏洞情报特征库 128 条（耗时 4.2s）',
  },
  {
    id: 'LOG-20261208-003',
    timestamp: '2026-12-08 10:15:47',
    operator: '周明',
    role: '系统管理员',
    module: '组件监控',
    action: '配置连接参数',
    target: '绿盟漏扫 (绿盟 RSAS 对接)',
    clientIp: '10.10.12.54',
    result: '失败',
    detail: '远端探针端口 443 握手超时，请检查安全域路由可达性',
  },
];

interface AuditLogContextValue {
  logs: OperationLogRecord[];
  addLog: (input: NewOperationLogInput) => OperationLogRecord;
}

const AuditLogContext = createContext<AuditLogContextValue | null>(null);

export function AuditLogProvider({ children }: { children: React.ReactNode }) {
  const [logs, setLogs] = useState<OperationLogRecord[]>(INITIAL_OPERATION_LOGS);

  const addLog = useCallback((input: NewOperationLogInput): OperationLogRecord => {
    const entry: OperationLogRecord = {
      id: `LOG-${Date.now().toString().slice(-8)}-${Math.random().toString(36).slice(2, 5).toUpperCase()}`,
      timestamp: formatAuditTimestamp(),
      operator: input.operator || '林致远',
      role: input.role || '超级管理员',
      module: input.module,
      action: input.action,
      target: input.target,
      clientIp: input.clientIp || '10.10.12.88',
      result: input.result || '成功',
      detail: input.detail,
      highSensitivity: input.highSensitivity,
      diffs: input.diffs,
    };
    setLogs((prev) => [entry, ...prev]);
    return entry;
  }, []);

  const value = useMemo(() => ({ logs, addLog }), [logs, addLog]);

  return <AuditLogContext.Provider value={value}>{children}</AuditLogContext.Provider>;
}

export function useAuditLog() {
  const ctx = useContext(AuditLogContext);
  if (!ctx) {
    throw new Error('useAuditLog must be used within AuditLogProvider');
  }
  return ctx;
}

export function useOptionalAuditLog() {
  return useContext(AuditLogContext);
}
