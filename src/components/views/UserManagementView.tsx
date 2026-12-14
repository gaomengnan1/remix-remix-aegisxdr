import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  Lock,
  Plus,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  UserCheck,
  UserCog,
  Users,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisSwitch,
  AegisTable,
  AegisTableColumn,
  AegisTabs,
} from '../ui';

export type SystemRoleName = '超级管理员' | '系统管理员' | '安全管理员' | '审计管理员';

interface UserAccountRecord {
  id: string;
  username: string;
  realName: string;
  role: SystemRoleName;
  department: string;
  contact: string;
  lastLoginAt: string;
  lastLoginIp: string;
  enabled: boolean;
  builtIn?: boolean;
}

interface RolePermissionRow {
  moduleKey: string;
  moduleLabel: string;
  view: boolean;
  manage: boolean;
  exportData: boolean;
}

interface RoleDefinition {
  name: SystemRoleName;
  badgeDesc: string;
  dutySummary: string;
  triadBoundary: string;
  immutable?: boolean;
  permissions: RolePermissionRow[];
}

const ROLE_META: Record<
  SystemRoleName,
  {
    icon: React.ComponentType<{ className?: string }>;
    iconClass: string;
  }
> = {
  超级管理员: {
    icon: Shield,
    iconClass: 'text-violet-600 dark:text-violet-300',
  },
  系统管理员: {
    icon: UserCog,
    iconClass: 'text-sky-600 dark:text-sky-400',
  },
  安全管理员: {
    icon: ShieldCheck,
    iconClass: 'text-emerald-600 dark:text-emerald-400',
  },
  审计管理员: {
    icon: UserCheck,
    iconClass: 'text-amber-600 dark:text-amber-400',
  },
};

const INITIAL_USERS: UserAccountRecord[] = [
  {
    id: 'USR-001',
    username: 'admin',
    realName: '林致远',
    role: '超级管理员',
    department: '安全架构部',
    contact: '13800138000',
    lastLoginAt: '2026-12-09 09:30:14',
    lastLoginIp: '10.10.12.88',
    enabled: true,
    builtIn: true,
  },
  {
    id: 'USR-002',
    username: 'sys_zhou',
    realName: '周明',
    role: '系统管理员',
    department: '基础运维部',
    contact: '13910248811',
    lastLoginAt: '2026-12-09 08:42:05',
    lastLoginIp: '10.10.12.54',
    enabled: true,
  },
  {
    id: 'USR-003',
    username: 'sec_chen',
    realName: '陈思远',
    role: '安全管理员',
    department: '安全运营中心',
    contact: '13651209432',
    lastLoginAt: '2026-12-09 09:18:40',
    lastLoginIp: '10.10.18.23',
    enabled: true,
  },
  {
    id: 'USR-004',
    username: 'sec_ops_wang',
    realName: '王晓晨',
    role: '安全管理员',
    department: '安全运营中心',
    contact: '13701092241',
    lastLoginAt: '2026-12-08 19:05:11',
    lastLoginIp: '10.10.18.41',
    enabled: true,
  },
  {
    id: 'USR-005',
    username: 'audit_zhao',
    realName: '赵敏',
    role: '审计管理员',
    department: '内控合规审计部',
    contact: '13588410092',
    lastLoginAt: '2026-12-09 08:50:02',
    lastLoginIp: '10.10.15.102',
    enabled: true,
  },
  {
    id: 'USR-006',
    username: 'sys_backup',
    realName: '刘建国',
    role: '系统管理员',
    department: '基础运维部',
    contact: '13844021980',
    lastLoginAt: '2026-12-04 16:20:33',
    lastLoginIp: '10.10.12.90',
    enabled: false,
  },
];

const INITIAL_ROLES: RoleDefinition[] = [
  {
    name: '超级管理员',
    badgeDesc: '全局兜底与应急最高权限',
    dutySummary: '拥有系统初始化、三权角色授权及所有业务与运维模块的完全访问与变更控制权。',
    triadBoundary: '内置不可删除 · 仅建议在系统初始化与应急恢复时启用',
    immutable: true,
    permissions: [
      { moduleKey: 'governance', moduleLabel: '风险治理与威胁阻断', view: true, manage: true, exportData: true },
      { moduleKey: 'discovery', moduleLabel: '漏洞情报与扫描任务', view: true, manage: true, exportData: true },
      { moduleKey: 'assets', moduleLabel: '资产台账与策略规则库', view: true, manage: true, exportData: true },
      { moduleKey: 'sysconfig', moduleLabel: '系统状态 / 通用 / 模型 / 组件', view: true, manage: true, exportData: true },
      { moduleKey: 'users', moduleLabel: '用户与角色权限管理', view: true, manage: true, exportData: true },
      { moduleKey: 'audit', moduleLabel: '操作日志与合规审计', view: true, manage: true, exportData: true },
    ],
  },
  {
    name: '系统管理员',
    badgeDesc: '系统运维与账号基础设施管理',
    dutySummary: '负责平台运行资源、组件监控、NDR/Agent、通用配置（时间/登录/OEM）、模型部署及用户账号分配。',
    triadBoundary: '三权分立边界：不具备安全阻断/扫描策略下发权，不可篡改或导出审计日志',
    permissions: [
      { moduleKey: 'governance', moduleLabel: '风险治理与威胁阻断', view: true, manage: false, exportData: false },
      { moduleKey: 'discovery', moduleLabel: '漏洞情报与扫描任务', view: true, manage: false, exportData: false },
      { moduleKey: 'assets', moduleLabel: '资产台账与策略规则库', view: true, manage: false, exportData: false },
      { moduleKey: 'sysconfig', moduleLabel: '系统状态 / 通用 / 模型 / 组件', view: true, manage: true, exportData: false },
      { moduleKey: 'users', moduleLabel: '用户与角色权限管理', view: true, manage: true, exportData: false },
      { moduleKey: 'audit', moduleLabel: '操作日志与合规审计', view: false, manage: false, exportData: false },
    ],
  },
  {
    name: '安全管理员',
    badgeDesc: '安全风险治理与策略编排',
    dutySummary: '负责漏洞情报排查、扫描任务调度、两高一弱处置、威胁告警研判、旁路阻断及检测规则库维护。',
    triadBoundary: '三权分立边界：不具备创建/删除系统账号权限，不可清理或修改审计日志',
    permissions: [
      { moduleKey: 'governance', moduleLabel: '风险治理与威胁阻断', view: true, manage: true, exportData: true },
      { moduleKey: 'discovery', moduleLabel: '漏洞情报与扫描任务', view: true, manage: true, exportData: true },
      { moduleKey: 'assets', moduleLabel: '资产台账与策略规则库', view: true, manage: true, exportData: true },
      { moduleKey: 'sysconfig', moduleLabel: '系统状态 / 通用 / 模型 / 组件', view: true, manage: false, exportData: false },
      { moduleKey: 'users', moduleLabel: '用户与角色权限管理', view: false, manage: false, exportData: false },
      { moduleKey: 'audit', moduleLabel: '操作日志与合规审计', view: false, manage: false, exportData: false },
    ],
  },
  {
    name: '审计管理员',
    badgeDesc: '全平台操作与安全事件独立审计',
    dutySummary: '独立监督系统管理员与安全管理员的操作行为，具备全平台操作日志、告警与阻断日志的只读审计和报表导出权。',
    triadBoundary: '三权分立边界：全局业务配置只读，不可修改任何系统配置、安全策略或账号权限',
    permissions: [
      { moduleKey: 'governance', moduleLabel: '风险治理与威胁阻断', view: true, manage: false, exportData: true },
      { moduleKey: 'discovery', moduleLabel: '漏洞情报与扫描任务', view: true, manage: false, exportData: true },
      { moduleKey: 'assets', moduleLabel: '资产台账与策略规则库', view: true, manage: false, exportData: true },
      { moduleKey: 'sysconfig', moduleLabel: '系统状态 / 通用 / 模型 / 组件', view: true, manage: false, exportData: false },
      { moduleKey: 'users', moduleLabel: '用户与角色权限管理', view: true, manage: false, exportData: false },
      { moduleKey: 'audit', moduleLabel: '操作日志与合规审计', view: true, manage: false, exportData: true },
    ],
  },
];

const CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

export function UserManagementView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();

  const [activeTab, setActiveTab] = useState<'users' | 'roles'>('users');
  const [users, setUsers] = useState<UserAccountRecord[]>(INITIAL_USERS);
  const [roles, setRoles] = useState<RoleDefinition[]>(INITIAL_ROLES);
  const [selectedRoleName, setSelectedRoleName] = useState<SystemRoleName>('系统管理员');

  // Filters & Pagination
  const [keyword, setKeyword] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | SystemRoleName>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'enabled' | 'disabled'>('all');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  // Create / Edit User Modal
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<UserAccountRecord | null>(null);
  const [userForm, setUserForm] = useState({
    username: '',
    realName: '',
    role: '安全管理员' as SystemRoleName,
    department: '',
    contact: '',
    initialPassword: '',
    enabled: true,
  });

  // Reset Password Modal
  const [resetTarget, setResetTarget] = useState<UserAccountRecord | null>(null);
  const [newPassword, setNewPassword] = useState('Aegis@2026!Sec');
  const [copiedPwd, setCopiedPwd] = useState(false);

  // Delete Confirm Modal
  const [deleteTarget, setDeleteTarget] = useState<UserAccountRecord | null>(null);

  const filteredUsers = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return users.filter((u) => {
      if (roleFilter !== 'all' && u.role !== roleFilter) return false;
      if (statusFilter === 'enabled' && !u.enabled) return false;
      if (statusFilter === 'disabled' && u.enabled) return false;
      if (!q) return true;
      return (
        u.username.toLowerCase().includes(q) ||
        u.realName.toLowerCase().includes(q) ||
        u.department.toLowerCase().includes(q) ||
        u.contact.includes(q)
      );
    });
  }, [users, keyword, roleFilter, statusFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredUsers.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedUsers = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredUsers.slice(start, start + pageSize);
  }, [filteredUsers, safePage, pageSize]);

  const roleMemberCounts = useMemo(() => {
    const counts: Record<SystemRoleName, number> = {
      超级管理员: 0,
      系统管理员: 0,
      安全管理员: 0,
      审计管理员: 0,
    };
    users.forEach((u) => {
      counts[u.role] += 1;
    });
    return counts;
  }, [users]);

  const openCreateUser = () => {
    setEditingUser(null);
    setUserForm({
      username: '',
      realName: '',
      role: '安全管理员',
      department: '安全运营中心',
      contact: '',
      initialPassword: '',
      enabled: true,
    });
    setUserModalOpen(true);
  };

  const openEditUser = (u: UserAccountRecord) => {
    setEditingUser(u);
    setUserForm({
      username: u.username,
      realName: u.realName,
      role: u.role,
      department: u.department,
      contact: u.contact,
      initialPassword: '',
      enabled: u.enabled,
    });
    setUserModalOpen(true);
  };

  const handleSaveUser = () => {
    const uname = userForm.username.trim();
    const rname = userForm.realName.trim();
    if (!uname || !rname) {
      pushToast({ tone: 'warning', title: '请填写必填项', description: '账号与姓名不能为空' });
      return;
    }

    if (editingUser) {
      setUsers((prev) =>
        prev.map((u) =>
          u.id === editingUser.id
            ? {
                ...u,
                realName: rname,
                role: editingUser.builtIn ? editingUser.role : userForm.role,
                department: userForm.department.trim() || '-',
                contact: userForm.contact.trim() || '-',
                enabled: editingUser.builtIn ? true : userForm.enabled,
              }
            : u
        )
      );
      addLog({
        module: '用户管理',
        action: '编辑用户资料',
        target: `${editingUser.username} (${rname})`,
        highSensitivity: true,
        detail: `更新用户所属部门与角色权限（角色：${
          editingUser.builtIn ? editingUser.role : userForm.role
        }）`,
        diffs:
          editingUser.role !== userForm.role && !editingUser.builtIn
            ? [{ field: '所属角色', before: editingUser.role, after: userForm.role }]
            : undefined,
      });
      pushToast({ tone: 'success', title: `已更新账号 ${editingUser.username}` });
    } else {
      if (users.some((u) => u.username.toLowerCase() === uname.toLowerCase())) {
        pushToast({ tone: 'danger', title: '账号已存在', description: `用户名 ${uname} 重复` });
        return;
      }
      if (!userForm.initialPassword.trim() || userForm.initialPassword.trim().length < 8) {
        pushToast({
          tone: 'warning',
          title: '初始密码长度不足',
          description: '请设置不少于 8 位的强口令',
        });
        return;
      }
      const created: UserAccountRecord = {
        id: `USR-${Date.now().toString().slice(-4)}`,
        username: uname,
        realName: rname,
        role: userForm.role,
        department: userForm.department.trim() || '未分配部门',
        contact: userForm.contact.trim() || '-',
        lastLoginAt: '从未登录',
        lastLoginIp: '-',
        enabled: userForm.enabled,
      };
      setUsers((prev) => [created, ...prev]);
      addLog({
        module: '用户管理',
        action: '新建系统账号',
        target: `${uname} (${rname})`,
        highSensitivity: true,
        detail: `创建${userForm.role}账号，所属部门：${created.department}`,
        diffs: [
          { field: '所属角色', before: '无', after: userForm.role },
          { field: '初始状态', before: '无', after: userForm.enabled ? '启用' : '停用' },
        ],
      });
      pushToast({
        tone: 'success',
        title: `已创建账号 ${uname}`,
        description: `分配角色：${userForm.role}`,
      });
    }
    setUserModalOpen(false);
  };

  const handleToggleUserStatus = (u: UserAccountRecord, next: boolean) => {
    if (u.builtIn && !next) {
      pushToast({
        tone: 'warning',
        title: '内置超级管理员不可停用',
        description: '为保障平台应急兜底能力，内置超级管理员必须保持启用',
      });
      return;
    }
    setUsers((prev) => prev.map((item) => (item.id === u.id ? { ...item, enabled: next } : item)));
    addLog({
      module: '用户管理',
      action: next ? '启用系统账号' : '停用系统账号',
      target: `${u.username} (${u.realName})`,
      highSensitivity: true,
      detail: `${next ? '启用' : '停用'} ${u.role} 账号 ${u.username}`,
    });
    pushToast({
      tone: next ? 'success' : 'info',
      title: `已${next ? '启用' : '停用'}账号 ${u.username}`,
    });
  };

  const handleConfirmResetPassword = () => {
    if (!resetTarget) return;
    if (newPassword.trim().length < 8) {
      pushToast({ tone: 'warning', title: '密码长度需不少于 8 位' });
      return;
    }
    addLog({
      module: '用户管理',
      action: '重置账号密码',
      target: `${resetTarget.username} (${resetTarget.realName})`,
      highSensitivity: true,
      detail: `管理员强制重置 ${resetTarget.username} 登录口令并要求下次登录修改`,
    });
    pushToast({
      tone: 'success',
      title: `已重置 ${resetTarget.username} 登录密码`,
      description: '用户下次登录将强制要求变更初始密码',
    });
    setResetTarget(null);
  };

  const handleConfirmDeleteUser = () => {
    if (!deleteTarget) return;
    if (deleteTarget.builtIn) {
      pushToast({ tone: 'danger', title: '内置超级管理员账号不可删除' });
      setDeleteTarget(null);
      return;
    }
    setUsers((prev) => prev.filter((u) => u.id !== deleteTarget.id));
    addLog({
      module: '用户管理',
      action: '删除系统账号',
      target: `${deleteTarget.username} (${deleteTarget.realName})`,
      highSensitivity: true,
      detail: `永久移除账号 ${deleteTarget.username}（原角色：${deleteTarget.role}）`,
    });
    pushToast({ tone: 'info', title: `已删除账号 ${deleteTarget.username}` });
    setDeleteTarget(null);
  };

  const selectedRole = roles.find((r) => r.name === selectedRoleName) || roles[0];

  const handleToggleRolePerm = (
    moduleKey: string,
    field: 'view' | 'manage' | 'exportData',
    checked: boolean
  ) => {
    if (selectedRole.immutable) return;
    setRoles((prev) =>
      prev.map((role) =>
        role.name !== selectedRole.name
          ? role
          : {
              ...role,
              permissions: role.permissions.map((p) => {
                if (p.moduleKey !== moduleKey) return p;
                const updated = { ...p, [field]: checked };
                // 开启管理或导出时自动勾选查看权限
                if ((field === 'manage' || field === 'exportData') && checked) {
                  updated.view = true;
                }
                // 关闭查看时连带关闭管理与导出
                if (field === 'view' && !checked) {
                  updated.manage = false;
                  updated.exportData = false;
                }
                return updated;
              }),
            }
      )
    );
  };

  const handleSaveRolePermissions = () => {
    addLog({
      module: '用户管理',
      action: '保存角色权限矩阵',
      target: selectedRole.name,
      highSensitivity: true,
      detail: `更新「${selectedRole.name}」模块查看/管理/导出权限策略`,
    });
    pushToast({
      tone: 'success',
      title: `已保存「${selectedRole.name}」权限配置`,
      description: '变更已同步至当前角色所属的全部在线会话',
    });
  };

  const hasUserFilters =
    Boolean(keyword.trim()) || roleFilter !== 'all' || statusFilter !== 'all';

  const resetUserFilters = () => {
    setKeyword('');
    setRoleFilter('all');
    setStatusFilter('all');
    setPage(1);
  };

  const userColumns: AegisTableColumn<UserAccountRecord>[] = [
    {
      key: 'username',
      header: '账号 / 姓名',
      render: (row) => (
        <div className="min-w-0 py-0.5">
          <div className="flex items-center gap-1.5">
            <span className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white">
              {row.username}
            </span>
            {row.builtIn && (
              <span className="text-[11px] text-violet-600 dark:text-violet-300 font-medium">
                · 内置
              </span>
            )}
          </div>
          <div className="text-[12px] text-slate-500 dark:text-slate-400">{row.realName}</div>
        </div>
      ),
    },
    {
      key: 'role',
      header: '所属角色',
      render: (row) => {
        const meta = ROLE_META[row.role];
        const RoleIcon = meta.icon;
        return (
          <span className="inline-flex items-center gap-1.5 text-[13px] font-medium text-slate-800 dark:text-slate-200 whitespace-nowrap">
            <RoleIcon className={`w-3.5 h-3.5 shrink-0 ${meta.iconClass}`} />
            <span>{row.role}</span>
          </span>
        );
      },
    },
    {
      key: 'department',
      header: '所属部门',
      render: (row) => (
        <span className="text-[13px] text-slate-700 dark:text-slate-300">{row.department}</span>
      ),
    },
    {
      key: 'contact',
      header: '联系方式',
      render: (row) => (
        <span className="font-mono text-[12.5px] tabular-nums text-slate-600 dark:text-slate-300">
          {row.contact}
        </span>
      ),
    },
    {
      key: 'lastLogin',
      header: '最近登录',
      render: (row) => (
        <div className="font-mono text-[12px] tabular-nums">
          <div className="text-slate-800 dark:text-slate-200">{row.lastLoginAt}</div>
          <div className="text-[11px] text-slate-400 dark:text-slate-500">{row.lastLoginIp}</div>
        </div>
      ),
    },
    {
      key: 'enabled',
      header: '状态',
      render: (row) => (
        <div
          className="inline-flex items-center gap-2"
          onClick={(e) => e.stopPropagation()}
        >
          <AegisSwitch
            size="sm"
            checked={row.enabled}
            onChange={(checked) => handleToggleUserStatus(row, checked)}
          />
          <span
            className={`text-[12px] font-medium whitespace-nowrap ${
              row.enabled
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-slate-400 dark:text-slate-500'
            }`}
          >
            {row.enabled ? '启用' : '停用'}
          </span>
        </div>
      ),
    },
  ];

  const SelectedRoleIcon = ROLE_META[selectedRole.name].icon;

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      <PageHeader
        title="用户管理"
        subtitle="管理控制台登录账号与基于三权分立的「超级 / 系统 / 安全 / 审计管理员」权限矩阵"
        actions={
          activeTab === 'users' ? (
            <AegisButton
              variant="primary"
              size="default"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openCreateUser}
            >
              新建用户
            </AegisButton>
          ) : (
            <AegisButton
              variant="primary"
              size="default"
              disabled={selectedRole.immutable}
              onClick={handleSaveRolePermissions}
            >
              {selectedRole.immutable ? '内置角色不可修改' : '保存角色权限'}
            </AegisButton>
          )
        }
      />

      {/* 统一分段 Tab 与过滤工具栏（无顶部概览卡片） */}
      <div className="shrink-0 rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <AegisTabs
            variant="segmented"
            size="compact"
            value={activeTab}
            onChange={(v) => setActiveTab(v)}
            ariaLabel="用户与角色管理切换"
            items={[
              { id: 'users', label: '用户管理', icon: Users, count: users.length },
              { id: 'roles', label: '角色管理', icon: ShieldCheck, count: roles.length },
            ]}
          />

          {activeTab === 'users' ? (
            <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
              {hasUserFilters
                ? `命中 ${filteredUsers.length} / ${users.length}`
                : `共 ${filteredUsers.length} 个账号`}
            </span>
          ) : (
            <span className="text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
              三权分立权限矩阵 · 当前：
              <strong className="font-semibold text-slate-800 dark:text-slate-100">
                {selectedRole.name}
              </strong>
            </span>
          )}
        </div>

        {activeTab === 'users' && (
          <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[220px] max-w-sm">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                value={keyword}
                onChange={(e) => {
                  setKeyword(e.target.value);
                  setPage(1);
                }}
                placeholder="搜索账号、姓名、部门或手机号..."
              />
            </div>

            <div className="w-36 shrink-0">
              <AegisSelect
                variant="standard"
                active={roleFilter !== 'all'}
                value={roleFilter}
                onChange={(v) => {
                  setRoleFilter(v as 'all' | SystemRoleName);
                  setPage(1);
                }}
                options={[
                  { value: 'all', label: '角色：全部' },
                  { value: '超级管理员', label: '超级管理员' },
                  { value: '系统管理员', label: '系统管理员' },
                  { value: '安全管理员', label: '安全管理员' },
                  { value: '审计管理员', label: '审计管理员' },
                ]}
              />
            </div>

            <div className="w-32 shrink-0">
              <AegisSelect
                variant="standard"
                active={statusFilter !== 'all'}
                value={statusFilter}
                onChange={(v) => {
                  setStatusFilter(v as 'all' | 'enabled' | 'disabled');
                  setPage(1);
                }}
                options={[
                  { value: 'all', label: '状态：全部' },
                  { value: 'enabled', label: '仅启用' },
                  { value: 'disabled', label: '已停用' },
                ]}
              />
            </div>

            {hasUserFilters && (
              <button
                type="button"
                onClick={resetUserFilters}
                className="inline-flex items-center gap-1 h-[31px] px-2.5 text-[12px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                <span>重置</span>
              </button>
            )}
          </div>
        )}
      </div>

      {activeTab === 'users' ? (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          {/* 用户表格 + 胶囊分页 */}
          {filteredUsers.length === 0 ? (
            <div className="flex-1 min-h-0 flex flex-col justify-center">
              <AegisEmptyState
                variant="glass"
                title="暂无匹配的账号记录"
                description="当前搜索或筛选条件未命中系统账号，可重置筛选条件查看全部。"
                actionLabel={hasUserFilters ? '重置全部筛选' : undefined}
                onAction={hasUserFilters ? resetUserFilters : undefined}
              />
            </div>
          ) : (
            <>
              <div className="flex-1 min-h-0 flex flex-col">
                <AegisTable
                  variant="glass"
                  fillHeight
                  rowLines={2}
                  columns={userColumns}
                  data={pagedUsers}
                  rowKey={(row) => row.id}
                  rowActions={(row) => [
                    {
                      id: 'edit',
                      label: '编辑',
                      onClick: () => openEditUser(row),
                    },
                    {
                      id: 'reset-pwd',
                      label: '重置密码',
                      onClick: () => {
                        setResetTarget(row);
                        setNewPassword('Aegis@2026!Sec');
                      },
                    },
                    {
                      id: 'delete',
                      label: '删除',
                      tone: 'danger',
                      hidden: (r) => Boolean(r.builtIn),
                      onClick: () => setDeleteTarget(row),
                    },
                  ]}
                />
              </div>

              <div className="shrink-0">
                <AegisPagination
                  variant="capsule-bar"
                  currentPage={safePage}
                  totalPages={totalPages}
                  totalItems={filteredUsers.length}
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
      ) : (
        <div className="flex-1 min-h-0 flex flex-col gap-3">
          {/* 4 角色卡片选区（三权分立 + 超级管理员） */}
          <div className="shrink-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            {roles.map((role) => {
              const isSelected = role.name === selectedRole.name;
              const Icon = ROLE_META[role.name].icon;
              return (
                <button
                  key={role.name}
                  type="button"
                  onClick={() => setSelectedRoleName(role.name)}
                  className={`text-left p-3.5 rounded-2xl border transition-all cursor-pointer ${
                    isSelected
                      ? 'bg-white dark:bg-[#1A243C] border-violet-500/70 dark:border-violet-400/60 shadow-[0_6px_20px_-8px_rgba(124,58,237,0.28)]'
                      : 'bg-white/85 dark:bg-[#161F33]/80 border-slate-200/85 dark:border-white/[0.08] hover:border-violet-300 dark:hover:border-white/20'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span
                        className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 ${
                          isSelected
                            ? 'bg-violet-600 text-white'
                            : 'bg-slate-100 dark:bg-white/[0.06] text-slate-600 dark:text-slate-300'
                        }`}
                      >
                        <Icon className="w-4 h-4" />
                      </span>
                      <div className="min-w-0">
                        <div className="text-[13.5px] font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                          <span className="truncate">{role.name}</span>
                          {role.immutable && <Lock className="w-3 h-3 text-slate-400 shrink-0" />}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {role.badgeDesc}
                        </div>
                      </div>
                    </div>
                    <span className="font-mono text-[12px] font-semibold tabular-nums text-violet-600 dark:text-violet-300 shrink-0">
                      {roleMemberCounts[role.name]} 人
                    </span>
                  </div>
                  <p className="mt-2.5 text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed line-clamp-2">
                    {role.dutySummary}
                  </p>
                </button>
              );
            })}
          </div>

          {/* 选中角色权限矩阵（自适应剩余视口高度，内部滚动） */}
          <section className={`${CARD_SURFACE} flex-1 min-h-0 flex flex-col overflow-hidden`}>
            <div className="shrink-0 px-5 py-3 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <SelectedRoleIcon
                    className={`w-4 h-4 shrink-0 ${ROLE_META[selectedRole.name].iconClass}`}
                  />
                  <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                    {selectedRole.name} · 模块权限矩阵
                  </h2>
                </div>
                <p className="mt-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                  {selectedRole.triadBoundary}
                </p>
              </div>
              <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400">
                关联账号 {roleMemberCounts[selectedRole.name]} 个
              </span>
            </div>

            <div className="shrink-0 h-10 grid grid-cols-12 items-center px-5 bg-slate-100/55 dark:bg-white/[0.035] border-b border-slate-200/80 dark:border-white/[0.07] text-xs font-medium tracking-[0.015em] text-slate-500 dark:text-slate-400 select-none">
              <div className="col-span-6">功能模块域</div>
              <div className="col-span-2 text-center">菜单与查看</div>
              <div className="col-span-2 text-center">新增 / 配置 / 处置</div>
              <div className="col-span-2 text-center">数据导出</div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll divide-y divide-slate-200/70 dark:divide-white/[0.06]">
              {selectedRole.permissions.map((perm) => (
                <div
                  key={perm.moduleKey}
                  className="h-12 grid grid-cols-12 px-5 items-center hover:bg-slate-900/[0.025] dark:hover:bg-white/[0.04] transition-colors"
                >
                  <div className="col-span-6 text-[13px] font-medium text-slate-800 dark:text-slate-200">
                    {perm.moduleLabel}
                  </div>
                  {(
                    [
                      ['view', '查看'],
                      ['manage', '配置'],
                      ['exportData', '导出'],
                    ] as const
                  ).map(([field, label]) => {
                    const checked = perm[field];
                    return (
                      <div key={field} className="col-span-2 flex justify-center">
                        <button
                          type="button"
                          role="checkbox"
                          aria-checked={checked}
                          aria-label={`${perm.moduleLabel} - ${label}`}
                          disabled={selectedRole.immutable}
                          onClick={() => handleToggleRolePerm(perm.moduleKey, field, !checked)}
                          className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-all disabled:opacity-45 disabled:pointer-events-none cursor-pointer ${
                            checked
                              ? 'bg-gradient-to-b from-violet-500 to-violet-700 border-violet-600 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_2px_6px_-1px_rgba(124,58,237,0.45)]'
                              : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-600 hover:border-violet-400'
                          }`}
                        >
                          {checked && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                        </button>
                      </div>
                    );
                  })}
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* 新建 / 编辑用户弹窗 */}
      <AegisModal
        open={userModalOpen}
        onClose={() => setUserModalOpen(false)}
        size="standard"
        title={editingUser ? `编辑账号 · ${editingUser.username}` : '新建系统账号'}
        subtitle="支持分配超级管理员、系统管理员、安全管理员或审计管理员角色"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setUserModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={handleSaveUser}>
              {editingUser ? '保存修改' : '确认创建'}
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <AegisInput
              label="登录账号"
              required
              disabled={Boolean(editingUser)}
              placeholder="例如 sec_li"
              value={userForm.username}
              onChange={(e) => setUserForm((prev) => ({ ...prev, username: e.target.value }))}
            />
            <AegisInput
              label="姓名"
              required
              placeholder="请输入真实姓名"
              value={userForm.realName}
              onChange={(e) => setUserForm((prev) => ({ ...prev, realName: e.target.value }))}
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <AegisSelect
              label="所属角色"
              required
              disabled={Boolean(editingUser?.builtIn)}
              variant="standard"
              value={userForm.role}
              onChange={(v) => setUserForm((prev) => ({ ...prev, role: v as SystemRoleName }))}
              options={[
                { value: '超级管理员', label: '超级管理员' },
                { value: '系统管理员', label: '系统管理员' },
                { value: '安全管理员', label: '安全管理员' },
                { value: '审计管理员', label: '审计管理员' },
              ]}
            />
            <AegisInput
              label="所属部门"
              placeholder="例如 安全运营中心"
              value={userForm.department}
              onChange={(e) => setUserForm((prev) => ({ ...prev, department: e.target.value }))}
            />
          </div>

          <AegisInput
            label="联系方式（手机号 / 邮箱）"
            placeholder="例如 13800138000"
            value={userForm.contact}
            onChange={(e) => setUserForm((prev) => ({ ...prev, contact: e.target.value }))}
          />

          {!editingUser && (
            <AegisInput
              label="初始登录密码"
              type="password"
              required
              placeholder="不少于 8 位，需包含大小写字母、数字与特殊字符"
              value={userForm.initialPassword}
              onChange={(e) =>
                setUserForm((prev) => ({ ...prev, initialPassword: e.target.value }))
              }
            />
          )}

          {!editingUser?.builtIn && (
            <div className="p-3.5 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08]">
              <AegisSwitch
                label="创建后立即启用"
                description="停用状态的账号将被拒绝登录控制台"
                checked={userForm.enabled}
                onChange={(checked) => setUserForm((prev) => ({ ...prev, enabled: checked }))}
              />
            </div>
          )}
        </div>
      </AegisModal>

      {/* 重置密码弹窗 */}
      <AegisModal
        open={Boolean(resetTarget)}
        onClose={() => setResetTarget(null)}
        size="standard"
        title={resetTarget ? `重置密码 · ${resetTarget.username}` : '重置密码'}
        subtitle="新密码需符合当前密码复杂度策略，重置操作将写入操作日志"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setResetTarget(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<KeyRound className="w-3.5 h-3.5" />}
              onClick={handleConfirmResetPassword}
            >
              确认重置
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3">
          <AegisInput
            label="临时新密码"
            required
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
          />
          <button
            type="button"
            onClick={async () => {
              await navigator.clipboard.writeText(newPassword);
              setCopiedPwd(true);
              window.setTimeout(() => setCopiedPwd(false), 1500);
            }}
            className="inline-flex items-center gap-1.5 text-[12px] text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
          >
            {copiedPwd ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedPwd ? '已复制临时密码' : '复制临时密码'}</span>
          </button>
        </div>
      </AegisModal>

      {/* 删除确认弹窗 */}
      <AegisModal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        size="standard"
        title="确认删除账号"
        subtitle="删除后该账号所有在途会话将立即失效，操作将记录到审计日志"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setDeleteTarget(null)}>
              取消
            </AegisButton>
            <AegisButton variant="danger" onClick={handleConfirmDeleteUser}>
              确认删除
            </AegisButton>
          </>
        }
      >
        <p className="text-[13px] text-slate-600 dark:text-slate-300">
          确定删除账号{' '}
          <span className="font-mono font-semibold text-slate-900 dark:text-white">
            {deleteTarget?.username}
          </span>{' '}
          （{deleteTarget?.realName} · {deleteTarget?.role}）吗？
        </p>
      </AegisModal>
    </div>
  );
}
