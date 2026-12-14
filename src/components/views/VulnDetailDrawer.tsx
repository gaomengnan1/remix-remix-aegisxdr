import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  BellRing,
  ShieldBan,
  Check,
  CheckCircle2,
  CircleCheck,
  Copy,
  Download,
  Eye,
  FileImage,
  FileText,
  Minus,
  MinusCircle,
  Paperclip,
  Pencil,
  ScanSearch,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { VulnLevel } from '../common/SecurityPrimitives';
import { AegisButton } from '../ui';
import { useOptionalRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { parseTagFieldValue } from '../../data/vulnCustomFields';
import { VulnIntelRecord } from '../../data/vulnIntel';
import {
  DeployedRuleAction,
  RiskStatus,
  VulnAttachment,
  VulnerabilityRecord,
} from '../../types/aegis';
import { VulnCustomFieldInput } from './VulnCustomFieldsModal';

/** 漏洞列表统一采用的 3 种漏洞状态 */
export type VulnStatusValue = 'unfixed' | 'fixed' | 'ignored';

export const VULN_STATUS_LABEL: Record<VulnStatusValue, string> = {
  unfixed: '未修复',
  fixed: '已修复',
  ignored: '忽略',
};

export const VULN_STATUS_OPTIONS: { value: VulnStatusValue; label: string }[] = [
  { value: 'unfixed', label: '未修复' },
  { value: 'fixed', label: '已修复' },
  { value: 'ignored', label: '忽略' },
];

export const VULN_TYPE_PRESETS = [
  '弱口令',
  '远程代码执行',
  '未授权访问',
  'SQL 注入',
  '权限提升',
  '信息泄露',
  '内存越界 / 溢出',
  '反序列化漏洞',
  '逻辑漏洞',
  '其他',
] as const;

export const VULN_PROTOCOL_OPTIONS = [
  { value: '', label: '请选择协议' },
  { value: 'TCP', label: 'TCP' },
  { value: 'UDP', label: 'UDP' },
  { value: 'HTTP', label: 'HTTP' },
  { value: 'HTTPS', label: 'HTTPS' },
  { value: 'SSH', label: 'SSH' },
  { value: 'FTP', label: 'FTP' },
  { value: 'SMB', label: 'SMB' },
  { value: 'RDP', label: 'RDP' },
  { value: 'MySQL', label: 'MySQL' },
  { value: 'Redis', label: 'Redis' },
  { value: 'ICMP', label: 'ICMP' },
];

export const ALLOWED_ATTACHMENT_ACCEPT = '.doc,.docx,.pdf,.png,.jpg,.jpeg';
export const ALLOWED_ATTACHMENT_EXTS = ['doc', 'docx', 'pdf', 'png', 'jpg', 'jpeg'] as const;

/** 将底层 RiskStatus 规范映射到漏洞列表标准 3 态：未修复 / 已修复 / 忽略 */
export function normalizeVulnStatus(status: RiskStatus): VulnStatusValue {
  if (status === 'fixed' || status === 'contained') return 'fixed';
  if (status === 'ignored') return 'ignored';
  return 'unfixed';
}

export function toVulnLevel(row: VulnerabilityRecord): VulnLevel {
  if (row.severity === 'critical' && row.priority === 'urgent') return 'key-vuln';
  if (row.severity === 'critical') return 'urgent';
  return row.severity;
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export async function readVulnAttachmentFiles(
  fileList: FileList | File[]
): Promise<{ accepted: VulnAttachment[]; rejectedNames: string[] }> {
  const files = Array.from(fileList);
  const accepted: VulnAttachment[] = [];
  const rejectedNames: string[] = [];
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');

  for (const file of files) {
    const ext = file.name.split('.').pop()?.toLowerCase() ?? '';
    if (!(ALLOWED_ATTACHMENT_EXTS as readonly string[]).includes(ext)) {
      rejectedNames.push(file.name);
      continue;
    }

    const dataUrl = await new Promise<string | undefined>((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : undefined);
      reader.onerror = () => resolve(undefined);
      reader.readAsDataURL(file);
    });

    accepted.push({
      id: `att-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      name: file.name,
      size: file.size,
      mimeType: file.type || (ext === 'pdf' ? 'application/pdf' : 'application/octet-stream'),
      ext,
      uploadedAt: now,
      dataUrl,
    });
  }

  return { accepted, rejectedNames };
}

/** 漏洞等级：5 格信号强度徽章 */
export function VulnLevelBadge({ level }: { level: VulnLevel }) {
  const map: Record<
    VulnLevel,
    {
      label: string;
      bars: number;
      text: string;
      on: string;
      off: string;
      shell: string;
    }
  > = {
    low: {
      label: '低危',
      bars: 1,
      text: 'text-slate-600 dark:text-slate-300',
      on: 'bg-slate-400 dark:bg-slate-400',
      off: 'bg-slate-200/90 dark:bg-white/[0.10]',
      shell: 'bg-slate-50/90 dark:bg-white/[0.04]',
    },
    medium: {
      label: '中危',
      bars: 2,
      text: 'text-sky-700 dark:text-sky-300',
      on: 'bg-sky-500',
      off: 'bg-sky-200/70 dark:bg-sky-500/15',
      shell: 'bg-sky-50/90 dark:bg-sky-500/[0.08]',
    },
    high: {
      label: '高危',
      bars: 3,
      text: 'text-amber-700 dark:text-amber-300',
      on: 'bg-amber-500',
      off: 'bg-amber-200/70 dark:bg-amber-500/15',
      shell: 'bg-amber-50/90 dark:bg-amber-500/[0.08]',
    },
    urgent: {
      label: '紧急',
      bars: 4,
      text: 'text-orange-700 dark:text-orange-300',
      on: 'bg-orange-500',
      off: 'bg-orange-200/70 dark:bg-orange-500/15',
      shell: 'bg-orange-50/90 dark:bg-orange-500/[0.08]',
    },
    'key-vuln': {
      label: '关键漏洞',
      bars: 5,
      text: 'text-rose-700 dark:text-rose-300',
      on: 'bg-rose-500',
      off: 'bg-rose-200/70 dark:bg-rose-500/15',
      shell: 'bg-rose-50/90 dark:bg-rose-500/[0.08]',
    },
  };
  const cfg = map[level];
  const heights = [6, 8, 10, 12, 14];

  return (
    <span
      className={`inline-flex items-center gap-1.5 h-[22px] pl-1.5 pr-2 rounded-md whitespace-nowrap ${cfg.shell}`}
      title={cfg.label}
    >
      <span className="inline-flex items-end gap-[2px] h-[14px]" aria-hidden>
        {heights.map((h, idx) => {
          const lit = idx < cfg.bars;
          return (
            <span
              key={idx}
              className={`w-[3px] rounded-[1px] transition-colors ${lit ? cfg.on : cfg.off} ${
                lit && level === 'key-vuln'
                  ? 'shadow-[0_0_5px_rgba(244,63,94,0.45)]'
                  : lit && level === 'urgent'
                    ? 'shadow-[0_0_5px_rgba(249,115,22,0.35)]'
                    : ''
              }`}
              style={{ height: h }}
            />
          );
        })}
      </span>
      <span className={`text-[11px] font-semibold tracking-tight leading-none ${cfg.text}`}>
        {cfg.label}
      </span>
    </span>
  );
}

/** 漏洞状态：统一为 未修复 / 已修复 / 忽略 */
export function VulnStatusBadge({ status }: { status: RiskStatus }) {
  const normalized = normalizeVulnStatus(status);
  const map: Record<
    VulnStatusValue,
    {
      label: string;
      icon: React.ComponentType<{ className?: string }>;
      shell: string;
      iconCls: string;
    }
  > = {
    unfixed: {
      label: '未修复',
      icon: XCircle,
      shell:
        'bg-white text-rose-700 ring-1 ring-inset ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35',
      iconCls: 'text-rose-500 dark:text-rose-400',
    },
    fixed: {
      label: '已修复',
      icon: CheckCircle2,
      shell:
        'bg-white text-emerald-700 ring-1 ring-inset ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35',
      iconCls: 'text-emerald-500 dark:text-emerald-400',
    },
    ignored: {
      label: '忽略',
      icon: MinusCircle,
      shell:
        'bg-white text-slate-600 ring-1 ring-inset ring-slate-200/90 dark:bg-transparent dark:text-slate-300 dark:ring-white/15',
      iconCls: 'text-slate-400 dark:text-slate-500',
    },
  };
  const cfg = map[normalized];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-2 rounded-full whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className={`w-3 h-3 shrink-0 ${cfg.iconCls}`} />
      <span className="text-[11px] font-medium tracking-tight leading-none">{cfg.label}</span>
    </span>
  );
}

const DEPLOYED_RULE_ACTION_META: Record<
  DeployedRuleAction,
  {
    label: string;
    desc: string;
    icon: React.ComponentType<{ className?: string }>;
    shell: string;
  }
> = {
  ALERT: {
    label: '告警',
    desc: '已命中关键漏洞检测规则，检测到利用特征时实时产生告警事件并留存取证日志。',
    icon: BellRing,
    shell:
      'bg-[#FFF7E6] text-[#D46B08] border-[#FFD591]/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-400/25',
  },
  BLOCK: {
    label: '阻断',
    desc: '已启用关键漏洞阻断规则（虚拟补丁），检测到攻击载荷时直接拦截连接，防止漏洞在修复前被利用。',
    icon: ShieldBan,
    shell:
      'bg-[#FFF1F0] text-[#CF1322] border-[#FFA39E]/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-400/25',
  },
  PASS: {
    label: '允许',
    desc: '当前规则动作设为放行观测，仅记录匹配命中，不中断业务流量。',
    icon: CircleCheck,
    shell:
      'bg-[#F6FFED] text-[#389E0D] border-[#B7EB8F]/80 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-400/25',
  },
};

export function DeployedRuleActionBadge({
  action,
}: {
  action?: DeployedRuleAction | null;
}) {
  if (!action) {
    return (
      <span
        title="暂无关键漏洞检测规则"
        className="inline-flex items-center gap-1 h-6 px-2 rounded-full border whitespace-nowrap bg-slate-100/90 text-slate-500 border-slate-200/90 dark:bg-white/[0.06] dark:text-slate-400 dark:border-white/10"
      >
        <Minus className="w-3 h-3 shrink-0 opacity-70" />
        <span className="text-[12px] font-medium leading-none">未下发</span>
      </span>
    );
  }
  const cfg = DEPLOYED_RULE_ACTION_META[action];
  const Icon = cfg.icon;
  return (
    <span
      title={`规则类型：${cfg.label}`}
      className={`inline-flex items-center gap-1 h-6 px-2 rounded-full border whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className="w-3 h-3 shrink-0" />
      <span className="text-[12px] font-medium leading-none">{cfg.label}</span>
    </span>
  );
}

function inferProtocolFromPort(ports: string[], explicit?: string): string {
  if (explicit && explicit.trim()) return explicit.trim();
  const p = ports[0];
  if (!p) return '-';
  const map: Record<string, string> = {
    '22': 'SSH / TCP',
    '21': 'FTP / TCP',
    '80': 'HTTP / TCP',
    '443': 'HTTPS / TCP',
    '445': 'SMB / TCP',
    '3306': 'MySQL / TCP',
    '3389': 'RDP / TCP',
    '5432': 'PostgreSQL / TCP',
    '6379': 'Redis / TCP',
    '8000': 'HTTP / TCP',
    '8080': 'HTTP / TCP',
    '8443': 'HTTPS / TCP',
    '9200': 'HTTP / TCP',
  };
  return map[p] ?? 'TCP';
}

function inferVulnType(vuln: VulnerabilityRecord): string {
  if (vuln.vulnType && vuln.vulnType.trim()) return vuln.vulnType.trim();
  const text = `${vuln.title} ${vuln.summary}`.toLowerCase();
  if (text.includes('弱口令') || text.includes('weak')) return '弱口令';
  if (text.includes('远程代码执行') || text.includes('rce') || text.includes('沙箱逃逸')) {
    return '远程代码执行';
  }
  if (text.includes('注入') || text.includes('spel') || text.includes('sql')) return '代码 / 命令注入';
  if (text.includes('越界') || text.includes('溢出') || text.includes('内存')) return '内存越界 / 溢出';
  if (text.includes('未授权')) return '未授权访问';
  if (text.includes('提权') || text.includes('权限提升')) return '权限提升';
  if (text.includes('泄露') || text.includes('信息')) return '信息泄露';
  return '组件安全漏洞';
}

function inferSourceLabel(vuln: VulnerabilityRecord): string {
  if (vuln.sourceLabel) return vuln.sourceLabel;
  if (vuln.sourceType === 'manual') return '人工添加';
  if (vuln.sourceType === 'intel-triage') return '图灵情报源';
  return '漏洞情报 · 资产扫描';
}

interface VulnDetailDrawerProps {
  vuln: VulnerabilityRecord | null;
  intelList: VulnIntelRecord[];
  onClose: () => void;
  onChangeStatus?: (id: string, nextStatus: VulnStatusValue) => void;
  onInvestigate?: (vuln: VulnerabilityRecord) => void;
  onDelete?: (vuln: VulnerabilityRecord) => void;
  onAddAttachments?: (vulnId: string, attachments: VulnAttachment[]) => void;
  onRemoveAttachment?: (vulnId: string, attachmentId: string) => void;
  onNotify: (tone: 'success' | 'error' | 'info' | 'warning', title: string, description?: string) => void;
  /** 可选顶部返回或上下文导航条（如从高危端口详情钻取到关联漏洞时展示返回入口） */
  topBanner?: React.ReactNode;
  /** 可选补充上下文区块（如弱口令账号/口令明文、复测结论或关联端口跳转） */
  extraSection?: React.ReactNode;
  /** 可选自定义底部操作栏；提供时替换漏洞列表默认底部操作栏 */
  customFooter?: React.ReactNode;
  /** 可选无规则原因说明（在未下发规则的关键漏洞防护规则卡片中展示具体原因） */
  noRuleReason?: { tag: string; detail: string };
  /** 可选打开漏洞字段管理弹窗入口 */
  onOpenFieldManager?: () => void;
}

export function VulnDetailDrawer({
  vuln,
  intelList,
  onClose,
  onChangeStatus,
  onInvestigate,
  onDelete,
  onAddAttachments,
  onRemoveAttachment,
  onNotify,
  topBanner,
  extraSection,
  customFooter,
  noRuleReason,
  onOpenFieldManager,
}: VulnDetailDrawerProps) {
  const prefersReducedMotion = useReducedMotion();
  const riskCtx = useOptionalRiskDiscovery();
  const customVulnFields = riskCtx?.customVulnFields ?? [];
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [previewAttachment, setPreviewAttachment] = useState<VulnAttachment | null>(null);
  const [editingCustomFields, setEditingCustomFields] = useState(false);
  const [customDraft, setCustomDraft] = useState<Record<string, string>>({});
  const [customSaveError, setCustomSaveError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setEditingCustomFields(false);
    setCustomSaveError(null);
  }, [vuln?.id]);

  const startEditCustomFields = () => {
    if (!vuln) return;
    const nextDraft: Record<string, string> = {};
    customVulnFields.forEach((field) => {
      nextDraft[field.id] = vuln.customFields?.[field.id] ?? '';
    });
    setCustomDraft(nextDraft);
    setCustomSaveError(null);
    setEditingCustomFields(true);
  };

  const handleSaveCustomFields = () => {
    if (!vuln || !riskCtx) return;
    for (const field of customVulnFields) {
      if (field.required && !String(customDraft[field.id] ?? '').trim()) {
        setCustomSaveError(`请填写必填字段「${field.label}」`);
        return;
      }
    }
    riskCtx.updateVulnCustomFields(vuln.id, customDraft);
    setEditingCustomFields(false);
    setCustomSaveError(null);
    onNotify('success', '已保存自定义字段', '漏洞自定义扩展信息已更新。');
  };

  useEffect(() => {
    if (!vuln) return;
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('aegis:drawer-opening'));
    }
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (previewAttachment) {
        setPreviewAttachment(null);
        return;
      }
      const openDialogs = document.querySelectorAll('[role="dialog"]');
      if (openDialogs.length > 1) return;
      onClose();
    };
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('keydown', handleEsc);
    };
  }, [vuln, onClose, previewAttachment]);

  const matchedIntel = useMemo(() => {
    if (!vuln) return null;
    const targetCve = vuln.cveId.trim().toUpperCase();
    return (
      intelList.find(
        (item) =>
          (vuln.sourceIntelId && item.id === vuln.sourceIntelId) ||
          item.cveId.toUpperCase() === targetCve
      ) ?? null
    );
  }, [vuln, intelList]);

  const handleCopy = (key: string, text: string, toastTitle?: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
    setCopiedKey(key);
    if (toastTitle) onNotify('success', toastTitle);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1500);
  };

  const handleUploadAttachments = async (files: FileList | null) => {
    if (!vuln || !files || files.length === 0 || !onAddAttachments) return;
    const { accepted, rejectedNames } = await readVulnAttachmentFiles(files);
    if (accepted.length > 0) {
      onAddAttachments(vuln.id, accepted);
      onNotify(
        'success',
        `已上传 ${accepted.length} 个附件`,
        accepted.map((a) => a.name).join('、')
      );
    }
    if (rejectedNames.length > 0) {
      onNotify(
        'warning',
        '部分文件格式不支持',
        `仅支持 Word(.doc/.docx)、PDF、PNG、JPG，已忽略：${rejectedNames.join('、')}`
      );
    }
  };

  const handleDownloadAttachment = (att: VulnAttachment) => {
    if (!att.dataUrl) {
      onNotify('info', '演示附件暂不支持下载', att.name);
      return;
    }
    const link = document.createElement('a');
    link.href = att.dataUrl;
    link.download = att.name;
    link.click();
  };

  const drawerContent = (
    <AnimatePresence>
      {vuln && (
        <div
          className="fixed inset-0 z-[800] flex justify-end p-2.5 sm:p-3"
          role="dialog"
          aria-modal="true"
          aria-label={`漏洞详情 - ${vuln.title}`}
        >
          {/* 背景遮罩（对齐 AegisDrawer 浮层规范） */}
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={onClose}
            aria-hidden="true"
            className="fixed inset-0 bg-slate-950/40 dark:bg-[#060911]/74 backdrop-blur-[3px]"
          />

          {/* 漏洞详情右侧悬浮玻璃抽屉（比例紧凑、信息满排、无大面积留白） */}
          {(() => {
            const level = toVulnLevel(vuln);
            const isKeyVuln = level === 'key-vuln';
            const normalizedStatus = normalizeVulnStatus(vuln.status);
            const protocolLabel = inferProtocolFromPort(vuln.ports, vuln.protocol);
            const vulnTypeLabel = inferVulnType(vuln);
            const sourceLabel = inferSourceLabel(vuln);
            const cnvdId = vuln.cnvdId || '-';
            const cnnvdId = vuln.cnnvdId || '-';
            const hasRule = Boolean(vuln.deployedRuleAction);
            const ruleMeta = vuln.deployedRuleAction
              ? DEPLOYED_RULE_ACTION_META[vuln.deployedRuleAction]
              : null;
            const ruleId =
              vuln.ruleId ||
              (hasRule ? `KV-SIG-${vuln.cveId.replace(/[^0-9A-Za-z]/g, '').slice(-8)}` : '-');
            const ruleName =
              vuln.ruleName ||
              matchedIntel?.detectionRule ||
              (hasRule ? `${vuln.cveId} 漏洞利用特征检测规则` : '未关联关键漏洞检测规则');
            const ruleEngine = vuln.ruleEngine || 'Aegis 流量深度检测 / 虚拟补丁引擎';
            const exploitInWild = vuln.exploitInWild ?? (isKeyVuln ? true : false);
            const hasPublicPoc =
              vuln.hasPublicPoc ??
              (matchedIntel ? matchedIntel.hasPoc : isKeyVuln || level === 'urgent');
            const mitigationText =
              vuln.mitigation ||
              (matchedIntel?.remediation ??
                `建议优先升级 ${vuln.affectedPackage} 至 ${vuln.fixedVersion}；若短期无法变更，请在边界或主机侧收敛 ${vuln.assetIp}:${vuln.ports[0] ?? '-'} 的非必要访问来源。`);
            const attachments = vuln.attachments ?? [];

            const specRows: {
              label: string;
              value: string;
              mono?: boolean;
              accent?: 'emerald';
            }[] = [
              { label: '漏洞编号', value: vuln.cveId || '-', mono: true },
              { label: '漏洞来源', value: sourceLabel },
              { label: 'CNVD 编号', value: cnvdId, mono: true },
              { label: 'CNNVD 编号', value: cnnvdId, mono: true },
              {
                label: 'CWE 分类',
                value: vuln.cwe && vuln.cwe !== 'CWE-000' ? vuln.cwe : '-',
                mono: true,
              },
              { label: '暴露面', value: vuln.exposure || '-' },
              { label: '受影响组件', value: vuln.affectedPackage || '待确认', mono: true },
              {
                label: '建议修复版本',
                value: vuln.fixedVersion || '待确认',
                mono: true,
                accent: 'emerald',
              },
              { label: '发现时间', value: vuln.discoveredAt || '-', mono: true },
              {
                label: '修复时间',
                value: vuln.fixedAt || (normalizedStatus === 'fixed' ? '已修复' : '-'),
                mono: true,
              },
            ];

            return (
              <motion.aside
                initial={prefersReducedMotion ? false : { x: 36, opacity: 0 }}
                animate={{ x: 0, opacity: 1 }}
                exit={prefersReducedMotion ? undefined : { x: 36, opacity: 0 }}
                transition={{ duration: 0.22, ease: [0.16, 1, 0.3, 1] }}
                className="relative z-10 w-full max-w-[780px] xl:max-w-[820px] h-full flex flex-col rounded-[22px] overflow-hidden bg-white/95 dark:bg-[#111827]/96 backdrop-blur-2xl border border-white/90 dark:border-white/12 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),-20px_0_56px_-12px_rgba(15,23,42,0.22)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),-24px_0_64px_-10px_rgba(0,0,0,0.88)]"
              >
                {/* 1. 顶部标题区（与 AegisDrawer 风格一致，信息紧凑高信噪比） */}
                <header className="shrink-0 px-6 py-4 border-b border-slate-200/80 dark:border-white/[0.08] bg-gradient-to-b from-violet-500/[0.06] to-transparent dark:from-violet-500/[0.10] flex items-start justify-between gap-4">
                  <div className="min-w-0 flex-1 space-y-2">
                    <h2
                      title={vuln.title}
                      className="text-[16px] font-bold tracking-tight text-slate-950 dark:text-white font-display leading-snug"
                    >
                      {vuln.title}
                    </h2>
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 text-xs text-slate-500 dark:text-slate-400">
                      <button
                        type="button"
                        onClick={() => handleCopy('header-cve', vuln.cveId, '已复制漏洞编号')}
                        title="复制漏洞编号"
                        className="inline-flex items-center gap-1 font-mono font-semibold tabular-nums text-slate-800 hover:text-violet-600 dark:text-slate-100 dark:hover:text-violet-300 transition-colors cursor-pointer"
                      >
                        <span>{vuln.cveId}</span>
                        {copiedKey === 'header-cve' ? (
                          <Check className="w-3 h-3 text-emerald-500" />
                        ) : (
                          <Copy className="w-3 h-3 opacity-50" />
                        )}
                      </button>
                      <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                        ·
                      </span>
                      <VulnLevelBadge level={level} />
                      <VulnStatusBadge status={vuln.status} />
                      {exploitInWild && (
                        <>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                            ·
                          </span>
                          <span className="font-semibold text-rose-600 dark:text-rose-400">
                            在野利用
                          </span>
                        </>
                      )}
                      {hasPublicPoc && (
                        <>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                            ·
                          </span>
                          <span className="font-medium text-amber-600 dark:text-amber-400">
                            存在公开 EXP / PoC
                          </span>
                        </>
                      )}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={onClose}
                    aria-label="关闭漏洞详情"
                    className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100/90 dark:hover:text-white dark:hover:bg-white/10 transition-colors shrink-0 cursor-pointer"
                  >
                    <X className="w-4 h-4" />
                  </button>
                </header>

                {topBanner && (
                  <div className="shrink-0 px-6 py-2.5 border-b border-slate-200/75 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025]">
                    {topBanner}
                  </div>
                )}

                {/* 2. 主体滚动区：高密度单层排布，无嵌套卡片堆叠与冗余留白 */}
                <div className="flex-1 min-h-0 overflow-y-auto aegis-scroll px-6 py-5 space-y-5 text-[13px]">
                  {/* 核心研判 4 联概览条 */}
                  <section className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025] grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/80 dark:divide-white/[0.07]">
                    <div className="px-3.5 py-2.5 min-w-0">
                      <div className="text-[11px] text-slate-400 dark:text-slate-500">
                        受影响资产
                      </div>
                      <button
                        type="button"
                        onClick={() => handleCopy('rail-ip', vuln.assetIp, '已复制资产 IP')}
                        className="mt-1 inline-flex items-center gap-1 font-mono text-[13px] font-semibold tabular-nums text-slate-900 hover:text-violet-600 dark:text-white dark:hover:text-violet-300 transition-colors cursor-pointer max-w-full"
                      >
                        <span className="truncate">{vuln.assetIp}</span>
                        {copiedKey === 'rail-ip' ? (
                          <Check className="w-3 h-3 text-emerald-500 shrink-0" />
                        ) : (
                          <Copy className="w-3 h-3 opacity-45 shrink-0" />
                        )}
                      </button>
                      <div
                        title={vuln.assetName || '-'}
                        className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate"
                      >
                        {vuln.assetName || '-'}
                      </div>
                    </div>

                    <div className="px-3.5 py-2.5 min-w-0">
                      <div className="text-[11px] text-slate-400 dark:text-slate-500">
                        端口 / 协议
                      </div>
                      <div
                        title={vuln.ports.join(', ')}
                        className="mt-1 font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white truncate"
                      >
                        {vuln.ports.length > 0 ? vuln.ports.join(', ') : '-'}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {protocolLabel}
                      </div>
                    </div>

                    <div className="px-3.5 py-2.5 min-w-0">
                      <div className="text-[11px] text-slate-400 dark:text-slate-500">
                        CVSS 评分
                      </div>
                      <div className="mt-1 flex items-center gap-2">
                        <span className="font-mono text-[14px] font-bold tabular-nums text-slate-900 dark:text-white leading-none">
                          {vuln.cvss > 0 ? vuln.cvss.toFixed(1) : '-'}
                        </span>
                        {vuln.cvss > 0 && (
                          <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                            / 10
                          </span>
                        )}
                      </div>
                      {vuln.cvss > 0 ? (
                        <div className="mt-1.5 w-full h-1.5 rounded-full bg-slate-200/80 dark:bg-white/[0.08] overflow-hidden">
                          <div
                            className={`h-full rounded-full ${
                              vuln.cvss >= 9
                                ? 'bg-rose-500'
                                : vuln.cvss >= 7
                                  ? 'bg-amber-500'
                                  : 'bg-sky-500'
                            }`}
                            style={{ width: `${Math.min(100, vuln.cvss * 10)}%` }}
                          />
                        </div>
                      ) : (
                        <div className="mt-0.5 text-[11px] text-slate-400">暂无评分</div>
                      )}
                    </div>

                    <div className="px-3.5 py-2.5 min-w-0">
                      <div className="text-[11px] text-slate-400 dark:text-slate-500">
                        漏洞类型
                      </div>
                      <div
                        title={vulnTypeLabel}
                        className="mt-1 text-[13px] font-semibold text-slate-900 dark:text-white truncate"
                      >
                        {vulnTypeLabel}
                      </div>
                      <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {vuln.exposure || '-'}
                      </div>
                    </div>
                  </section>

                  {/* 关键漏洞规则防护状态（仅关键漏洞展示） */}
                  {isKeyVuln && (
                    <section
                      className={`rounded-xl border px-4 py-3.5 ${
                        hasRule
                          ? 'bg-violet-50/45 dark:bg-violet-500/[0.07] border-violet-200/80 dark:border-violet-400/25'
                          : 'bg-rose-50/55 dark:bg-rose-500/[0.07] border-rose-200/85 dark:border-rose-500/30'
                      }`}
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="flex items-start gap-2.5 min-w-0 flex-1">
                          <div
                            className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 mt-0.5 ${
                              hasRule
                                ? vuln.deployedRuleAction === 'BLOCK'
                                  ? 'bg-rose-500/12 text-rose-600 dark:text-rose-300'
                                  : vuln.deployedRuleAction === 'ALERT'
                                    ? 'bg-amber-500/12 text-amber-600 dark:text-amber-300'
                                    : 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-300'
                                : 'bg-rose-500/12 text-rose-600 dark:text-rose-300'
                            }`}
                          >
                            {hasRule ? (
                              vuln.deployedRuleAction === 'BLOCK' ? (
                                <ShieldBan className="w-4 h-4" />
                              ) : vuln.deployedRuleAction === 'ALERT' ? (
                                <BellRing className="w-4 h-4" />
                              ) : (
                                <ShieldCheck className="w-4 h-4" />
                              )
                            ) : (
                              <ShieldOff className="w-4 h-4" />
                            )}
                          </div>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2 text-[13px]">
                              <h3 className="font-semibold text-slate-900 dark:text-white font-display">
                                关键漏洞防护规则
                              </h3>
                              <span
                                className={`text-xs font-medium ${
                                  hasRule
                                    ? 'text-emerald-700 dark:text-emerald-300'
                                    : 'text-rose-600 dark:text-rose-300'
                                }`}
                              >
                                ·{' '}
                                {hasRule
                                  ? '已有关键漏洞规则'
                                  : noRuleReason
                                  ? `暂无规则（${noRuleReason.tag}）`
                                  : '暂无关键漏洞规则'}
                              </span>
                            </div>
                            <p className="mt-1 text-[12px] leading-relaxed text-slate-600 dark:text-slate-300">
                              {ruleMeta
                                ? ruleMeta.desc
                                : noRuleReason
                                ? noRuleReason.detail
                                : '当前关键漏洞尚未匹配或下发检测/阻断规则，建议尽快配置告警或阻断规则进行虚拟补丁防护，并安排补丁修复。'}
                            </p>
                          </div>
                        </div>

                        <div className="flex items-center gap-1.5 shrink-0">
                          <span className="text-[11px] text-slate-400 dark:text-slate-500">
                            规则类型
                          </span>
                          <DeployedRuleActionBadge action={vuln.deployedRuleAction} />
                        </div>
                      </div>

                      {hasRule && (
                        <div className="mt-3 pt-3 border-t border-slate-200/70 dark:border-white/[0.08] grid grid-cols-1 sm:grid-cols-3 gap-x-5 gap-y-2 text-xs">
                          <div className="min-w-0">
                            <span className="text-[11px] text-slate-400 dark:text-slate-500 block">
                              规则名称
                            </span>
                            <span
                              title={ruleName}
                              className="mt-0.5 font-medium text-slate-800 dark:text-slate-100 block truncate"
                            >
                              {ruleName}
                            </span>
                          </div>
                          <div className="min-w-0">
                            <span className="text-[11px] text-slate-400 dark:text-slate-500 block">
                              规则编号
                            </span>
                            <span className="mt-0.5 font-mono font-medium text-slate-800 dark:text-slate-100 tabular-nums block truncate">
                              {ruleId}
                            </span>
                          </div>
                          <div className="min-w-0">
                            <span className="text-[11px] text-slate-400 dark:text-slate-500 block">
                              防护引擎
                            </span>
                            <span
                              title={ruleEngine}
                              className="mt-0.5 font-medium text-slate-800 dark:text-slate-100 block truncate"
                            >
                              {ruleEngine}
                            </span>
                          </div>
                        </div>
                      )}
                    </section>
                  )}

                  {extraSection}

                  {/* 漏洞描述 */}
                  <section className="space-y-2">
                    <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                      漏洞描述
                    </h3>
                    <p className="text-[13px] leading-[1.7] text-slate-700 dark:text-slate-300">
                      {vuln.summary}
                    </p>
                  </section>

                  {/* 缓解方式与修复方案 */}
                  <section className="pt-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-3">
                    <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                      缓解方式与修复方案
                    </h3>
                    <div className="rounded-xl bg-emerald-50/55 dark:bg-emerald-500/[0.06] border border-emerald-200/75 dark:border-emerald-500/20 px-4 py-3">
                      <p className="text-[13px] leading-relaxed text-slate-700 dark:text-slate-200">
                        {mitigationText}
                      </p>
                    </div>

                    {vuln.remediationCmd && (
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="text-[12px] font-medium text-slate-500 dark:text-slate-400">
                            排查 / 修复命令
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              handleCopy('remediation-cmd', vuln.remediationCmd, '已复制修复命令')
                            }
                            className="inline-flex items-center gap-1 text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                          >
                            {copiedKey === 'remediation-cmd' ? (
                              <>
                                <Check className="w-3.5 h-3.5 text-emerald-500" />
                                <span>已复制</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3.5 h-3.5" />
                                <span>复制指令</span>
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#0B0F1A] px-3.5 py-2.5 text-[12px] font-mono text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-all leading-relaxed">
                          {vuln.remediationCmd}
                        </pre>
                      </div>
                    )}
                  </section>

                  {/* 漏洞情报与台账属性（双列紧凑网格，消除长条留白） */}
                  <section className="pt-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-2.5">
                    <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                      情报与台账信息
                    </h3>
                    <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-8">
                      {specRows.map((row) => (
                        <div
                          key={row.label}
                          className="py-2 border-b border-slate-100 dark:border-white/[0.05] flex items-center justify-between gap-3 min-w-0"
                        >
                          <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                            {row.label}
                          </dt>
                          <dd
                            title={row.value}
                            className={`text-[12.5px] text-right truncate ${
                              row.mono ? 'font-mono tabular-nums' : ''
                            } ${
                              row.accent === 'emerald'
                                ? 'font-medium text-emerald-700 dark:text-emerald-300'
                                : 'text-slate-800 dark:text-slate-100'
                            }`}
                          >
                            {row.value}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </section>

                  {/* 自定义字段（与漏洞字段管理实时联动，支持原位查看与编辑） */}
                  <section className="pt-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-baseline gap-2">
                        <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                          自定义字段
                        </h3>
                        <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                          {customVulnFields.length}
                        </span>
                      </div>
                      <div className="flex items-center gap-3">
                        {riskCtx && customVulnFields.length > 0 && !editingCustomFields && (
                          <button
                            type="button"
                            onClick={startEditCustomFields}
                            className="inline-flex items-center gap-1 text-[11.5px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                          >
                            <Pencil className="w-3 h-3" />
                            <span>编辑</span>
                          </button>
                        )}
                        {onOpenFieldManager && (
                          <button
                            type="button"
                            onClick={onOpenFieldManager}
                            className="inline-flex items-center gap-1 text-[11.5px] font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:underline cursor-pointer"
                          >
                            <SlidersHorizontal className="w-3 h-3" />
                            <span>字段管理</span>
                          </button>
                        )}
                      </div>
                    </div>

                    {customVulnFields.length === 0 ? (
                      <div className="rounded-xl border border-dashed border-slate-200/90 dark:border-white/[0.1] bg-slate-50/45 dark:bg-white/[0.02] px-4 py-3 flex items-center justify-between text-xs text-slate-400 dark:text-slate-500">
                        <span>暂无自定义字段</span>
                        {onOpenFieldManager && (
                          <button
                            type="button"
                            onClick={onOpenFieldManager}
                            className="text-violet-600 dark:text-violet-300 font-medium hover:underline cursor-pointer"
                          >
                            立即配置
                          </button>
                        )}
                      </div>
                    ) : editingCustomFields ? (
                      <div className="rounded-xl border border-violet-200/80 dark:border-violet-500/25 bg-violet-50/25 dark:bg-violet-500/[0.04] p-4 space-y-3.5">
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 items-start">
                          {customVulnFields.map((field) => {
                            const val = customDraft[field.id] ?? '';
                            const isWide =
                              field.fieldType === 'textarea' || field.fieldType === 'tags';
                            return (
                              <div
                                key={field.id}
                                className={`flex flex-col gap-1.5 ${isWide ? 'sm:col-span-2' : ''}`}
                              >
                                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                                  {field.label}
                                  {field.required && <span className="text-rose-500 ml-0.5">*</span>}
                                </span>
                                <VulnCustomFieldInput
                                  field={field}
                                  value={val}
                                  onChange={(nextVal) => {
                                    setCustomDraft((prev) => ({ ...prev, [field.id]: nextVal }));
                                    setCustomSaveError(null);
                                  }}
                                />
                              </div>
                            );
                          })}
                        </div>
                        {customSaveError && (
                          <p className="text-xs text-rose-600 dark:text-rose-400">
                            {customSaveError}
                          </p>
                        )}
                        <div className="pt-2 border-t border-slate-200/75 dark:border-white/[0.08] flex items-center justify-end gap-2">
                          <AegisButton
                            type="button"
                            variant="default"
                            size="table"
                            onClick={() => {
                              setEditingCustomFields(false);
                              setCustomSaveError(null);
                            }}
                          >
                            取消
                          </AegisButton>
                          <AegisButton
                            type="button"
                            variant="primary"
                            size="table"
                            leftIcon={<Check className="w-3.5 h-3.5" />}
                            onClick={handleSaveCustomFields}
                          >
                            保存修改
                          </AegisButton>
                        </div>
                      </div>
                    ) : (
                      <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-3">
                        {customVulnFields.map((field) => {
                          const rawVal = vuln.customFields?.[field.id] ?? '';
                          const hasValue = Boolean(rawVal.trim());
                          const isWide =
                            field.fieldType === 'textarea' || field.fieldType === 'tags';

                          if (field.fieldType === 'tags') {
                            const tags = parseTagFieldValue(rawVal);
                            return (
                              <div
                                key={field.id}
                                className="sm:col-span-2 pb-2.5 border-b border-slate-100 dark:border-white/[0.05] flex flex-col gap-1.5 min-w-0"
                              >
                                <dt className="text-[11.5px] text-slate-500 dark:text-slate-400">
                                  {field.label}
                                  {field.required && <span className="text-rose-500 ml-0.5">*</span>}
                                </dt>
                                <dd>
                                  {tags.length > 0 ? (
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      {tags.map((tag) => (
                                        <span
                                          key={tag}
                                          className="inline-flex items-center px-2 py-0.5 rounded-md text-[11.5px] font-medium bg-violet-50 text-violet-700 border border-violet-200/80 dark:bg-violet-500/15 dark:text-violet-300 dark:border-violet-400/25"
                                        >
                                          {tag}
                                        </span>
                                      ))}
                                    </div>
                                  ) : (
                                    <span className="text-[12.5px] text-slate-300 dark:text-slate-600">
                                      -
                                    </span>
                                  )}
                                </dd>
                              </div>
                            );
                          }

                          if (field.fieldType === 'textarea') {
                            return (
                              <div
                                key={field.id}
                                className="sm:col-span-2 pb-2.5 border-b border-slate-100 dark:border-white/[0.05] flex flex-col gap-1 min-w-0"
                              >
                                <dt className="text-[11.5px] text-slate-500 dark:text-slate-400">
                                  {field.label}
                                  {field.required && <span className="text-rose-500 ml-0.5">*</span>}
                                </dt>
                                <dd
                                  className={`text-[12.5px] whitespace-pre-wrap leading-relaxed break-words ${
                                    hasValue
                                      ? 'text-slate-800 dark:text-slate-100'
                                      : 'text-slate-300 dark:text-slate-600'
                                  }`}
                                >
                                  {hasValue ? rawVal : '-'}
                                </dd>
                              </div>
                            );
                          }

                          return (
                            <div
                              key={field.id}
                              className={`pb-2 border-b border-slate-100 dark:border-white/[0.05] flex items-center justify-between gap-3 min-w-0 ${
                                isWide ? 'sm:col-span-2' : ''
                              }`}
                            >
                              <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                                {field.label}
                                {field.required && <span className="text-rose-500 ml-0.5">*</span>}
                              </dt>
                              <dd
                                title={hasValue ? rawVal : '-'}
                                className={`text-[12.5px] text-right truncate ${
                                  hasValue
                                    ? 'font-medium text-slate-800 dark:text-slate-100'
                                    : 'text-slate-300 dark:text-slate-600'
                                } ${
                                  field.fieldType === 'number' || field.fieldType === 'date'
                                    ? 'font-mono tabular-nums'
                                    : ''
                                }`}
                              >
                                {hasValue ? rawVal : '-'}
                              </dd>
                            </div>
                          );
                        })}
                      </dl>
                    )}
                  </section>

                  {/* 附件材料 */}
                  <section className="pt-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                          附件材料
                        </h3>
                        <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                          {attachments.length}
                        </span>
                      </div>
                      {onAddAttachments && (
                        <div>
                          <AegisButton
                            variant="default"
                            size="table"
                            leftIcon={<Upload className="w-3.5 h-3.5" />}
                            onClick={() => fileInputRef.current?.click()}
                          >
                            上传附件
                          </AegisButton>
                          <input
                            ref={fileInputRef}
                            type="file"
                            multiple
                            accept={ALLOWED_ATTACHMENT_ACCEPT}
                            className="hidden"
                            onChange={(e) => {
                              void handleUploadAttachments(e.target.files);
                              e.target.value = '';
                            }}
                          />
                        </div>
                      )}
                    </div>

                    {attachments.length === 0 ? (
                      onAddAttachments ? (
                        <button
                          type="button"
                          onClick={() => fileInputRef.current?.click()}
                          className="w-full rounded-xl border border-dashed border-slate-200/95 hover:border-violet-300 dark:border-white/[0.12] dark:hover:border-violet-400/40 bg-slate-50/50 hover:bg-violet-50/40 dark:bg-white/[0.02] dark:hover:bg-violet-500/[0.06] px-3.5 py-3 flex items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400 transition-colors cursor-pointer"
                        >
                          <span className="flex items-center gap-2 min-w-0">
                            <Paperclip className="w-3.5 h-3.5 shrink-0 opacity-65" />
                            <span className="truncate">
                              暂无附件，点击上传 Word（.doc/.docx）、PDF、PNG、JPG 材料
                            </span>
                          </span>
                          <span className="text-violet-600 dark:text-violet-300 font-medium shrink-0">
                            选择文件
                          </span>
                        </button>
                      ) : (
                        <div className="w-full rounded-xl border border-dashed border-slate-200/80 dark:border-white/[0.10] bg-slate-50/40 dark:bg-white/[0.015] px-3.5 py-3 flex items-center gap-2 text-xs text-slate-400 dark:text-slate-500">
                          <Paperclip className="w-3.5 h-3.5 shrink-0 opacity-65" />
                          <span>暂无附件材料</span>
                        </div>
                      )
                    ) : (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                        {attachments.map((att) => {
                          const isImage = ['png', 'jpg', 'jpeg'].includes(att.ext.toLowerCase());
                          return (
                            <div
                              key={att.id}
                              className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.03] px-3 py-2 flex items-center justify-between gap-2.5"
                            >
                              <div className="flex items-center gap-2.5 min-w-0">
                                {isImage && att.dataUrl ? (
                                  <img
                                    src={att.dataUrl}
                                    alt={att.name}
                                    className="w-8 h-8 rounded-lg object-cover border border-slate-200 dark:border-white/10 shrink-0"
                                  />
                                ) : (
                                  <div className="w-8 h-8 rounded-lg bg-violet-500/10 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                                    {isImage ? (
                                      <FileImage className="w-4 h-4" />
                                    ) : (
                                      <FileText className="w-4 h-4" />
                                    )}
                                  </div>
                                )}
                                <div className="min-w-0">
                                  <p
                                    title={att.name}
                                    className="text-[12.5px] font-medium text-slate-800 dark:text-slate-100 truncate"
                                  >
                                    {att.name}
                                  </p>
                                  <p className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums truncate">
                                    {att.ext.toUpperCase()} · {formatFileSize(att.size)} ·{' '}
                                    {att.uploadedAt}
                                  </p>
                                </div>
                              </div>
                              <div className="flex items-center gap-0.5 shrink-0">
                                {isImage && att.dataUrl && (
                                  <button
                                    type="button"
                                    title="预览图片"
                                    onClick={() => setPreviewAttachment(att)}
                                    className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-500 hover:text-violet-600 hover:bg-violet-50 dark:text-slate-400 dark:hover:text-violet-300 dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                                  >
                                    <Eye className="w-3.5 h-3.5" />
                                  </button>
                                )}
                                <button
                                  type="button"
                                  title="下载附件"
                                  onClick={() => handleDownloadAttachment(att)}
                                  className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-500 hover:text-slate-800 hover:bg-slate-200/70 dark:text-slate-400 dark:hover:text-white dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                                >
                                  <Download className="w-3.5 h-3.5" />
                                </button>
                                {onRemoveAttachment && (
                                  <button
                                    type="button"
                                    title="删除附件"
                                    onClick={() => onRemoveAttachment(vuln.id, att.id)}
                                    className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:text-rose-300 dark:hover:bg-rose-500/15 transition-colors cursor-pointer"
                                  >
                                    <Trash2 className="w-3.5 h-3.5" />
                                  </button>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>

                  {/* 处置流转记录 */}
                  {vuln.timeline.length > 0 && (
                    <section className="pt-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-2.5">
                      <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white font-display">
                        处置记录
                      </h3>
                      <div className="divide-y divide-slate-100 dark:divide-white/[0.06]">
                        {vuln.timeline.slice(0, 8).map((event) => (
                          <div key={event.id} className="py-2 first:pt-0 last:pb-0">
                            <div className="flex items-center justify-between gap-3">
                              <p className="text-[12.5px] font-medium text-slate-900 dark:text-slate-100">
                                {event.action}
                              </p>
                              <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500 whitespace-nowrap">
                                {event.timestamp}
                              </span>
                            </div>
                            <p className="mt-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                              {event.actor} · {event.role}
                              {event.detail ? ` — ${event.detail}` : ''}
                            </p>
                          </div>
                        ))}
                      </div>
                    </section>
                  )}
                </div>

                {/* 3. 底部固定操作栏：支持调用方按业务场景自定义，默认展示漏洞列表操作栏 */}
                {customFooter !== undefined ? (
                  <footer className="shrink-0 px-6 py-3.5 bg-slate-50/80 dark:bg-white/[0.025] border-t border-slate-200/80 dark:border-white/[0.08]">
                    {customFooter}
                  </footer>
                ) : (
                  <footer className="shrink-0 px-6 py-3.5 bg-slate-50/80 dark:bg-white/[0.025] border-t border-slate-200/80 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
                    {onChangeStatus && (
                      <div className="flex items-center gap-2">
                        <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          漏洞状态
                        </span>
                        <div className="inline-flex items-center rounded-lg p-0.5 bg-slate-200/65 dark:bg-white/[0.06] border border-slate-200/80 dark:border-white/[0.08]">
                          {VULN_STATUS_OPTIONS.map((opt) => {
                            const active = normalizedStatus === opt.value;
                            return (
                              <button
                                key={opt.value}
                                type="button"
                                onClick={() => onChangeStatus(vuln.id, opt.value)}
                                className={`px-2.5 py-1 rounded-md text-[11.5px] font-medium whitespace-nowrap transition-colors cursor-pointer ${
                                  active
                                    ? opt.value === 'fixed'
                                      ? 'bg-emerald-600 text-white shadow-xs'
                                      : opt.value === 'ignored'
                                        ? 'bg-slate-600 text-white shadow-xs'
                                        : 'bg-rose-600 text-white shadow-xs'
                                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
                                }`}
                              >
                                {opt.label}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    <div className="flex items-center gap-2 ml-auto shrink-0">
                      {onDelete && (
                        <AegisButton
                          variant="danger"
                          size="table"
                          leftIcon={<Trash2 className="w-3.5 h-3.5" />}
                          onClick={() => onDelete(vuln)}
                        >
                          删除
                        </AegisButton>
                      )}
                      {onInvestigate && (
                        <AegisButton
                          variant="primary"
                          size="table"
                          leftIcon={<ScanSearch className="w-3.5 h-3.5" />}
                          onClick={() => onInvestigate(vuln)}
                        >
                          漏洞排查
                        </AegisButton>
                      )}
                    </div>
                  </footer>
                )}

                {/* 图片附件灯箱预览 */}
                {previewAttachment?.dataUrl && (
                  <div
                    className="fixed inset-0 z-[900] bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-6"
                    onClick={() => setPreviewAttachment(null)}
                  >
                    <div
                      className="relative max-w-[88vw] max-h-[85vh] rounded-2xl overflow-hidden bg-white dark:bg-[#141624] border border-white/15 shadow-2xl p-3 flex flex-col gap-2"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="flex items-center justify-between gap-4 px-1">
                        <span className="text-xs font-medium text-slate-800 dark:text-slate-100 truncate">
                          {previewAttachment.name}
                        </span>
                        <button
                          type="button"
                          onClick={() => setPreviewAttachment(null)}
                          className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-500 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-white/10 cursor-pointer"
                        >
                          <X className="w-4 h-4" />
                        </button>
                      </div>
                      <img
                        src={previewAttachment.dataUrl}
                        alt={previewAttachment.name}
                        className="max-w-full max-h-[75vh] object-contain rounded-xl"
                      />
                    </div>
                  </div>
                )}
              </motion.aside>
            );
          })()}
        </div>
      )}
    </AnimatePresence>
  );

  if (typeof document === 'undefined') return null;
  return createPortal(drawerContent, document.body);
}
