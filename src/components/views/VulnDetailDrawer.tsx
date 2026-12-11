import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  AlertTriangle,
  Ban,
  Bell,
  Check,
  CheckCircle2,
  CircleCheck,
  Copy,
  Download,
  Eye,
  FileImage,
  FileText,
  Flame,
  Minus,
  MinusCircle,
  Paperclip,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Tag,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { VulnLevel } from '../common/SecurityPrimitives';
import { AegisButton } from '../ui';
import { VulnIntelRecord } from '../../data/vulnIntel';
import {
  DeployedRuleAction,
  RiskStatus,
  VulnAttachment,
  VulnerabilityRecord,
} from '../../types/aegis';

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
    icon: Bell,
    shell:
      'bg-[#FFF7E6] text-[#D46B08] border-[#FFD591]/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-400/25',
  },
  BLOCK: {
    label: '阻断',
    desc: '已启用关键漏洞阻断规则（虚拟补丁），检测到攻击载荷时直接拦截连接，防止漏洞在修复前被利用。',
    icon: Ban,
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
  onChangeStatus: (id: string, nextStatus: VulnStatusValue) => void;
  onInvestigate: (vuln: VulnerabilityRecord) => void;
  onDelete: (vuln: VulnerabilityRecord) => void;
  onAddAttachments: (vulnId: string, attachments: VulnAttachment[]) => void;
  onRemoveAttachment: (vulnId: string, attachmentId: string) => void;
  onNotify: (tone: 'success' | 'error' | 'info' | 'warning', title: string, description?: string) => void;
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
}: VulnDetailDrawerProps) {
  const prefersReducedMotion = useReducedMotion();
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [previewAttachment, setPreviewAttachment] = useState<VulnAttachment | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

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
    if (!vuln || !files || files.length === 0) return;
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
          className="fixed inset-0 z-[800] p-2 sm:p-3 flex flex-col"
          role="dialog"
          aria-modal="true"
          aria-label={`漏洞详情 - ${vuln.title}`}
        >
          {/* 全屏背景遮罩（与资产详情保持一致） */}
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={onClose}
            aria-hidden="true"
            className="fixed inset-0 bg-slate-950/55 dark:bg-[#05070e]/82 backdrop-blur-[3px]"
          />

          {/* 全屏详情主体 */}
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

            const levelIconTone =
              level === 'key-vuln'
                ? 'bg-rose-500/10 dark:bg-rose-500/15 border-rose-500/25 text-rose-600 dark:text-rose-300'
                : level === 'urgent'
                  ? 'bg-orange-500/10 dark:bg-orange-500/15 border-orange-500/25 text-orange-600 dark:text-orange-300'
                  : level === 'high'
                    ? 'bg-amber-500/10 dark:bg-amber-500/15 border-amber-500/25 text-amber-600 dark:text-amber-300'
                    : 'bg-violet-500/10 dark:bg-violet-500/15 border-violet-500/20 text-violet-600 dark:text-violet-300';

            return (
              <motion.div
                initial={prefersReducedMotion ? false : { opacity: 0, y: 16, scale: 0.994 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={prefersReducedMotion ? undefined : { opacity: 0, y: 12, scale: 0.994 }}
                transition={{ type: 'spring', stiffness: 420, damping: 38 }}
                className="relative z-10 w-full h-full flex flex-col rounded-[16px] overflow-hidden bg-[#F8FAFC] dark:bg-[#0E1019] border border-slate-200/90 dark:border-white/[0.1] shadow-[0_28px_80px_-20px_rgba(15,23,42,0.38)] dark:shadow-[0_32px_90px_-16px_rgba(0,0,0,0.9)]"
              >
                {/* 1. 顶部栏（对齐 AssetDetailDrawer） */}
                <header className="shrink-0 px-5 sm:px-6 py-3 border-b border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141624] flex flex-wrap items-center justify-between gap-4">
                  <div className="min-w-0 flex items-center gap-3 flex-1">
                    <div
                      className={`w-9 h-9 rounded-xl border flex items-center justify-center shrink-0 ${levelIconTone}`}
                    >
                      {isKeyVuln ? (
                        <Flame className="w-4 h-4" />
                      ) : (
                        <ShieldAlert className="w-4 h-4" />
                      )}
                    </div>
                    <div className="min-w-0 flex flex-wrap items-center gap-2">
                      <h2
                        title={vuln.title}
                        className="text-[16px] font-bold tracking-tight text-slate-950 dark:text-white font-display truncate max-w-[46vw]"
                      >
                        {vuln.title}
                      </h2>
                      <button
                        type="button"
                        onClick={() => handleCopy('header-cve', vuln.cveId, '已复制漏洞编号')}
                        title="复制漏洞编号"
                        className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md font-mono text-xs font-semibold tabular-nums bg-slate-100 hover:bg-violet-50 text-slate-800 hover:text-violet-700 dark:bg-white/[0.07] dark:hover:bg-violet-500/20 dark:text-slate-100 dark:hover:text-violet-200 transition-colors"
                      >
                        <span>{vuln.cveId}</span>
                        {copiedKey === 'header-cve' ? (
                          <Check className="w-3 h-3 text-emerald-500" />
                        ) : (
                          <Copy className="w-3 h-3 opacity-55" />
                        )}
                      </button>
                      <VulnLevelBadge level={level} />
                      <VulnStatusBadge status={vuln.status} />
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                    {/* 快速切换漏洞状态 */}
                    <div className="hidden md:flex items-center gap-1 pr-3 mr-0.5 border-r border-slate-200 dark:border-white/[0.08]">
                      <span className="text-[11px] text-slate-400 dark:text-slate-500 mr-1">
                        漏洞状态
                      </span>
                      <div className="inline-flex items-center rounded-lg p-0.5 bg-slate-100 dark:bg-white/[0.06] border border-slate-200/70 dark:border-white/[0.08]">
                        {VULN_STATUS_OPTIONS.map((opt) => {
                          const active = normalizedStatus === opt.value;
                          return (
                            <button
                              key={opt.value}
                              type="button"
                              onClick={() => onChangeStatus(vuln.id, opt.value)}
                              className={`px-2.5 py-1 rounded-md text-[11.5px] font-medium transition-colors cursor-pointer ${
                                active
                                  ? opt.value === 'fixed'
                                    ? 'bg-emerald-600 text-white shadow-sm'
                                    : opt.value === 'ignored'
                                      ? 'bg-slate-600 text-white shadow-sm'
                                      : 'bg-rose-600 text-white shadow-sm'
                                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
                              }`}
                            >
                              {opt.label}
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <AegisButton
                      variant="primary"
                      size="table"
                      leftIcon={<ScanSearch className="w-3.5 h-3.5" />}
                      onClick={() => onInvestigate(vuln)}
                    >
                      漏洞排查
                    </AegisButton>
                    <AegisButton
                      variant="danger"
                      size="table"
                      leftIcon={<Trash2 className="w-3.5 h-3.5" />}
                      onClick={() => onDelete(vuln)}
                    >
                      删除
                    </AegisButton>
                    <button
                      type="button"
                      onClick={onClose}
                      aria-label="关闭"
                      className="ml-0.5 w-8 h-8 rounded-lg inline-flex items-center justify-center text-slate-400 hover:text-slate-700 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-white dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                </header>

                {/* 2. 主体两栏：左侧漏洞台账属性 | 右侧核心情报与规则治理工作区 */}
                <div className="flex-1 min-h-0 flex flex-col lg:flex-row overflow-hidden">
                  {/* 左侧基础信息栏 */}
                  <aside className="w-full lg:w-[300px] xl:w-[324px] shrink-0 max-h-[34vh] lg:max-h-none overflow-y-auto aegis-scroll border-b lg:border-b-0 lg:border-r border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#121420] divide-y divide-slate-200/75 dark:divide-white/[0.07]">
                    {/* 受影响资产 */}
                    <section className="px-5 py-4 space-y-2.5">
                      <h3 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                        影响资产
                      </h3>
                      <dl className="divide-y divide-slate-100 dark:divide-white/[0.05]">
                        <div className="py-2 flex items-center justify-between gap-3">
                          <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                            受影响资产
                          </dt>
                          <dd>
                            <button
                              type="button"
                              onClick={() => handleCopy('rail-ip', vuln.assetIp, '已复制资产 IP')}
                              className="inline-flex items-center gap-1 font-mono text-[12.5px] font-semibold tabular-nums text-slate-900 hover:text-violet-600 dark:text-slate-100 dark:hover:text-violet-300 transition-colors cursor-pointer"
                            >
                              <span>{vuln.assetIp}</span>
                              {copiedKey === 'rail-ip' ? (
                                <Check className="w-3 h-3 text-emerald-500" />
                              ) : (
                                <Copy className="w-3 h-3 opacity-45" />
                              )}
                            </button>
                          </dd>
                        </div>
                        {[
                          { label: '资产名称', value: vuln.assetName || '-', mono: false },
                          {
                            label: '受影响端口',
                            value: vuln.ports.length > 0 ? vuln.ports.join(', ') : '-',
                            mono: true,
                          },
                          { label: '协议', value: protocolLabel, mono: true },
                          { label: '暴露面', value: vuln.exposure || '-', mono: false },
                          { label: '业务单元', value: vuln.businessUnit || '-', mono: false },
                          { label: '责任人', value: vuln.owner || '-', mono: false },
                        ].map((row) => (
                          <div
                            key={row.label}
                            className="py-2 flex items-center justify-between gap-3"
                          >
                            <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                              {row.label}
                            </dt>
                            <dd
                              title={row.value}
                              className={`text-[12.5px] text-right truncate text-slate-800 dark:text-slate-100 ${
                                row.mono ? 'font-mono tabular-nums' : ''
                              }`}
                            >
                              {row.value}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    </section>

                    {/* 漏洞情报基础信息 */}
                    <section className="px-5 py-4 space-y-2.5">
                      <h3 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                        漏洞信息
                      </h3>
                      <dl className="divide-y divide-slate-100 dark:divide-white/[0.05]">
                        <div className="py-2 flex items-center justify-between gap-3">
                          <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                            漏洞等级
                          </dt>
                          <dd>
                            <VulnLevelBadge level={level} />
                          </dd>
                        </div>
                        <div className="py-2 flex items-center justify-between gap-3">
                          <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                            漏洞状态
                          </dt>
                          <dd>
                            <VulnStatusBadge status={vuln.status} />
                          </dd>
                        </div>
                        <div className="py-2 flex items-center justify-between gap-3">
                          <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                            CVSS 评分
                          </dt>
                          <dd className="flex items-center gap-2">
                            <span className="font-mono text-[12.5px] font-bold tabular-nums text-slate-900 dark:text-white">
                              {vuln.cvss > 0 ? vuln.cvss.toFixed(1) : '-'}
                            </span>
                            {vuln.cvss > 0 && (
                              <div className="w-14 h-1.5 rounded-full bg-slate-100 dark:bg-white/[0.08] overflow-hidden">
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
                            )}
                          </dd>
                        </div>
                        {[
                          { label: '漏洞类型', value: vulnTypeLabel, mono: false },
                          { label: '漏洞来源', value: sourceLabel, mono: false },
                          { label: '漏洞编号', value: vuln.cveId || '-', mono: true },
                          { label: 'CNVD 编号', value: cnvdId, mono: true },
                          { label: 'CNNVD 编号', value: cnnvdId, mono: true },
                          { label: '发现时间', value: vuln.discoveredAt || '-', mono: true },
                          {
                            label: '修复时间',
                            value: vuln.fixedAt || (normalizedStatus === 'fixed' ? '已修复' : '-'),
                            mono: true,
                          },
                        ].map((row) => (
                          <div
                            key={row.label}
                            className="py-2 flex items-center justify-between gap-3"
                          >
                            <dt className="text-xs text-slate-500 dark:text-slate-400 shrink-0">
                              {row.label}
                            </dt>
                            <dd
                              title={row.value}
                              className={`text-[12.5px] text-right truncate text-slate-800 dark:text-slate-100 ${
                                row.mono ? 'font-mono tabular-nums' : ''
                              }`}
                            >
                              {row.value}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    </section>

                    {/* 标签 */}
                    <section className="px-5 py-4 space-y-2.5">
                      <div className="flex items-center gap-1.5">
                        <Tag className="w-3.5 h-3.5 text-slate-400" />
                        <h3 className="text-xs font-semibold text-slate-900 dark:text-white font-display">
                          漏洞标签
                        </h3>
                      </div>
                      {vuln.tags && vuln.tags.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {vuln.tags.map((tag) => (
                            <span
                              key={tag}
                              className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium bg-violet-50 text-violet-700 border border-violet-200/75 dark:bg-violet-500/15 dark:text-violet-300 dark:border-violet-400/25"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <p className="text-xs text-slate-400 dark:text-slate-500">暂无标签</p>
                      )}
                    </section>
                  </aside>

                  {/* 右侧主内容画布：聚焦关键漏洞规则 + 情报摘要 + 缓解修复 + 附件 + 处置记录 */}
                  <main className="flex-1 min-w-0 overflow-y-auto aegis-scroll p-5 sm:p-6">
                    <div className="max-w-[980px] space-y-5">
                      {/* 关键漏洞规则防护状态（仅关键漏洞展示有无关键漏洞规则及规则类型） */}
                      {isKeyVuln && (
                        <section
                          className={`rounded-2xl border p-5 ${
                            hasRule
                              ? 'bg-white dark:bg-[#141726] border-slate-200/90 dark:border-white/[0.09] shadow-xs'
                              : 'bg-rose-50/50 dark:bg-rose-500/[0.07] border-rose-200/90 dark:border-rose-500/30'
                          }`}
                        >
                          <div className="flex flex-wrap items-start justify-between gap-3">
                            <div className="flex items-start gap-3 min-w-0">
                              <div
                                className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 mt-0.5 ${
                                  hasRule
                                    ? vuln.deployedRuleAction === 'BLOCK'
                                      ? 'bg-rose-500/12 text-rose-600 dark:text-rose-300'
                                      : vuln.deployedRuleAction === 'ALERT'
                                        ? 'bg-amber-500/12 text-amber-600 dark:text-amber-300'
                                        : 'bg-emerald-500/12 text-emerald-600 dark:text-emerald-300'
                                    : 'bg-slate-100 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400'
                                }`}
                              >
                                {hasRule ? (
                                  <ShieldCheck className="w-4.5 h-4.5" />
                                ) : (
                                  <ShieldOff className="w-4.5 h-4.5" />
                                )}
                              </div>
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                                    关键漏洞防护规则
                                  </h3>
                                  <span
                                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                                      hasRule
                                        ? 'bg-emerald-50 text-emerald-700 border border-emerald-200/80 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-400/25'
                                        : 'bg-rose-50 text-rose-700 border border-rose-200/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-400/25'
                                    }`}
                                  >
                                    {hasRule ? '已有关键漏洞规则' : '暂无关键漏洞规则'}
                                  </span>
                                </div>
                                <p className="mt-1 text-[12.5px] leading-relaxed text-slate-600 dark:text-slate-300">
                                  {ruleMeta
                                    ? ruleMeta.desc
                                    : '当前关键漏洞尚未匹配或下发检测/阻断规则，建议尽快配置告警或阻断规则进行虚拟补丁防护，并安排补丁修复。'}
                                </p>
                              </div>
                            </div>

                            <div className="flex items-center gap-2 shrink-0">
                              <span className="text-[11.5px] text-slate-400 dark:text-slate-500">
                                规则类型
                              </span>
                              <DeployedRuleActionBadge action={vuln.deployedRuleAction} />
                            </div>
                          </div>

                          {hasRule && (
                            <div className="mt-4 pt-3.5 border-t border-slate-100 dark:border-white/[0.06] grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
                              <div className="rounded-xl bg-slate-50/90 dark:bg-white/[0.03] px-3 py-2 border border-slate-200/60 dark:border-white/[0.06]">
                                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                                  规则名称
                                </div>
                                <div
                                  title={ruleName}
                                  className="mt-0.5 font-medium text-slate-800 dark:text-slate-100 truncate"
                                >
                                  {ruleName}
                                </div>
                              </div>
                              <div className="rounded-xl bg-slate-50/90 dark:bg-white/[0.03] px-3 py-2 border border-slate-200/60 dark:border-white/[0.06]">
                                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                                  规则编号
                                </div>
                                <div className="mt-0.5 font-mono font-medium text-slate-800 dark:text-slate-100 tabular-nums">
                                  {ruleId}
                                </div>
                              </div>
                              <div className="rounded-xl bg-slate-50/90 dark:bg-white/[0.03] px-3 py-2 border border-slate-200/60 dark:border-white/[0.06]">
                                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                                  防护引擎
                                </div>
                                <div
                                  title={ruleEngine}
                                  className="mt-0.5 font-medium text-slate-800 dark:text-slate-100 truncate"
                                >
                                  {ruleEngine}
                                </div>
                              </div>
                            </div>
                          )}
                        </section>
                      )}

                      {/* 漏洞情报描述与影响组件 */}
                      <section className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141726] p-5 space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="w-1 h-4 rounded-full bg-violet-500" />
                            <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                              漏洞描述与情报概要
                            </h3>
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5">
                            {exploitInWild && (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-semibold bg-rose-50 text-rose-700 border border-rose-200/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-400/25">
                                <AlertTriangle className="w-3 h-3" />
                                在野利用
                              </span>
                            )}
                            {hasPublicPoc && (
                              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-amber-50 text-amber-700 border border-amber-200/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-400/25">
                                存在公开 EXP / PoC
                              </span>
                            )}
                            <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
                              情报源：{sourceLabel}
                            </span>
                          </div>
                        </div>

                        <p className="text-[13px] leading-[1.75] text-slate-700 dark:text-slate-200">
                          {vuln.summary}
                        </p>

                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                          <div className="rounded-xl bg-slate-50/90 dark:bg-white/[0.03] px-3.5 py-2.5 border border-slate-200/65 dark:border-white/[0.06]">
                            <div className="text-[11px] text-slate-400 dark:text-slate-500">
                              受影响组件 / 产品
                            </div>
                            <div className="mt-1 font-mono text-[12.5px] font-medium text-slate-900 dark:text-slate-100 break-all">
                              {vuln.affectedPackage || '待确认'}
                            </div>
                          </div>
                          <div className="rounded-xl bg-slate-50/90 dark:bg-white/[0.03] px-3.5 py-2.5 border border-slate-200/65 dark:border-white/[0.06]">
                            <div className="text-[11px] text-slate-400 dark:text-slate-500">
                              建议修复版本
                            </div>
                            <div className="mt-1 font-mono text-[12.5px] font-medium text-emerald-700 dark:text-emerald-300 break-all">
                              {vuln.fixedVersion || '待确认'}
                            </div>
                          </div>
                          <div className="rounded-xl bg-slate-50/90 dark:bg-white/[0.03] px-3.5 py-2.5 border border-slate-200/65 dark:border-white/[0.06]">
                            <div className="text-[11px] text-slate-400 dark:text-slate-500">
                              CWE / 漏洞类型
                            </div>
                            <div className="mt-1 text-[12.5px] font-medium text-slate-900 dark:text-slate-100 truncate">
                              {vuln.cwe && vuln.cwe !== 'CWE-000'
                                ? `${vuln.cwe} · ${vulnTypeLabel}`
                                : vulnTypeLabel}
                            </div>
                          </div>
                        </div>
                      </section>

                      {/* 缓解方式与修复建议 */}
                      <section className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141726] p-5 space-y-3.5">
                        <div className="flex items-center gap-2">
                          <span className="w-1 h-4 rounded-full bg-emerald-500" />
                          <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                            缓解方式与修复方案
                          </h3>
                        </div>

                        <div className="rounded-xl bg-emerald-50/55 dark:bg-emerald-500/[0.06] border border-emerald-200/70 dark:border-emerald-500/20 px-4 py-3">
                          <div className="text-[11.5px] font-semibold text-emerald-800 dark:text-emerald-300 mb-1">
                            缓解方式
                          </div>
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

                      {/* 附件材料（支持 Word / PDF / PNG / JPG） */}
                      <section className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141726] p-5 space-y-3.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="w-1 h-4 rounded-full bg-sky-500" />
                            <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                              附件材料
                            </h3>
                            <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                              {attachments.length}
                            </span>
                          </div>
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
                        </div>

                        {attachments.length === 0 ? (
                          <div className="rounded-xl border border-dashed border-slate-200 dark:border-white/[0.1] px-4 py-5 flex items-center justify-between gap-3 text-xs text-slate-400 dark:text-slate-500">
                            <div className="flex items-center gap-2">
                              <Paperclip className="w-4 h-4 opacity-60" />
                              <span>暂无附件，支持上传 Word（.doc/.docx）、PDF、PNG、JPG 材料</span>
                            </div>
                          </div>
                        ) : (
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                            {attachments.map((att) => {
                              const isImage = ['png', 'jpg', 'jpeg'].includes(att.ext.toLowerCase());
                              return (
                                <div
                                  key={att.id}
                                  className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.03] px-3 py-2.5 flex items-center justify-between gap-3"
                                >
                                  <div className="flex items-center gap-2.5 min-w-0">
                                    {isImage && att.dataUrl ? (
                                      <img
                                        src={att.dataUrl}
                                        alt={att.name}
                                        className="w-9 h-9 rounded-lg object-cover border border-slate-200 dark:border-white/10 shrink-0"
                                      />
                                    ) : (
                                      <div className="w-9 h-9 rounded-lg bg-violet-500/10 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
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
                                      <p className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                                        {att.ext.toUpperCase()} · {formatFileSize(att.size)} ·{' '}
                                        {att.uploadedAt}
                                      </p>
                                    </div>
                                  </div>
                                  <div className="flex items-center gap-1 shrink-0">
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
                                    <button
                                      type="button"
                                      title="删除附件"
                                      onClick={() => onRemoveAttachment(vuln.id, att.id)}
                                      className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-400 hover:text-rose-600 hover:bg-rose-50 dark:hover:text-rose-300 dark:hover:bg-rose-500/15 transition-colors cursor-pointer"
                                    >
                                      <Trash2 className="w-3.5 h-3.5" />
                                    </button>
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </section>

                      {/* 处置流转记录 */}
                      {vuln.timeline.length > 0 && (
                        <section className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-[#141726] p-5 space-y-3">
                          <div className="flex items-center gap-2">
                            <span className="w-1 h-4 rounded-full bg-slate-400 dark:bg-slate-500" />
                            <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                              处置记录
                            </h3>
                          </div>
                          <div className="divide-y divide-slate-100 dark:divide-white/[0.06]">
                            {vuln.timeline.slice(0, 8).map((event) => (
                              <div key={event.id} className="py-2.5 first:pt-0 last:pb-0">
                                <div className="flex items-center justify-between gap-3">
                                  <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100">
                                    {event.action}
                                  </p>
                                  <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500 whitespace-nowrap">
                                    {event.timestamp}
                                  </span>
                                </div>
                                <p className="mt-0.5 text-[12px] text-slate-500 dark:text-slate-400">
                                  {event.actor} · {event.role}
                                </p>
                                {event.detail && (
                                  <p className="mt-1 text-[12px] text-slate-600 dark:text-slate-300">
                                    {event.detail}
                                  </p>
                                )}
                              </div>
                            ))}
                          </div>
                        </section>
                      )}
                    </div>
                  </main>
                </div>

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
              </motion.div>
            );
          })()}
        </div>
      )}
    </AnimatePresence>
  );

  if (typeof document === 'undefined') return null;
  return createPortal(drawerContent, document.body);
}
