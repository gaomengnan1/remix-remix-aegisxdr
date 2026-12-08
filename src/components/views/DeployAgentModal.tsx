import React, { useMemo, useState } from 'react';
import { Check, Copy, Info, Monitor, Server } from 'lucide-react';
import {
  AgentInstallPlatform,
  DEFAULT_INGEST_HOST,
  INGEST_BIZ_GROUPS,
  INGEST_TOKENS,
  buildAgentInstallCommand,
} from '../../data/assetIngestData';
import { AegisSelect } from '../aegis/AegisSelect';
import { AegisButton, AegisInput, AegisModal, AegisSwitch } from '../ui';

interface DeployAgentModalProps {
  open: boolean;
  onClose: () => void;
  onCopied?: (command: string) => void;
}

export function DeployAgentModal({ open, onClose, onCopied }: DeployAgentModalProps) {
  const [platform, setPlatform] = useState<AgentInstallPlatform>('x86_64');
  const [useDefaultHost, setUseDefaultHost] = useState(true);
  const [host, setHost] = useState(DEFAULT_INGEST_HOST);
  const [agentName, setAgentName] = useState('');
  const [bizGroup, setBizGroup] = useState('default');
  const [customGroup, setCustomGroup] = useState('');
  const [addingGroup, setAddingGroup] = useState(false);
  const [token, setToken] = useState('');
  const [copied, setCopied] = useState(false);

  const groupOptions = useMemo(() => {
    const base = [
      { value: 'default', label: 'default' },
      ...INGEST_BIZ_GROUPS,
    ];
    if (addingGroup && customGroup.trim()) {
      return [...base, { value: customGroup.trim(), label: customGroup.trim() }];
    }
    return base;
  }, [addingGroup, customGroup]);

  const resolvedHost = useDefaultHost ? DEFAULT_INGEST_HOST : host.trim();
  const resolvedGroup = bizGroup === '__custom__' ? customGroup.trim() : bizGroup;
  const ready =
    Boolean(resolvedHost) &&
    Boolean(agentName.trim()) &&
    Boolean(resolvedGroup) &&
    Boolean(token);

  const command = ready
    ? buildAgentInstallCommand({
        host: resolvedHost,
        name: agentName.trim(),
        group: resolvedGroup,
        token,
        platform,
      })
    : '';

  const handleCopy = async () => {
    if (!ready || !command) return;
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      onCopied?.(command);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  const resetAndClose = () => {
    setPlatform('x86_64');
    setUseDefaultHost(true);
    setHost(DEFAULT_INGEST_HOST);
    setAgentName('');
    setBizGroup('default');
    setCustomGroup('');
    setAddingGroup(false);
    setToken('');
    setCopied(false);
    onClose();
  };

  return (
    <AegisModal
      open={open}
      onClose={resetAndClose}
      size="wide"
      title="部署新的 Agent"
      subtitle="选择操作系统并生成安装命令，在目标主机命令行执行"
      footer={
        <>
          <AegisButton variant="default" onClick={resetAndClose}>
            关闭
          </AegisButton>
          <AegisButton
            variant="primary"
            leftIcon={copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            disabled={!ready}
            onClick={handleCopy}
          >
            {copied ? '已复制命令' : '复制安装命令'}
          </AegisButton>
        </>
      }
    >
      <ol className="relative ml-2 space-y-5 border-l-2 border-violet-200/90 pl-5 dark:border-violet-500/30">
        {/* Step 1 */}
        <li className="relative">
          <span className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900">
            1
          </span>
          <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 mb-2.5">
            选择要部署 Agent 的操作系统
          </p>
          <div className="grid gap-2.5 sm:grid-cols-2">
            <div
              className={`rounded-xl border p-3 transition-colors ${
                platform === 'x86_64' || platform === 'arm64'
                  ? 'border-violet-400/75 bg-violet-50/50 dark:border-violet-400/50 dark:bg-violet-500/[0.08]'
                  : 'border-slate-200/90 bg-slate-50/50 dark:border-white/10 dark:bg-white/[0.02]'
              }`}
            >
              <div className="flex items-center gap-2 mb-2.5">
                <Server className="w-4 h-4 text-slate-700 dark:text-slate-200" />
                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">LINUX</span>
              </div>
              <div className="space-y-2">
                {[
                  { id: 'x86_64' as const, label: 'x86_64' },
                  { id: 'arm64' as const, label: 'ARM' },
                ].map((opt) => (
                  <label key={opt.id} className="flex items-center gap-2 text-[12px] text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="radio"
                      name="agent-os-arch"
                      checked={platform === opt.id}
                      onChange={() => setPlatform(opt.id)}
                      className="accent-violet-600"
                    />
                    {opt.label}
                  </label>
                ))}
              </div>
            </div>

            <div
              className={`rounded-xl border p-3 transition-colors ${
                platform === 'msi'
                  ? 'border-violet-400/75 bg-violet-50/50 dark:border-violet-400/50 dark:bg-violet-500/[0.08]'
                  : 'border-slate-200/90 bg-slate-50/50 dark:border-white/10 dark:bg-white/[0.02]'
              }`}
            >
              <div className="flex items-center gap-2 mb-2.5">
                <Monitor className="w-4 h-4 text-slate-700 dark:text-slate-200" />
                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">WINDOWS</span>
              </div>
              <label className="flex items-center gap-2 text-[12px] text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="radio"
                  name="agent-os-arch"
                  checked={platform === 'msi'}
                  onChange={() => setPlatform('msi')}
                  className="accent-violet-600"
                />
                MSI 32/64 bits
              </label>
            </div>
          </div>
        </li>

        {/* Step 2 */}
        <li className="relative">
          <span className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900">
            2
          </span>
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
            <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100">
              Agent 服务器地址
            </p>
            <div className="inline-flex items-center gap-2 text-[12px] text-slate-600 dark:text-slate-300">
              <span>保持系统默认</span>
              <AegisSwitch checked={useDefaultHost} onChange={setUseDefaultHost} />
            </div>
          </div>
          <AegisInput
            value={useDefaultHost ? DEFAULT_INGEST_HOST : host}
            onChange={(e) => setHost(e.target.value)}
            disabled={useDefaultHost}
            placeholder="例如 10.70.70.120"
          />
        </li>

        {/* Step 3 */}
        <li className="relative">
          <span className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900">
            3
          </span>
          <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 mb-2">
            Agent 名称
          </p>
          <AegisInput
            value={agentName}
            onChange={(e) => setAgentName(e.target.value)}
            placeholder="请输入名称"
          />
        </li>

        {/* Step 4 */}
        <li className="relative">
          <span className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900">
            4
          </span>
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
            <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100">业务组</p>
            <button
              type="button"
              onClick={() => {
                setAddingGroup(true);
                setBizGroup('__custom__');
              }}
              className="text-[12px] font-medium text-violet-600 dark:text-violet-400 hover:underline cursor-pointer"
            >
              新增组
            </button>
          </div>
          {bizGroup === '__custom__' ? (
            <AegisInput
              value={customGroup}
              onChange={(e) => setCustomGroup(e.target.value)}
              placeholder="输入新业务组名称"
            />
          ) : (
            <AegisSelect
              value={bizGroup}
              onChange={setBizGroup}
              groupLabel="业务组"
              options={groupOptions}
              className="w-full"
            />
          )}
        </li>

        {/* Step 5 */}
        <li className="relative">
          <span className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900">
            5
          </span>
          <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 mb-2">
            选择注册令牌
          </p>
          <AegisSelect
            value={token}
            onChange={setToken}
            groupLabel="注册令牌"
            options={[
              { value: '', label: '请选择已启用的令牌' },
              ...INGEST_TOKENS,
            ]}
            className="w-full"
          />
        </li>

        {/* Step 6 */}
        <li className="relative">
          <span className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900">
            6
          </span>
          <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 mb-2">
            在要部署 Agent 的操作系统命令行中运行以下命令
          </p>
          <div className="rounded-xl border border-slate-200/90 dark:border-white/10 bg-slate-950 text-slate-100 overflow-hidden">
            <div className="flex items-center justify-between px-3 py-2 border-b border-white/10 bg-white/[0.04]">
              <span className="text-[11px] text-slate-300">安装命令</span>
              <button
                type="button"
                disabled={!ready}
                onClick={handleCopy}
                className="inline-flex items-center gap-1 text-[11px] text-violet-300 hover:text-violet-200 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? '已复制' : '复制'}
              </button>
            </div>
            <pre className="px-3 py-3 text-[12px] font-mono leading-relaxed whitespace-pre-wrap break-all min-h-[88px]">
              {ready
                ? command
                : '请先完成操作系统、地址、名称、业务组和注册令牌'}
            </pre>
          </div>
        </li>
      </ol>

      <div className="mt-4 rounded-xl border border-violet-200/80 dark:border-violet-500/30 bg-violet-50/70 dark:bg-violet-500/10 px-3.5 py-3 flex gap-2.5">
        <Info className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0 mt-0.5" />
        <ul className="text-[12px] text-violet-900/80 dark:text-violet-100/85 space-y-1 list-disc pl-4">
          <li>Windows 系统中需要 Administrator 权限安装</li>
          <li>Linux 系统中需要 root 权限安装</li>
        </ul>
      </div>
    </AegisModal>
  );
}
