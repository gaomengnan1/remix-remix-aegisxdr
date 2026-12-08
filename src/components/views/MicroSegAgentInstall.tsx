import React, { useState } from 'react';
import { Check, Copy, Cpu, Monitor, RefreshCw, Server, Terminal } from 'lucide-react';
import { AegisButton, AegisInput } from '../ui';
import type { MicroSegTargetAsset } from './MicroSegmentationDrawer';

const DEFAULT_CONTROLLER = '10.70.70.120';

const INSTALL_PLATFORMS = [
  {
    os: 'Linux',
    subtitle: 'Kernel eBPF / Netfilter 微隔离驱动',
    icon: Server,
    options: [
      { id: 'x86_64', label: 'x86_64 (amd64)' },
      { id: 'arm64', label: 'ARM64 (aarch64)' },
    ],
  },
  {
    os: 'Windows',
    subtitle: 'WFP 内核过滤驱动安装包',
    icon: Monitor,
    options: [{ id: 'msi', label: 'MSI 32/64 bits' }],
  },
] as const;

const SELECT_CLASS =
  'h-[31px] w-full rounded-xl border border-slate-200/90 bg-white px-2.5 text-xs text-slate-800 transition-colors focus:border-violet-500 focus:outline-none dark:border-white/12 dark:bg-slate-900/90 dark:text-slate-100';

export function MicroSegAgentInstall({
  targets,
  onCheck,
}: {
  targets: MicroSegTargetAsset[];
  onCheck: (assetIds: string[]) => void;
}) {
  const [platform, setPlatform] = useState<'x86_64' | 'arm64' | 'msi'>('x86_64');
  const [useDefault, setUseDefault] = useState(true);
  const [controller, setController] = useState('');
  const [agentName, setAgentName] = useState(targets.length === 1 ? targets[0].hostname : 'aegis-node');
  const [group, setGroup] = useState('default');
  const [customGroup, setCustomGroup] = useState('');
  const [token, setToken] = useState('DEMO_REGISTRATION_TOKEN');
  const [copied, setCopied] = useState(false);

  const address = useDefault ? DEFAULT_CONTROLLER : controller.trim();
  const name = agentName.trim();
  const groupName = group === 'custom' ? customGroup.trim() : group;
  const validAddress = /^[\w.:[\]-]+$/.test(address);
  const validName = /^[a-zA-Z0-9._-]+$/.test(name);
  const validGroup = /^[a-zA-Z0-9._-]+$/.test(groupName);
  const commandReady = validAddress && validName && validGroup && Boolean(token);

  const command =
    platform === 'msi'
      ? `msiexec /i AegisAgent.msi /qn SERVER="${address}" AGENT_NAME="${name}" GROUP="${groupName}" TOKEN="${token}" MICROSEG=enable`
      : `curl -fsSL https://${address}/install.sh | sudo bash -s -- \\\n  --arch ${platform} --server "${address}" \\\n  --name "${name}" --group "${groupName}" \\\n  --token "${token}" --microseg=enable`;

  const handleCopy = async () => {
    if (!commandReady) return;
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section
      aria-label="Agent 安装指引"
      className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white/90 shadow-xs dark:border-white/10 dark:bg-slate-900/55"
    >
      {/* 头部标题栏 */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 bg-gradient-to-r from-violet-50/75 via-white to-slate-50/60 px-4 py-3 dark:border-white/[0.08] dark:from-violet-500/[0.08] dark:via-slate-900/40 dark:to-transparent">
        <div className="flex items-center gap-2.5">
          <span className="inline-flex size-7 items-center justify-center rounded-xl bg-violet-600 text-white shadow-xs">
            <Cpu className="size-3.5" aria-hidden="true" />
          </span>
          <div>
            <h4 className="text-xs font-semibold text-slate-900 dark:text-white">AegisAgent 安装指引</h4>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              部署完成后自动注册微隔离驱动，支持主机入站白名单控制
            </p>
          </div>
        </div>
        <span className="rounded-lg border border-slate-200/80 bg-white/90 px-2.5 py-1 font-mono text-[11px] tabular-nums text-slate-700 dark:border-white/10 dark:bg-slate-900 dark:text-slate-300">
          {targets.length === 1 ? `${targets[0].hostname} · ${targets[0].ip}` : `${targets.length} 台待部署资产`}
        </span>
      </div>

      {/* 纵贯式步骤时间轴 */}
      <div className="p-4">
        <ol className="relative ml-3 space-y-5 border-l-2 border-violet-200/90 pl-5 dark:border-violet-500/30">
          {/* Step 1 */}
          <li className="relative">
            <span
              aria-hidden="true"
              className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900"
            >
              1
            </span>
            <div className="mb-2.5 flex items-baseline justify-between gap-2">
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">选择部署操作系统与架构</span>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                当前：{platform === 'msi' ? 'Windows MSI' : `Linux ${platform}`}
              </span>
            </div>
            <div className="grid gap-2.5 sm:grid-cols-2">
              {INSTALL_PLATFORMS.map(({ os, subtitle, icon: Icon, options }) => {
                const groupActive = options.some((opt) => opt.id === platform);
                return (
                  <div
                    key={os}
                    className={`rounded-xl border p-3 transition-colors ${
                      groupActive
                        ? 'border-violet-400/75 bg-violet-50/45 dark:border-violet-400/50 dark:bg-violet-500/[0.08]'
                        : 'border-slate-200/90 bg-slate-50/50 dark:border-white/10 dark:bg-white/[0.02]'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={`inline-flex size-6 items-center justify-center rounded-lg ${
                          groupActive
                            ? 'bg-violet-600 text-white'
                            : 'bg-slate-200/70 text-slate-600 dark:bg-white/10 dark:text-slate-300'
                        }`}
                      >
                        <Icon className="size-3.5" aria-hidden="true" />
                      </span>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">{os}</div>
                        <div className="truncate text-[10px] text-slate-500 dark:text-slate-400">{subtitle}</div>
                      </div>
                    </div>
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      {options.map(({ id, label }) => {
                        const active = platform === id;
                        return (
                          <button
                            key={id}
                            type="button"
                            onClick={() => setPlatform(id)}
                            aria-pressed={active}
                            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                              active
                                ? 'border-violet-600 bg-violet-600 text-white shadow-xs'
                                : 'border-slate-200 bg-white text-slate-700 hover:border-violet-300 dark:border-white/12 dark:bg-slate-900/80 dark:text-slate-300'
                            }`}
                          >
                            {active && <Check className="size-3" aria-hidden="true" />}
                            {label}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </li>

          {/* Step 2 */}
          <li className="relative">
            <span
              aria-hidden="true"
              className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900"
            >
              2
            </span>
            <div className="mb-2.5 text-xs font-semibold text-slate-900 dark:text-slate-100">配置连接与注册参数</div>
            <div className="grid gap-3 rounded-xl border border-slate-200/85 bg-slate-50/60 p-3.5 sm:grid-cols-2 dark:border-white/10 dark:bg-white/[0.02]">
              <div>
                <div className="mb-1.5 flex items-center justify-between gap-2">
                  <label htmlFor="microseg-agent-server" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    控制中心地址
                  </label>
                  <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                    <input
                      type="checkbox"
                      role="switch"
                      checked={useDefault}
                      onChange={(e) => setUseDefault(e.target.checked)}
                      className="peer sr-only"
                    />
                    <span
                      className="relative h-4 w-7 rounded-full bg-slate-300 transition-colors after:absolute after:left-0.5 after:top-0.5 after:size-3 after:rounded-full after:bg-white after:transition-transform peer-checked:bg-violet-600 peer-checked:after:translate-x-3 dark:bg-slate-700"
                      aria-hidden="true"
                    />
                    保持系统默认
                  </label>
                </div>
                <AegisInput
                  id="microseg-agent-server"
                  value={address}
                  readOnly={useDefault}
                  clearable={false}
                  placeholder="IP 或主机名"
                  className="font-mono"
                  onChange={(e) => setController(e.target.value)}
                />
              </div>

              <div>
                <label htmlFor="microseg-agent-name" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Agent 名称
                </label>
                <AegisInput
                  id="microseg-agent-name"
                  value={agentName}
                  placeholder="字母、数字、点、下划线或连字符"
                  className="font-mono"
                  onChange={(e) => setAgentName(e.target.value)}
                />
              </div>

              <div>
                <label htmlFor="microseg-agent-group" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  所属业务组
                </label>
                <select
                  id="microseg-agent-group"
                  value={group}
                  onChange={(e) => setGroup(e.target.value)}
                  className={SELECT_CLASS}
                >
                  <option value="default">default</option>
                  <option value="prod-core">prod-core</option>
                  <option value="custom">自定义业务组</option>
                </select>
                {group === 'custom' && (
                  <AegisInput
                    aria-label="业务组名称"
                    value={customGroup}
                    onChange={(e) => setCustomGroup(e.target.value)}
                    placeholder="输入业务组名称"
                    containerClassName="mt-2"
                  />
                )}
              </div>

              <div>
                <label htmlFor="microseg-agent-token" className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
                  注册令牌
                </label>
                <select
                  id="microseg-agent-token"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  className={SELECT_CLASS}
                >
                  <option value="">选择已启用的令牌</option>
                  <option value="DEMO_REGISTRATION_TOKEN">prod-microseg-token (已启用)</option>
                  <option value="STAGING_NODE_TOKEN">staging-agent-token (已启用)</option>
                </select>
              </div>
            </div>
          </li>

          {/* Step 3 */}
          <li className="relative">
            <span
              aria-hidden="true"
              className="absolute -left-[31px] top-0.5 flex size-5 items-center justify-center rounded-full bg-violet-600 font-mono text-[11px] font-semibold text-white ring-4 ring-white dark:ring-slate-900"
            >
              3
            </span>
            <div className="mb-2.5 flex items-baseline justify-between gap-2">
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">在目标主机执行安装并检测上线</span>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                {platform === 'msi' ? '需 Administrator 权限' : '需 root / sudo 权限'}
              </span>
            </div>

            <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950 text-slate-100 shadow-sm">
              <div className="flex items-center justify-between gap-2 border-b border-white/10 bg-white/[0.03] px-3.5 py-2 text-xs">
                <div className="flex items-center gap-2">
                  <span className="flex items-center gap-1.5" aria-hidden="true">
                    <span className="size-2 rounded-full bg-rose-500/75" />
                    <span className="size-2 rounded-full bg-amber-400/75" />
                    <span className="size-2 rounded-full bg-emerald-400/75" />
                  </span>
                  <span className="ml-1 flex items-center gap-1.5 font-mono text-[11px] text-slate-300">
                    <Terminal className="size-3.5 text-violet-400" aria-hidden="true" />
                    {platform === 'msi' ? 'Administrator: PowerShell' : `root@target (${platform})`}
                  </span>
                </div>
                <button
                  type="button"
                  disabled={!commandReady}
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1 rounded-md border border-white/10 bg-white/[0.05] px-2.5 py-1 text-[11px] text-slate-200 transition-colors hover:bg-white/10 disabled:opacity-40"
                >
                  {copied ? <Check className="size-3 text-emerald-400" /> : <Copy className="size-3" />}
                  {copied ? '已复制命令' : '复制命令'}
                </button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-all px-4 py-3 font-mono text-xs leading-relaxed text-emerald-300/95">
                {commandReady ? `$ ${command}` : '请完善服务器地址、Agent 名称、业务组与注册令牌以生成安装命令。'}
              </pre>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                执行成功后约 5~10 秒完成网元注册，点击右侧按钮立即检测状态。
              </span>
              <AegisButton
                size="table"
                disabled={!commandReady}
                leftIcon={<RefreshCw className="size-3" />}
                onClick={() => onCheck(targets.map((target) => target.assetId))}
              >
                检测 Agent 上线
              </AegisButton>
            </div>
          </li>
        </ol>
      </div>
    </section>
  );
}
