import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  Copy,
  KeyRound,
  RefreshCw,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import { useAegisToast } from '../aegis/AegisToast';
import {
  AegisButton,
  AegisCheckbox,
  AegisInput,
  AegisModal,
  AegisSelect,
  AegisSwitch,
  AegisTextarea,
} from '../ui';

const CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

export function HawkManagementView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();
  const { hawkStatus, updateHawkStatus } = useThreatEngine();

  const hawkServiceOnline = hawkStatus.serviceOnline;
  const hawkLicenseId = hawkStatus.licenseId;
  const hawkLicenseExpire = hawkStatus.licenseExpire;

  const [hawkChecking, setHawkChecking] = useState(false);
  const [hawkLicenseModalOpen, setHawkLicenseModalOpen] = useState(false);
  const [hawkNewKey, setHawkNewKey] = useState('');
  const [hawkPluginLatest, setHawkPluginLatest] = useState(true);
  const [advancedOpen, setAdvancedOpen] = useState(false);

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

  const userDictCount = useMemo(
    () => hawkUserDict.split('\n').filter((x) => x.trim()).length,
    [hawkUserDict]
  );
  const passDictCount = useMemo(
    () => hawkPassDict.split('\n').filter((x) => x.trim()).length,
    [hawkPassDict]
  );

  const handleCheckService = () => {
    setHawkChecking(true);
    window.setTimeout(() => {
      setHawkChecking(false);
      updateHawkStatus({ serviceOnline: true });
      addLog({
        module: 'Hawk 管理',
        action: '检测 Hawk 服务状态',
        target: 'Hawk 扫描引擎',
        detail: 'Hawk 核心服务状态检测正常',
      });
      pushToast({ tone: 'success', title: 'Hawk 服务运行正常' });
    }, 420);
  };

  const handleSaveDict = () => {
    addLog({
      module: 'Hawk 管理',
      action: '保存 Hawk 弱口令字典',
      target: '用户名与密码字典',
      detail: `保存弱口令字典（用户名 ${userDictCount} 条 / 密码 ${passDictCount} 条）`,
    });
    pushToast({
      tone: 'success',
      title: '弱口令字典已保存',
      description: `用户名 ${userDictCount} 条 · 密码 ${passDictCount} 条（重启引擎后生效）`,
    });
  };

  const handleRestartEngine = () => {
    addLog({
      module: 'Hawk 管理',
      action: '重启 Hawk 引擎',
      target: 'Hawk 扫描服务',
      highSensitivity: true,
      detail: '触发 Hawk 引擎平滑重启并重新加载弱口令字典',
    });
    pushToast({ tone: 'success', title: 'Hawk 引擎已重启，新字典已生效' });
  };

  const handleSaveEngineConfig = () => {
    addLog({
      module: 'Hawk 管理',
      action: '保存 Hawk 引擎配置',
      target: 'Hawk 扫描引擎参数',
      detail: `端口扫描速率 ${hawkEngine.portRate}，TCP 超时 ${hawkEngine.tcpTimeoutSec}s，指纹速率 ${hawkEngine.fingerprintRate}，漏洞速率 ${hawkEngine.vulnRate}`,
    });
    pushToast({ tone: 'success', title: 'Hawk 引擎配置已保存' });
  };

  return (
    <div className="space-y-4">
      {/* 顶部标题区 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight text-violet-700 dark:text-violet-300 font-display leading-tight">
            Hawk 管理
          </h1>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            内置扫描引擎运行状态、授权 ID 激活、插件更新、弱口令字典与引擎参数维护
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <AegisButton
            variant="default"
            size="default"
            disabled={hawkChecking}
            leftIcon={
              <RefreshCw className={`w-3.5 h-3.5 ${hawkChecking ? 'animate-spin' : ''}`} />
            }
            onClick={handleCheckService}
          >
            {hawkChecking ? '检测中...' : '检测服务'}
          </AegisButton>
          <AegisButton
            variant="primary"
            size="default"
            leftIcon={<KeyRound className="w-3.5 h-3.5" />}
            onClick={() => {
              setHawkNewKey('');
              setHawkLicenseModalOpen(true);
            }}
          >
            激活授权
          </AegisButton>
        </div>
      </div>

      {/* 状态总览条 */}
      <div
        className={`${CARD_SURFACE} px-5 py-3 flex flex-wrap items-center justify-between gap-3`}
      >
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <span
            className={`inline-flex items-center gap-1.5 font-semibold ${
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
            <span>{hawkChecking ? '检测中' : hawkServiceOnline ? '在线' : '离线'}</span>
          </span>

          <span className="h-3.5 w-px bg-slate-200 dark:bg-slate-700" aria-hidden="true" />

          <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
            Hawk 扫描服务
          </span>
          <span className="text-slate-500 dark:text-slate-400">
            {hawkChecking ? '正在探测引擎端口...' : hawkServiceOnline ? '服务运行正常' : '服务异常'}
          </span>

          <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
            ·
          </span>

          <span className="font-mono tabular-nums text-slate-400 dark:text-slate-500">
            授权到期 {hawkLicenseExpire}
          </span>

          <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
            ·
          </span>

          <span className="text-slate-400 dark:text-slate-500">
            {hawkPluginLatest ? '插件已是最新' : '有可用更新'}
          </span>
        </div>

        <button
          type="button"
          disabled={hawkChecking}
          onClick={handleCheckService}
          className="text-xs font-medium text-violet-600 hover:text-violet-700 dark:text-violet-400 dark:hover:text-violet-300 transition-colors cursor-pointer disabled:opacity-50"
        >
          {hawkChecking ? '检测中...' : '重新检测'}
        </button>
      </div>

      {/* 第二行：Hawk 扫描授权（7列） + 插件更新（5列） */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* Hawk 扫描授权 */}
        <section className={`${CARD_SURFACE} lg:col-span-7 p-5 flex flex-col justify-between gap-3.5`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                Hawk 扫描授权
              </h2>
              <span
                className={`inline-flex items-center gap-1 text-xs font-medium ${
                  hawkStatus.licenseValid
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              >
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>{hawkStatus.licenseValid ? '有效' : '未激活'}</span>
              </span>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<RefreshCw className="w-3 h-3" />}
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

          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.02] grid grid-cols-1 sm:grid-cols-12 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/80 dark:divide-white/[0.08]">
            <div className="sm:col-span-7 px-4 py-2.5 flex items-center justify-between gap-3 min-w-0">
              <span className="text-xs text-slate-400 dark:text-slate-500 shrink-0">授权 ID</span>
              <div className="flex items-center gap-1.5 min-w-0">
                <span className="font-mono text-[13px] tabular-nums text-slate-900 dark:text-white truncate">
                  {hawkLicenseId}
                </span>
                <button
                  type="button"
                  title="复制授权 ID"
                  aria-label="复制授权 ID"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(hawkLicenseId);
                      pushToast({ tone: 'success', title: '授权 ID 已复制' });
                    } catch {
                      pushToast({ tone: 'warning', title: '无法写入剪贴板' });
                    }
                  }}
                  className="p-1 rounded-md text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="sm:col-span-5 px-4 py-2.5 flex items-center justify-between gap-3">
              <span className="text-xs text-slate-400 dark:text-slate-500 shrink-0">到期时间</span>
              <span className="font-mono text-[13px] tabular-nums text-slate-900 dark:text-white">
                {hawkLicenseExpire}
              </span>
            </div>
          </div>
        </section>

        {/* 插件更新 */}
        <section className={`${CARD_SURFACE} lg:col-span-5 p-5 flex flex-col justify-between gap-3.5`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              插件更新
            </h2>

            <div className="flex items-center gap-2 shrink-0">
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<RefreshCw className="w-3 h-3" />}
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

          <div
            className={`rounded-xl border px-4 py-2.5 flex items-center gap-2 text-[13px] font-medium ${
              hawkPluginLatest
                ? 'border-emerald-200/85 dark:border-emerald-500/25 bg-emerald-50/55 dark:bg-emerald-500/[0.08] text-emerald-600 dark:text-emerald-400'
                : 'border-amber-200/85 dark:border-amber-500/25 bg-amber-50/65 dark:bg-amber-500/[0.08] text-amber-600 dark:text-amber-400'
            }`}
          >
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{hawkPluginLatest ? '已是最新版本' : '检测到可用插件更新'}</span>
          </div>
        </section>
      </div>

      {/* 第三行：弱口令字典（5列） + 引擎配置（7列） */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* 弱口令字典 */}
        <section className={`${CARD_SURFACE} lg:col-span-5 p-5 flex flex-col gap-3.5`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-baseline gap-2.5">
              <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                弱口令字典
              </h2>
              <span className="font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500">
                {userDictCount} 用户名 · {passDictCount} 密码
              </span>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<RefreshCw className="w-3 h-3" />}
                onClick={() => pushToast({ tone: 'info', title: '已同步服务器最新字典' })}
              >
                刷新
              </AegisButton>
              <AegisButton variant="primary" size="table" onClick={handleSaveDict}>
                保存字典
              </AegisButton>
              <AegisButton variant="default" size="table" onClick={handleRestartEngine}>
                重启引擎
              </AegisButton>
            </div>
          </div>

          <div className="rounded-xl border border-amber-200/85 dark:border-amber-500/25 bg-amber-50/80 dark:bg-amber-500/[0.08] px-3.5 py-2.5 flex items-start gap-2 text-[12px] leading-relaxed text-amber-800 dark:text-amber-300">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
            <span>
              修改字典后需手动点击「重启引擎」才会生效；重启期间当前扫描任务会暂停，且成功重启时
              HTTP 连接将被短暂断开。
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 flex-1">
            <AegisTextarea
              label="用户名字典"
              rows={9}
              value={hawkUserDict}
              onChange={(e) => setHawkUserDict(e.target.value)}
              placeholder="每行输入一个用户名"
              className="font-mono text-[12.5px]"
            />
            <AegisTextarea
              label="密码字典"
              rows={9}
              value={hawkPassDict}
              onChange={(e) => setHawkPassDict(e.target.value)}
              placeholder="每行输入一个密码"
              className="font-mono text-[12.5px]"
            />
          </div>
        </section>

        {/* 引擎配置 */}
        <section className={`${CARD_SURFACE} lg:col-span-7 p-5 flex flex-col gap-4`}>
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200/75 dark:border-white/[0.07]">
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              引擎配置
            </h2>
            <div className="flex items-center gap-2 shrink-0">
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<RefreshCw className="w-3 h-3" />}
                onClick={() => pushToast({ tone: 'info', title: '已刷新引擎配置参数' })}
              >
                刷新配置
              </AegisButton>
              <AegisButton variant="primary" size="table" onClick={handleSaveEngineConfig}>
                保存配置
              </AegisButton>
            </div>
          </div>

          <div className="space-y-3.5">
            <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">核心参数</h3>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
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
                label="TCP 连接超时（秒）"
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
              rows={3}
              value={hawkEngine.excludeIps}
              onChange={(e) =>
                setHawkEngine((prev) => ({ ...prev, excludeIps: e.target.value }))
              }
              placeholder="可空；不想扫描的 IP/网段，支持换行或逗号分隔"
              className="font-mono text-[12.5px]"
            />
          </div>

          {/* 折叠：高级设置 */}
          <div className="mt-auto">
            <button
              type="button"
              onClick={() => setAdvancedOpen((prev) => !prev)}
              aria-expanded={advancedOpen}
              className="w-full rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.03] px-4 py-2.5 flex items-center justify-between gap-3 text-left hover:border-slate-300 dark:hover:border-white/15 transition-colors cursor-pointer"
            >
              <div className="flex flex-wrap items-baseline gap-2.5">
                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                  高级设置
                </span>
                <span className="text-xs text-slate-400 dark:text-slate-500">
                  点击展开速率线程、超时重试与 DNS 参数
                </span>
              </div>
              <ChevronDown
                className={`w-4 h-4 text-slate-400 shrink-0 transition-transform duration-200 ${
                  advancedOpen ? 'rotate-180' : ''
                }`}
              />
            </button>

            {advancedOpen && (
              <div className="mt-3 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/45 dark:bg-white/[0.02] p-4 space-y-4">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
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
                      setHawkEngine((prev) => ({ ...prev, fingerprintThreads: e.target.value }))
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
                  <AegisInput
                    label="指纹识别超时（秒）"
                    required
                    type="number"
                    value={hawkEngine.fingerprintTimeout}
                    onChange={(e) =>
                      setHawkEngine((prev) => ({ ...prev, fingerprintTimeout: e.target.value }))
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
                    label="TCP 连接重试次数"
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
                      setHawkEngine((prev) => ({ ...prev, fingerprintRetries: e.target.value }))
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
                </div>

                <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-start pt-3 border-t border-slate-200/75 dark:border-white/[0.07]">
                  <div className="md:col-span-6 space-y-3">
                    <div className="space-y-1.5">
                      <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        IP 协议版本
                      </span>
                      <div className="h-[31px] px-3 rounded-xl border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/90 flex items-center gap-4">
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

                    <AegisTextarea
                      label="DNS 解析器列表"
                      rows={3}
                      value={hawkEngine.dnsResolvers}
                      onChange={(e) =>
                        setHawkEngine((prev) => ({ ...prev, dnsResolvers: e.target.value }))
                      }
                      placeholder="格式：udp:IP:Port"
                      className="font-mono text-[12px]"
                    />
                  </div>

                  <div className="md:col-span-6 divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                    <div className="pb-2">
                      <AegisSwitch
                        size="sm"
                        label="排除 CDN 节点"
                        checked={hawkEngine.excludeCdn}
                        onChange={(checked) =>
                          setHawkEngine((prev) => ({ ...prev, excludeCdn: checked }))
                        }
                      />
                    </div>
                    <div className="py-2">
                      <AegisSwitch
                        size="sm"
                        label="启用系统 DNS 解析器"
                        checked={hawkEngine.systemDns}
                        onChange={(checked) =>
                          setHawkEngine((prev) => ({ ...prev, systemDns: checked }))
                        }
                      />
                    </div>
                    <div className="py-2">
                      <AegisSwitch
                        size="sm"
                        label="IP 进行 PTR 反向解析"
                        checked={hawkEngine.ptrReverse}
                        onChange={(checked) =>
                          setHawkEngine((prev) => ({ ...prev, ptrReverse: checked }))
                        }
                      />
                    </div>
                    <div className="pt-2">
                      <AegisSwitch
                        size="sm"
                        label="扫描 DNS 解析全部 IP"
                        checked={hawkEngine.scanAllDnsIp}
                        onChange={(checked) =>
                          setHawkEngine((prev) => ({ ...prev, scanAllDnsIp: checked }))
                        }
                      />
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* 弹窗：激活 Hawk 授权（提交授权 ID 激活） */}
      <AegisModal
        open={hawkLicenseModalOpen}
        onClose={() => setHawkLicenseModalOpen(false)}
        size="standard"
        title="激活 Hawk 扫描授权"
        subtitle="输入或粘贴 Hawk 授权 ID 以单独激活并刷新扫描引擎授权有效期"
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
                  module: 'Hawk 管理',
                  action: '激活 Hawk 授权',
                  target: nextId,
                  highSensitivity: true,
                  detail: `提交授权 ID (${nextId}) 激活 Hawk 扫描授权，有效期至 2027-12-31 23:59:59`,
                });
                pushToast({
                  tone: 'success',
                  title: 'Hawk 授权已激活生效',
                  description: `授权 ID ${nextId} · 到期时间 2027-12-31 23:59:59`,
                });
                setHawkLicenseModalOpen(false);
              }}
            >
              确认激活
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3">
          <AegisInput
            label="Hawk 授权 ID"
            required
            placeholder={hawkLicenseId}
            value={hawkNewKey}
            onChange={(e) => setHawkNewKey(e.target.value)}
          />
          <p className="text-[12px] text-slate-500 dark:text-slate-400">
            激活状态将与「系统状态 → 授权信息」中的 Hawk 扫描授权实时同步。
          </p>
        </div>
      </AegisModal>
    </div>
  );
}
