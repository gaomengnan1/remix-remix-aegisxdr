import React, { useEffect, useRef, useState } from 'react';
import { Check, Copy, Loader2 } from 'lucide-react';
import {
  DEFAULT_INGEST_HOST,
  INGEST_BIZ_GROUPS,
  INGEST_TOKENS,
  buildAgentInstallCommand,
  buildFingerprintResult,
  buildVulnScanResult,
  type FingerprintPortRow,
  type FingerprintResult,
  type IngestTarget,
  type VulnScanFinding,
  type VulnScanResult,
} from '../../../data/assetIngestData';
import { AegisButton, AegisInput, AegisModal, AegisSelect } from '../../ui';

const EDIT_INPUT =
  'w-full h-8 rounded-lg border border-slate-200/90 dark:border-slate-700/70 bg-white dark:bg-slate-950/60 px-2 text-[12px] font-mono text-slate-800 dark:text-slate-100 focus:outline-none focus:border-violet-500';

interface AssetIngestModalProps {
  open: boolean;
  target: IngestTarget | null;
  onClose: () => void;
  onFinished?: (message: string) => void;
}

type StepId = 1 | 2 | 3 | 4;
type StreamPhase = 'idle' | 'running' | 'done';

const STEPS: { id: StepId; label: string }[] = [
  { id: 1, label: '资产指纹识别' },
  { id: 2, label: '漏洞扫描' },
  { id: 3, label: '安装 AGENT' },
  { id: 4, label: '生成安装命令' },
];

/** 模拟后台任务进度 */
function useMockProgress(active: boolean, durationMs = 2800) {
  const [percent, setPercent] = useState(0);
  const [phase, setPhase] = useState<StreamPhase>('idle');
  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    timersRef.current.forEach((t) => window.clearTimeout(t));
    timersRef.current = [];
    setPercent(0);
    setPhase('idle');
    if (!active) return;

    setPhase('running');
    const steps = 20;
    for (let i = 1; i <= steps; i++) {
      const t = window.setTimeout(() => {
        setPercent(Math.round((i / steps) * 100));
        if (i === steps) setPhase('done');
      }, (durationMs / steps) * i);
      timersRef.current.push(t);
    }

    return () => {
      timersRef.current.forEach((t) => window.clearTimeout(t));
      timersRef.current = [];
    };
  }, [active, durationMs]);

  return { percent, phase };
}

function ProgressBar({
  label,
  percent,
  phase,
}: {
  label: string;
  percent: number;
  phase: StreamPhase;
}) {
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2 text-[12px]">
        <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
          {phase === 'running' ? <Loader2 className="w-3.5 h-3.5 animate-spin text-violet-500" /> : null}
          {phase === 'done' ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : null}
          {label}
        </span>
        <span className="font-mono text-slate-500">{percent}%</span>
      </div>
      <div className="h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
        <div
          className={`h-full rounded-full transition-[width] duration-200 ${
            phase === 'done' ? 'bg-emerald-500' : 'bg-violet-500'
          }`}
          style={{ width: `${percent}%` }}
        />
      </div>
    </div>
  );
}

function StepRail({ step }: { step: StepId }) {
  return (
    <ol className="grid grid-cols-4 gap-2">
      {STEPS.map((s) => {
        const active = s.id === step;
        const done = s.id < step;
        return (
          <li
            key={s.id}
            className={`rounded-xl border px-2.5 py-2 text-center ${
              active
                ? 'border-violet-400/70 bg-violet-50/80 dark:border-violet-400/40 dark:bg-violet-500/10'
                : done
                  ? 'border-emerald-300/70 bg-emerald-50/50 dark:border-emerald-700/50 dark:bg-emerald-950/20'
                  : 'border-slate-200/80 dark:border-slate-700/60'
            }`}
          >
            <p className="text-[10px] font-mono text-slate-400">STEP {s.id}</p>
            <p
              className={`mt-0.5 text-[11px] font-medium ${
                active
                  ? 'text-violet-700 dark:text-violet-300'
                  : done
                    ? 'text-emerald-700 dark:text-emerald-300'
                    : 'text-slate-500'
              }`}
            >
              {s.label}
            </p>
          </li>
        );
      })}
    </ol>
  );
}

export function AssetIngestModal({ open, target, onClose, onFinished }: AssetIngestModalProps) {
  const [step, setStep] = useState<StepId>(1);
  const [fingerprintDraft, setFingerprintDraft] = useState<FingerprintResult | null>(null);
  const [doVulnScan, setDoVulnScan] = useState<boolean | null>(null);
  const [vulnDraft, setVulnDraft] = useState<VulnScanResult | null>(null);
  const [agentName, setAgentName] = useState('');
  const [bizGroup, setBizGroup] = useState(INGEST_BIZ_GROUPS[0].value);
  const [token, setToken] = useState(INGEST_TOKENS[0].value);
  const [host, setHost] = useState(DEFAULT_INGEST_HOST);
  const [commandReady, setCommandReady] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!target) return;
    setStep(1);
    setFingerprintDraft(null);
    setDoVulnScan(null);
    setVulnDraft(null);
    setAgentName(target.hostname.replace(/[^a-zA-Z0-9._-]/g, '-') || 'aegis-node');
    setBizGroup(INGEST_BIZ_GROUPS[0].value);
    setToken(INGEST_TOKENS[0].value);
    setHost(DEFAULT_INGEST_HOST);
    setCommandReady(false);
    setCopied(false);
  }, [target]);

  // 仅在尚无结果时启动扫描；返回上一步不重扫
  const fpProgress = useMockProgress(
    open && Boolean(target) && step === 1 && fingerprintDraft === null,
    2600,
  );
  const vulnProgress = useMockProgress(
    open && Boolean(target) && step === 2 && doVulnScan === true && vulnDraft === null,
    3000,
  );

  useEffect(() => {
    if (!target || fpProgress.phase !== 'done') return;
    setFingerprintDraft((prev) => prev ?? buildFingerprintResult(target));
  }, [target, fpProgress.phase]);

  useEffect(() => {
    if (!target || doVulnScan !== true || vulnProgress.phase !== 'done') return;
    setVulnDraft((prev) => prev ?? buildVulnScanResult(target, fingerprintDraft?.ports));
  }, [target, doVulnScan, vulnProgress.phase, fingerprintDraft?.ports]);

  const goBack = () => {
    if (step === 2) {
      setStep(1);
      return;
    }
    if (step === 3) {
      // 曾跳过漏扫：回到选择页；已扫过：保留结果
      if (doVulnScan === false) setDoVulnScan(null);
      setStep(2);
      return;
    }
    if (step === 4) setStep(3);
  };

  const selectedPortCount = fingerprintDraft?.ports.filter((p) => p.ingest).length ?? 0;
  const selectedVulnCount = vulnDraft?.findings.filter((f) => f.ingest).length ?? 0;

  const updateAssetField = (key: 'hostname' | 'os' | 'ip', value: string) => {
    setFingerprintDraft((prev) => (prev ? { ...prev, [key]: value } : prev));
  };

  const updatePortField = (
    id: string,
    key: keyof Pick<FingerprintPortRow, 'port' | 'protocol' | 'service' | 'fingerprint' | 'version' | 'ingest'>,
    value: string | number | boolean,
  ) => {
    setFingerprintDraft((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        ports: prev.ports.map((p) => (p.id === id ? { ...p, [key]: value } : p)),
      };
    });
  };

  const toggleAllPorts = (ingest: boolean) => {
    setFingerprintDraft((prev) => {
      if (!prev) return prev;
      return { ...prev, ports: prev.ports.map((p) => ({ ...p, ingest })) };
    });
  };

  const toggleVulnIngest = (id: string, ingest: boolean) => {
    setVulnDraft((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        findings: prev.findings.map((f) => (f.id === id ? { ...f, ingest } : f)),
      };
    });
  };

  const toggleAllVulns = (ingest: boolean) => {
    setVulnDraft((prev) => {
      if (!prev) return prev;
      return { ...prev, findings: prev.findings.map((f) => ({ ...f, ingest })) };
    });
  };

  if (!target) return null;

  const groupLabel =
    INGEST_BIZ_GROUPS.find((g) => g.value === bizGroup)?.label ?? bizGroup;
  const installCommand = buildAgentInstallCommand({
    host: host.trim() || DEFAULT_INGEST_HOST,
    name: agentName.trim() || 'aegis-node',
    group: bizGroup,
    token,
  });

  const step3Ready =
    Boolean(agentName.trim()) && Boolean(bizGroup) && Boolean(token);
  const step4Ready = Boolean(host.trim()) && step3Ready;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(installCommand);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  const finish = () => {
    onFinished?.(
      `${target.title} 入库流程完成 · 端口 ${selectedPortCount} · 漏洞 ${selectedVulnCount}`,
    );
    onClose();
  };

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="ultra"
      title={`${target.title} · 入库`}
      subtitle={`${target.ip}${target.port ? `:${target.port}` : ''} · ${
        target.kind === 'asset' ? '新资产' : '新服务'
      }`}
      footer={
        <div className="flex items-center justify-between gap-3 w-full">
          <p className="text-[11px] text-slate-400">
            {step === 1 && '可编辑识别结果，勾选需要入库的端口服务后进入下一步'}
            {step === 2 && '可跳过漏扫；结果按端口展示，勾选需要入库的漏洞'}
            {step === 3 && '填写 AGENT 名称、业务组与注册令牌'}
            {step === 4 && (commandReady ? '可复制安装命令，完成后返回工作台' : '确认本机 HOST 后生成安装命令')}
          </p>
          <div className="flex items-center gap-2">
            {step > 1 ? (
              <AegisButton variant="default" onClick={goBack}>
                上一步
              </AegisButton>
            ) : null}
            <AegisButton variant="default" onClick={onClose}>
              取消
            </AegisButton>
            {step === 4 && commandReady ? (
              <AegisButton variant="primary" onClick={finish}>
                完成并返回工作台
              </AegisButton>
            ) : null}
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        <StepRail step={step} />

        {step === 1 ? (
          <div className="space-y-3">
            {!fingerprintDraft ? (
              <ProgressBar
                label="资产指纹识别中"
                percent={fpProgress.percent}
                phase={fpProgress.phase}
              />
            ) : null}
            {fingerprintDraft ? (
              <div className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-white/90 dark:bg-slate-900/70 p-3 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">识别结果（可编辑）</p>
                  <span className="text-[11px] font-mono text-emerald-600">
                    置信度 {(fingerprintDraft.confidence * 100).toFixed(0)}%
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <label className="space-y-1">
                    <span className="text-[10px] text-slate-400">主机名</span>
                    <input
                      className={EDIT_INPUT}
                      value={fingerprintDraft.hostname}
                      onChange={(e) => updateAssetField('hostname', e.target.value)}
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[10px] text-slate-400">IP</span>
                    <input
                      className={EDIT_INPUT}
                      value={fingerprintDraft.ip}
                      onChange={(e) => updateAssetField('ip', e.target.value)}
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="text-[10px] text-slate-400">操作系统</span>
                    <input
                      className={EDIT_INPUT}
                      value={fingerprintDraft.os}
                      onChange={(e) => updateAssetField('os', e.target.value)}
                    />
                  </label>
                </div>

                <div className="flex items-center justify-between gap-2 px-0.5">
                  <p className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    端口服务 · 已勾选入库 {selectedPortCount}/{fingerprintDraft.ports.length}
                  </p>
                  <div className="flex items-center gap-1.5">
                    <AegisButton variant="ghost" size="table" onClick={() => toggleAllPorts(true)}>
                      全选
                    </AegisButton>
                    <AegisButton variant="ghost" size="table" onClick={() => toggleAllPorts(false)}>
                      全不选
                    </AegisButton>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 overflow-hidden overflow-x-auto">
                  <table className="w-full min-w-[720px] text-left">
                    <thead className="bg-slate-100/80 dark:bg-slate-800/60 text-[10px] uppercase tracking-wide text-slate-400">
                      <tr>
                        <th className="px-2.5 py-2 w-14">入库</th>
                        <th className="px-2.5 py-2 w-24">端口</th>
                        <th className="px-2.5 py-2 w-20">协议</th>
                        <th className="px-2.5 py-2">服务</th>
                        <th className="px-2.5 py-2">指纹</th>
                        <th className="px-2.5 py-2">版本</th>
                      </tr>
                    </thead>
                    <tbody>
                      {fingerprintDraft.ports.map((row) => (
                        <tr
                          key={row.id}
                          className="border-t border-slate-100 dark:border-slate-800/80"
                        >
                          <td className="px-2.5 py-2 align-middle">
                            <input
                              type="checkbox"
                              className="accent-violet-600"
                              checked={row.ingest}
                              onChange={(e) => updatePortField(row.id, 'ingest', e.target.checked)}
                            />
                          </td>
                          <td className="px-2.5 py-1.5">
                            <input
                              className={EDIT_INPUT}
                              value={row.port}
                              onChange={(e) =>
                                updatePortField(row.id, 'port', Number(e.target.value) || 0)
                              }
                            />
                          </td>
                          <td className="px-2.5 py-1.5">
                            <select
                              className={EDIT_INPUT}
                              value={row.protocol}
                              onChange={(e) =>
                                updatePortField(
                                  row.id,
                                  'protocol',
                                  e.target.value as 'TCP' | 'UDP',
                                )
                              }
                            >
                              <option value="TCP">TCP</option>
                              <option value="UDP">UDP</option>
                            </select>
                          </td>
                          <td className="px-2.5 py-1.5">
                            <input
                              className={EDIT_INPUT}
                              value={row.service}
                              onChange={(e) => updatePortField(row.id, 'service', e.target.value)}
                            />
                          </td>
                          <td className="px-2.5 py-1.5">
                            <input
                              className={EDIT_INPUT}
                              value={row.fingerprint}
                              onChange={(e) =>
                                updatePortField(row.id, 'fingerprint', e.target.value)
                              }
                            />
                          </td>
                          <td className="px-2.5 py-1.5">
                            <input
                              className={EDIT_INPUT}
                              value={row.version}
                              onChange={(e) => updatePortField(row.id, 'version', e.target.value)}
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className="flex justify-end pt-1">
                  <AegisButton variant="primary" size="table" onClick={() => setStep(2)}>
                    下一步（入库 {selectedPortCount} 项）
                  </AegisButton>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}

        {step === 2 ? (
          <div className="space-y-3">
            {doVulnScan === null ? (
              <div className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-white/90 dark:bg-slate-900/70 p-4 space-y-3">
                <p className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">是否进行漏洞扫描？</p>
                <p className="text-[12px] text-slate-500">
                  选择「是」将展示漏扫进度与结果；选择「否」直接进入 AGENT 安装。
                </p>
                <div className="flex flex-wrap gap-2">
                  <AegisButton variant="primary" onClick={() => setDoVulnScan(true)}>
                    是，开始漏扫
                  </AegisButton>
                  <AegisButton
                    variant="default"
                    onClick={() => {
                      setDoVulnScan(false);
                      setVulnDraft(null);
                      setStep(3);
                    }}
                  >
                    否，跳过
                  </AegisButton>
                </div>
              </div>
            ) : (
              <>
                {!vulnDraft ? (
                  <ProgressBar
                    label="漏洞扫描中"
                    percent={vulnProgress.percent}
                    phase={vulnProgress.phase}
                  />
                ) : null}
                {vulnDraft ? (
                  <div className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-white/90 dark:bg-slate-900/70 p-3 space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">
                        漏扫结果
                      </p>
                      <span className="text-[11px] font-mono text-slate-400">
                        {vulnDraft.scannedPorts} 端口 · {vulnDraft.durationSec}s ·{' '}
                        {vulnDraft.findings.length} 发现
                      </span>
                    </div>

                    <div className="flex items-center justify-between gap-2 px-0.5">
                      <p className="text-[12px] text-slate-600 dark:text-slate-300">
                        已勾选入库 {selectedVulnCount}/{vulnDraft.findings.length}
                      </p>
                      <div className="flex items-center gap-1.5">
                        <AegisButton variant="ghost" size="table" onClick={() => toggleAllVulns(true)}>
                          全选
                        </AegisButton>
                        <AegisButton variant="ghost" size="table" onClick={() => toggleAllVulns(false)}>
                          全不选
                        </AegisButton>
                      </div>
                    </div>

                    <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 overflow-hidden overflow-x-auto">
                      <table className="w-full min-w-[780px] text-left">
                        <thead className="bg-slate-100/80 dark:bg-slate-800/60 text-[10px] uppercase tracking-wide text-slate-400">
                          <tr>
                            <th className="px-2.5 py-2 w-14">入库</th>
                            <th className="px-2.5 py-2 w-28">端口</th>
                            <th className="px-2.5 py-2">服务</th>
                            <th className="px-2.5 py-2">CVE</th>
                            <th className="px-2.5 py-2">标题</th>
                            <th className="px-2.5 py-2 w-28">等级</th>
                          </tr>
                        </thead>
                        <tbody>
                          {vulnDraft.findings.map((f: VulnScanFinding) => (
                            <tr
                              key={f.id}
                              className="border-t border-slate-100 dark:border-slate-800/80"
                            >
                              <td className="px-2.5 py-2 align-middle">
                                <input
                                  type="checkbox"
                                  className="accent-violet-600"
                                  checked={f.ingest}
                                  onChange={(e) => toggleVulnIngest(f.id, e.target.checked)}
                                />
                              </td>
                              <td className="px-2.5 py-2 text-[12px] font-mono text-slate-800 dark:text-slate-100">
                                {f.port}/{f.protocol}
                              </td>
                              <td className="px-2.5 py-2 text-[12px] text-slate-700 dark:text-slate-200">
                                {f.service}
                              </td>
                              <td className="px-2.5 py-2 text-[12px] font-mono text-slate-800 dark:text-slate-100">
                                {f.cve}
                              </td>
                              <td className="px-2.5 py-2 text-[12px] text-slate-600 dark:text-slate-300">
                                {f.title}
                              </td>
                              <td className="px-2.5 py-2">
                                <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-rose-600 text-white">
                                  {f.level} · {f.cvss}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    <div className="flex justify-end pt-1">
                      <AegisButton variant="primary" size="table" onClick={() => setStep(3)}>
                        下一步（入库 {selectedVulnCount} 项）
                      </AegisButton>
                    </div>
                  </div>
                ) : null}
              </>
            )}
          </div>
        ) : null}

        {step === 3 ? (
          <div className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-white/90 dark:bg-slate-900/70 p-4 space-y-4">
            <p className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">安装 AGENT</p>
            <AegisInput
              label="AGENT 名称"
              value={agentName}
              onChange={(e) => setAgentName(e.target.value)}
              placeholder="如 k8s-worker-node-29"
            />
            <AegisSelect
              label="业务组"
              value={bizGroup}
              onChange={setBizGroup}
              options={INGEST_BIZ_GROUPS}
              placeholder="选择业务组"
            />
            <AegisSelect
              label="注册令牌"
              value={token}
              onChange={setToken}
              options={INGEST_TOKENS}
              placeholder="选择令牌"
            />
            <div className="flex justify-end">
              <AegisButton
                variant="primary"
                disabled={!step3Ready}
                onClick={() => setStep(4)}
              >
                下一步
              </AegisButton>
            </div>
          </div>
        ) : null}

        {step === 4 ? (
          <div className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-white/90 dark:bg-slate-900/70 p-4 space-y-4">
            <p className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">
              确认安装 HOST
            </p>
            <p className="text-[12px] text-slate-500">
              默认本机 HOST，可修改为实际控制面地址；确定后生成安装命令。
            </p>
            <AegisInput
              label="HOST"
              value={host}
              onChange={(e) => {
                setHost(e.target.value);
                setCommandReady(false);
              }}
              placeholder={DEFAULT_INGEST_HOST}
              helperText={`业务组 ${groupLabel} · 令牌 ${token}`}
            />
            {!commandReady ? (
              <div className="flex justify-end">
                <AegisButton
                  variant="primary"
                  disabled={!step4Ready}
                  onClick={() => setCommandReady(true)}
                >
                  确定并生成安装命令
                </AegisButton>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                    安装命令
                  </p>
                  <AegisButton variant="default" size="table" onClick={handleCopy}>
                    {copied ? (
                      <>
                        <Check className="w-3.5 h-3.5" /> 已复制
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" /> 复制
                      </>
                    )}
                  </AegisButton>
                </div>
                <pre className="rounded-xl border border-slate-800 bg-[#0b1020] px-3 py-3 text-[11px] leading-5 font-mono text-sky-200 whitespace-pre-wrap break-all">
                  {installCommand}
                </pre>
                <p className="text-[11px] text-emerald-600 dark:text-emerald-400">
                  命令已生成。复制到目标主机执行后，点击下方「完成并返回工作台」。
                </p>
              </div>
            )}
          </div>
        ) : null}
      </div>
    </AegisModal>
  );
}
