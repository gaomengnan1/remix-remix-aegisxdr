import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  MousePointerClick,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Waypoints,
  X,
} from 'lucide-react';
import { DrillLevel, NetworkAsset, NetworkZone } from '../types/topology';
import { ViewKey } from '../types/threeView';

interface CosmicGuideAssistantProps {
  leftDrawerOpen: boolean;
  activeView: ViewKey;
  drillLevel: DrillLevel;
  zones: NetworkZone[];
  assets: NetworkAsset[];
  highRiskCount: number;
  replayNonce: number;
  onDrillZone: (zoneId: string) => void;
  onDrillIp: (assetId: string) => void;
  onChangeView: (view: ViewKey) => void;
  onResetGlobal: () => void;
}

const GUIDE_SEEN_KEY = 'aegis_cosmic_guide_seen_v2';

export const CosmicGuideAssistant: React.FC<CosmicGuideAssistantProps> = ({
  leftDrawerOpen,
  activeView,
  drillLevel,
  assets,
  highRiskCount,
  replayNonce,
  onDrillIp,
  onChangeView,
  onResetGlobal,
}) => {
  const [mode, setMode] = useState<'tour' | 'insight' | 'minimized'>(() => {
    try {
      const seen = window.localStorage.getItem(GUIDE_SEEN_KEY);
      return seen === '1' ? 'insight' : 'tour';
    } catch {
      return 'tour';
    }
  });
  const [stepIndex, setStepIndex] = useState(0);

  // Replay tour from Step 1 when user clicks "操作指引" in the top bar
  useEffect(() => {
    if (replayNonce > 0) {
      setStepIndex(0);
      setMode('tour');
      onResetGlobal();
      onChangeView('view1');
    }
  }, [replayNonce, onChangeView, onResetGlobal]);

  const topRiskAsset = useMemo(() => {
    if (assets.length === 0) return null;
    return [...assets].sort((a, b) => {
      const scoreDiff = (b.rawRiskScore ?? 0) - (a.rawRiskScore ?? 0);
      if (scoreDiff !== 0) return scoreDiff;
      return b.vulnerabilities.length - a.vulnerabilities.length;
    })[0];
  }, [assets]);

  const markGuideSeen = () => {
    try {
      window.localStorage.setItem(GUIDE_SEEN_KEY, '1');
    } catch {
      // ignore storage errors
    }
  };

  const finishTour = () => {
    markGuideSeen();
    setMode('insight');
  };

  const minimizeBubble = () => {
    markGuideSeen();
    setMode('minimized');
  };

  const goToStep = (idx: number) => {
    setStepIndex(idx);
    if (idx === 0) {
      onChangeView('view1');
    } else if (idx === 1) {
      onChangeView('view2');
    } else if (idx === 2) {
      onChangeView('view3');
    }
  };

  const steps = useMemo(
    () => [
      {
        badge: '图一 · 无流量视角（全网可达）',
        headline: '没有流量数据时，这里看什么？',
        desc: '展示各安全区的高危漏洞主机，以及按网络连通性算出的“理论上可能打通的风险面”。适合先摸清高危漏洞集中在哪，还能模拟导入防火墙规则看隔离效果。',
        highlights: [
          { label: '亮色光晕', text: '存在严重/高危漏洞的重点主机' },
          { label: '点击主机', text: '展开它理论上能波及的潜在风险路径' },
        ],
        ctaLabel: '下一步：看有流量能干嘛',
        onCta: () => goToStep(1),
        icon: Waypoints,
        accentCls: 'text-amber-300',
      },
      {
        badge: '图二 · 有流量视角（真实访问）',
        headline: '接入真实流量后，这里能干什么？',
        desc: '把旁路与 Agent 采集到的真实互访画出来。你可以排查异常暴露面，直接对每条访问点「允许」放行或「拒绝」拦截，把多余通道逐步收敛掉。',
        highlights: [
          { label: '暴露面排查', text: '快速找出被过多来源访问的运维/数据库端口' },
          { label: '允许 / 拒绝', text: '人工确认合理业务，拦掉异常访问并记录变化' },
        ],
        ctaLabel: '下一步：看实际策略干嘛',
        onCta: () => goToStep(2),
        icon: ShieldAlert,
        accentCls: 'text-cyan-300',
      },
      {
        badge: '图三 · 策略生效视角（实际策略可达）',
        headline: '实际策略都是干什么的？',
        desc: '用来把微隔离与防火墙规则真正落地：给端口配白名单、单条黑名单或 ALL 兜底护罩。所有改动先做「模拟预览」，确认不误断业务再二次确认正式下发。',
        highlights: [
          { label: '草稿模拟', text: '下发前先在图上预览最终可达范围与防护罩' },
          { label: '安全闭环', text: '自动按真实 Agent 状态校验，支持随时回看历史版本' },
        ],
        ctaLabel: '下一步：怎么操作大屏',
        onCta: () => setStepIndex(3),
        icon: ShieldCheck,
        accentCls: 'text-emerald-300',
      },
      {
        badge: '上手指引 · 3 秒学会操作',
        headline: '了解完三个视图，试试这样逛大屏',
        desc: '现在你可以自由探索全局星图，或点下面按钮让我直接带你定位当前风险最高的主机。',
        highlights: [
          { label: '拖拽 / 滚轮', text: '按住左键旋转 3D 视角，滚轮缩放远近' },
          { label: '点击下钻', text: '逐级点击进入：区域 → 网段 → 具体 IP → 端口' },
          { label: '右侧抽屉', text: '查看端口漏洞、访问关系，并一键配白名单 / ALL 兜底' },
        ],
        ctaLabel: topRiskAsset ? `定位高危主机 ${topRiskAsset.ip}` : '开始自由探索',
        onCta: () => {
          finishTour();
          if (topRiskAsset) onDrillIp(topRiskAsset.id);
        },
        icon: MousePointerClick,
        accentCls: 'text-indigo-300',
      },
    ],
    [topRiskAsset, onDrillIp, onChangeView]
  );

  const currentStep = steps[stepIndex] ?? steps[0];
  const StepIcon = currentStep.icon;

  const viewHint =
    activeView === 'view1'
      ? '当前在「图一 · 无流量理论风险面」'
      : activeView === 'view2'
      ? '当前在「图二 · 真实访问治理」'
      : '当前在「图三 · 实际策略可达」';

  const leftOffsetClass = leftDrawerOpen ? 'left-[348px]' : 'left-4';

  return (
    <div
      className={`pointer-events-none fixed bottom-4 z-20 flex items-end gap-2 transition-all duration-300 ${leftOffsetClass}`}
    >
      {/* Animated LanXiaoHu on Glowing Holographic Pedestal */}
      <div className="pointer-events-auto relative flex flex-col items-center">
        {/* Speech Bubble Floating Above-Right */}
        {mode !== 'minimized' && (
          <div className="absolute bottom-[118px] left-[18px] w-[340px] max-w-[calc(100vw-32px)] sm:left-[68px] sm:w-[356px]">
            {/* Top Tag Pill */}
            <div className="mb-[-10px] ml-3 inline-flex items-center gap-1.5 rounded-full border border-indigo-400/45 bg-[#101736]/95 px-3 py-1 text-[11px] font-semibold text-indigo-100 shadow-[0_0_20px_rgba(99,102,241,0.35)] backdrop-blur-md">
              <span className="flex h-4 w-4 items-center justify-center rounded-full bg-gradient-to-br from-amber-400 to-orange-500 text-[9px] text-slate-950">
                <Sparkles className="h-2.5 w-2.5" />
              </span>
              <span>{mode === 'tour' ? '新手指引 · 澜小弧' : '风险指引 · 澜小弧'}</span>
              {mode === 'tour' && (
                <span className="ml-1 rounded bg-indigo-500/30 px-1.5 py-0.2 font-mono text-[10px] text-indigo-200">
                  {stepIndex + 1}/{steps.length}
                </span>
              )}
            </div>

            {/* Glass Card Body */}
            <div className="relative rounded-2xl border border-indigo-400/35 bg-[#0c122a]/92 px-4 pb-3.5 pt-5 text-slate-100 shadow-[0_14px_42px_rgba(15,23,66,0.78)] backdrop-blur-xl">
              <button
                type="button"
                onClick={minimizeBubble}
                title="收起气泡"
                aria-label="收起风险指引气泡"
                className="absolute right-2.5 top-2.5 rounded-lg p-1 text-slate-400 transition hover:bg-slate-800/80 hover:text-white cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>

              {mode === 'tour' ? (
                <div className="space-y-2.5">
                  <div className={`flex items-center gap-1.5 text-[11px] font-semibold ${currentStep.accentCls}`}>
                    <StepIcon className="h-3.5 w-3.5 shrink-0" />
                    <span>{currentStep.badge}</span>
                  </div>

                  <div className="pr-4 text-[14px] font-semibold leading-snug text-white">
                    {currentStep.headline}
                  </div>

                  <div className="text-[11.5px] leading-relaxed text-slate-300">
                    {currentStep.desc}
                  </div>

                  {/* Scannable Key Points */}
                  <div className="space-y-1.5 rounded-xl border border-slate-700/60 bg-slate-950/60 px-2.5 py-2">
                    {currentStep.highlights.map((item) => (
                      <div key={item.label} className="flex items-start gap-2 text-[10.5px] leading-snug">
                        <span className="mt-0.5 shrink-0 rounded bg-indigo-500/20 px-1.5 py-0.5 font-medium text-indigo-200">
                          {item.label}
                        </span>
                        <span className="text-slate-300">{item.text}</span>
                      </div>
                    ))}
                  </div>

                  {/* Stepper Dots + Navigation */}
                  <div className="flex items-center justify-between gap-2 pt-1">
                    <div className="flex items-center gap-1">
                      {steps.map((_, idx) => (
                        <button
                          key={idx}
                          type="button"
                          onClick={() => goToStep(idx)}
                          aria-label={`跳到第 ${idx + 1} 步`}
                          className={`h-1.5 rounded-full transition-all cursor-pointer ${
                            idx === stepIndex
                              ? 'w-4 bg-cyan-400'
                              : idx < stepIndex
                              ? 'w-1.5 bg-indigo-400/70'
                              : 'w-1.5 bg-slate-600'
                          }`}
                        />
                      ))}
                    </div>

                    <div className="flex items-center gap-1.5">
                      {stepIndex > 0 ? (
                        <button
                          type="button"
                          onClick={() => goToStep(stepIndex - 1)}
                          className="inline-flex items-center gap-0.5 rounded-lg border border-slate-700/70 px-2 py-1 text-[10.5px] text-slate-300 hover:border-slate-500 hover:text-white cursor-pointer"
                        >
                          <ArrowLeft className="h-3 w-3" />
                          上一步
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={finishTour}
                          className="rounded-lg px-2 py-1 text-[10.5px] text-slate-400 hover:text-slate-200 cursor-pointer"
                        >
                          跳过
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={currentStep.onCta}
                        className="inline-flex items-center gap-1 rounded-full bg-gradient-to-r from-indigo-500 to-cyan-500 px-3 py-1 text-[11px] font-semibold text-white shadow-[0_0_16px_rgba(56,189,248,0.35)] transition hover:brightness-110 cursor-pointer"
                      >
                        <span>{currentStep.ctaLabel}</span>
                        <ArrowRight className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                </div>
              ) : (
                /* Live Risk Insight Mode */
                <div className="space-y-2">
                  <div className="text-[10.5px] font-medium text-cyan-300/90">{viewHint}</div>
                  <div className="pr-5 text-[14px] font-semibold leading-snug text-white">
                    当前监控到{' '}
                    <span className="font-mono text-[16px] font-bold text-amber-300">
                      {highRiskCount}
                    </span>{' '}
                    台高危资产
                  </div>
                  <div className="flex items-end justify-between gap-2.5">
                    <div className="text-[11.5px] leading-relaxed text-slate-300">
                      {topRiskAsset ? (
                        <>
                          建议优先排查{' '}
                          <span className="font-mono font-semibold text-cyan-200">
                            {topRiskAsset.ip}
                          </span>
                          ，开放{' '}
                          <span className="font-mono text-white">{topRiskAsset.ports.length}</span>{' '}
                          个端口、存在{' '}
                          <span className="font-mono text-rose-300">
                            {topRiskAsset.vulnerabilities.length}
                          </span>{' '}
                          个漏洞。
                        </>
                      ) : (
                        '点击任意安全区域或主机节点，即可展开详情与访问路径。'
                      )}
                    </div>
                    {topRiskAsset && (
                      <button
                        type="button"
                        onClick={() => onDrillIp(topRiskAsset.id)}
                        title={`定位高危主机 ${topRiskAsset.ip}`}
                        aria-label={`定位高危主机 ${topRiskAsset.ip}`}
                        className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-indigo-400/55 bg-indigo-500/25 text-indigo-100 shadow-[0_0_16px_rgba(99,102,241,0.45)] transition hover:bg-indigo-500/45 hover:scale-105 cursor-pointer"
                      >
                        <ArrowRight className="h-4 w-4" />
                      </button>
                    )}
                  </div>

                  <div className="flex items-center justify-between border-t border-slate-700/50 pt-2 text-[10.5px]">
                    <span className="text-slate-400">
                      {drillLevel === 'global'
                        ? '左键拖拽旋转 · 点击区域下钻'
                        : '点顶部面包屑可返回上一级'}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        onResetGlobal();
                        goToStep(0);
                        setMode('tour');
                      }}
                      className="inline-flex shrink-0 items-center gap-1 text-cyan-300 hover:text-cyan-200 cursor-pointer"
                    >
                      <RotateCcw className="h-3 w-3" />
                      重新看指引
                    </button>
                  </div>
                </div>
              )}

              {/* Speech Bubble Tail Pointer */}
              <div className="absolute -bottom-[7px] left-7 h-3.5 w-3.5 rotate-45 border-b border-r border-indigo-400/35 bg-[#0c122a]" />
            </div>
          </div>
        )}

        {/* Animated Mascot + Holographic Ring Pedestal */}
        <button
          type="button"
          onClick={() => setMode((prev) => (prev === 'minimized' ? 'insight' : 'minimized'))}
          title={mode === 'minimized' ? '点击唤醒澜小弧风险指引' : '点击收起气泡'}
          className="group relative flex flex-col items-center focus:outline-none cursor-pointer"
        >
          {/* Subtle Ambient Glow Behind Mascot */}
          <div className="pointer-events-none absolute bottom-3 h-24 w-24 rounded-full bg-cyan-500/18 blur-2xl transition-opacity group-hover:opacity-100" />

          {/* User's Animated LanXiaoHu Hologram GIF */}
          <img
            src="/assets/aistudio/___________62ebed0a.gif"
            alt="澜小弧全息指引助手"
            draggable={false}
            className="relative z-10 h-[108px] w-[108px] object-contain mix-blend-screen transition-transform duration-300 group-hover:scale-105"
          />

          {/* Holographic Pedestal Rings */}
          <div className="relative -mt-3.5 flex items-center justify-center">
            <div className="h-5 w-24 rounded-[100%] border border-cyan-400/65 bg-cyan-500/15 shadow-[0_0_24px_rgba(34,211,238,0.55),inset_0_0_12px_rgba(99,102,241,0.5)]" />
            <div className="pointer-events-none absolute h-3 w-16 rounded-[100%] border border-indigo-300/75 bg-sky-300/20" />
            <div className="pointer-events-none absolute h-6 w-28 rounded-[100%] border border-cyan-400/25 motion-safe:animate-pulse" />
          </div>

          {mode === 'minimized' && (
            <span className="mt-1 rounded-full border border-indigo-400/40 bg-[#0c122a]/90 px-2.5 py-0.5 text-[10px] font-medium text-cyan-200 shadow-lg backdrop-blur-md transition group-hover:border-cyan-400/70 group-hover:text-white">
              风险指引 · 点我
            </span>
          )}
        </button>
      </div>
    </div>
  );
};
