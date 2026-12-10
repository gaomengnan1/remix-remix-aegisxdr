import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  ArrowRight,
  ArrowUp,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  MessageSquarePlus,
  PanelRight,
  PictureInPicture2,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import type { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';

const MASCOT_IDLE_SRC = '/assets/aistudio/ChatGPT_GIF_2026_12_10__17_09_34_3d19fcb2.gif';
const MASCOT_GREET_SRC = '/assets/aistudio/___________5045555c.gif';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  isError?: boolean;
}

interface LanXiaoHuAssistantProps {
  activePrimaryId: PrimaryMenuId;
  activeSecondaryId?: SecondaryMenuId;
  activeModuleLabel: string;
  activeSubModuleLabel?: string;
  theme: 'light' | 'dark';
}

interface QuickPromptItem {
  label: string;
  prompt: string;
  category: string;
}

function getContextualPrompts(
  primaryId: PrimaryMenuId,
  secondaryId?: SecondaryMenuId
): QuickPromptItem[] {
  if (primaryId === 'assets' && secondaryId === 'network-traffic') {
    return [
      {
        category: '访问关系',
        label: '分析 10.24.18.14 的异常外连与扫描源风险',
        prompt:
          '请分析资产 10.24.18.14 当前访问关系中的异常外连（185.220.101.47）与扫描探测源（198.51.100.23）风险，并给出优先处置建议。',
      },
      {
        category: '策略收敛',
        label: '梳理核心网关高频被访端口的收敛方案',
        prompt:
          '针对核心网关 prod-api-gw-02 (10.24.18.14) 被多源访问的 22、443、8220 等端口，请给出最小权限访问控制与收敛建议。',
      },
      {
        category: '溯源排查',
        label: '给出 185.220.101.47:2244 外连排查命令',
        prompt:
          '请给出主机排查 185.220.101.47:2244 疑似反向 SSH 隧道的 Linux 现场排查命令与遏制步骤。',
      },
    ];
  }

  if (
    (primaryId === 'assets' && secondaryId === 'vuln-list') ||
    (primaryId === 'risk' && secondaryId === 'vuln-intel')
  ) {
    return [
      {
        category: '漏洞缓解',
        label: '生成 CVE-2026-21409 的集群排查与缓解指令',
        prompt:
          '请生成 CVE-2026-21409 (Ingress-NGINX, CVSS 9.8) 的集群影响排查命令与临时缓解措施。',
      },
      {
        category: '修复排序',
        label: '按业务影响梳理高危待修复漏洞优先级',
        prompt:
          '请结合核心资产暴露面与 CVSS 评分，给出高危漏洞（含 CVE-2026-21409、CVE-2025-26465）的修复优先级建议。',
      },
      {
        category: '临时防护',
        label: '输出暂无法升级窗口期的虚拟补丁策略',
        prompt:
          '对于暂时无法立即停服升级的高危漏洞资产，如何通过网络微隔离与检测规则建立临时防护？',
      },
    ];
  }

  if (primaryId === 'incident') {
    return [
      {
        category: '事件研判',
        label: '研判 INC-2026-089 外连隧道攻击链与遏制步骤',
        prompt:
          '请研判事件 INC-2026-089（prod-api-gw-02 疑似 SSRF 读取元数据并建立 185.220.101.47:2244 反向隧道）的完整攻击链与分阶段遏制步骤。',
      },
      {
        category: '主机隔离',
        label: '生成受影响主机的现场取证与隔离清单',
        prompt:
          '针对 INC-2026-089 涉及的网关主机，请列出一份可执行的现场取证、凭证轮换与网络隔离核查清单。',
      },
      {
        category: '通报摘要',
        label: '起草一份面向管理层的应急处置进展摘要',
        prompt:
          '请帮我起草一份简洁清晰的 INC-2026-089 应急研判与处置进展汇报摘要（适合发给安全负责人）。',
      },
    ];
  }

  return [
    {
      category: '事件研判',
      label: '研判 INC-2026-089 外连隧道攻击链与遏制步骤',
      prompt: '研判 INC-2026-089 外连隧道攻击链与遏制步骤',
    },
    {
      category: '漏洞排查',
      label: '生成 CVE-2026-21409 的集群排查与缓解指令',
      prompt: '生成 CVE-2026-21409 的集群排查与缓解指令',
    },
    {
      category: '流量分析',
      label: '分析 prod-api-gw-02 的异常出向流量风险',
      prompt: '分析当前 prod-api-gw-02 (10.24.18.14) 的异常出向流量风险与封禁建议',
    },
  ];
}

function MascotAvatar({
  src,
  alt,
  className,
}: {
  src: string;
  alt: string;
  className?: string;
}) {
  const [failed, setFailed] = useState(false);

  if (failed) {
    return (
      <div
        className={`flex items-center justify-center rounded-full bg-gradient-to-br from-amber-500 to-orange-600 text-white font-semibold ${className ?? ''}`}
        aria-label={alt}
      >
        <Sparkles className="w-5 h-5" />
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      referrerPolicy="no-referrer"
      draggable={false}
      onError={() => setFailed(true)}
      className={className}
    />
  );
}

export function LanXiaoHuAssistant({
  activePrimaryId,
  activeSecondaryId,
  activeModuleLabel,
  activeSubModuleLabel,
  theme,
}: LanXiaoHuAssistantProps) {
  const prefersReducedMotion = useReducedMotion();
  const [isOpen, setIsOpen] = useState(false);
  const [isDocked, setIsDocked] = useState(false);
  const [isTucked, setIsTucked] = useState(false);
  const [isHoveringTrigger, setIsHoveringTrigger] = useState(false);
  const [dragPos, setDragPos] = useState<{ x: number; y: number } | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const bottomRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const triggerWrapRef = useRef<HTMLDivElement>(null);
  const suppressClickRef = useRef(false);

  const TRIGGER_SIZE = 108;

  const isNetworkTrafficPage =
    activePrimaryId === 'assets' && activeSecondaryId === 'network-traffic';

  const quickPrompts = useMemo(
    () => getContextualPrompts(activePrimaryId, activeSecondaryId),
    [activePrimaryId, activeSecondaryId]
  );

  const hasConversation = messages.length > 0;
  const contextLabel = activeSubModuleLabel
    ? `${activeModuleLabel} · ${activeSubModuleLabel}`
    : activeModuleLabel;

  useEffect(() => {
    if (isOpen) {
      bottomRef.current?.scrollIntoView({ behavior: prefersReducedMotion ? 'auto' : 'smooth' });
    }
  }, [messages, loading, isOpen, prefersReducedMotion]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setIsOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen]);

  useEffect(() => {
    if (!dragPos) return;
    const handleResize = () => {
      const margin = 8;
      const maxX = Math.max(margin, window.innerWidth - TRIGGER_SIZE - margin);
      const maxY = Math.max(margin, window.innerHeight - TRIGGER_SIZE - margin);
      setDragPos((prev) =>
        prev
          ? {
              x: Math.min(Math.max(margin, prev.x), maxX),
              y: Math.min(Math.max(margin, prev.y), maxY),
            }
          : null
      );
    };
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, [dragPos]);

  const handleTriggerPointerDown = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (e.button !== 0) return;
    const rect = triggerWrapRef.current?.getBoundingClientRect();
    if (!rect) return;

    const startX = e.clientX;
    const startY = e.clientY;
    const originX = rect.left;
    const originY = rect.top;
    let moved = false;

    const handleMove = (ev: PointerEvent) => {
      const dx = ev.clientX - startX;
      const dy = ev.clientY - startY;
      if (!moved && Math.hypot(dx, dy) >= 5) {
        moved = true;
        setIsDragging(true);
        setIsHoveringTrigger(false);
      }
      if (!moved) return;

      const margin = 8;
      const maxX = Math.max(margin, window.innerWidth - TRIGGER_SIZE - margin);
      const maxY = Math.max(margin, window.innerHeight - TRIGGER_SIZE - margin);
      setDragPos({
        x: Math.min(Math.max(margin, originX + dx), maxX),
        y: Math.min(Math.max(margin, originY + dy), maxY),
      });
    };

    const handleUp = () => {
      window.removeEventListener('pointermove', handleMove);
      window.removeEventListener('pointerup', handleUp);
      window.removeEventListener('pointercancel', handleUp);
      if (moved) {
        suppressClickRef.current = true;
        setIsDragging(false);
        window.setTimeout(() => {
          suppressClickRef.current = false;
        }, 60);
      }
    };

    window.addEventListener('pointermove', handleMove);
    window.addEventListener('pointerup', handleUp);
    window.addEventListener('pointercancel', handleUp);
  };

  const handleResizeTextarea = (el: HTMLTextAreaElement) => {
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 108)}px`;
  };

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1600);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const handleResetSession = () => {
    if (loading) return;
    setMessages([]);
    setInput('');
    if (textareaRef.current) {
      textareaRef.current.style.height = 'auto';
    }
  };

  const sendMessage = async (textToSend?: string) => {
    const content = (textToSend ?? input).trim();
    if (!content || loading) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content,
    };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    if (!textToSend) {
      setInput('');
      if (textareaRef.current) {
        textareaRef.current.style.height = 'auto';
      }
    }
    setLoading(true);

    try {
      const resp = await fetch('/api/ai-assistant', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          messages: nextHistory
            .filter((m) => !m.isError)
            .map((m) => ({ role: m.role, content: m.content })),
          context: {
            activeModule: activeModuleLabel,
            activeSubModule: activeSubModuleLabel,
          },
        }),
      });

      const data = (await resp.json()) as { reply?: string; error?: string };
      if (!resp.ok || !data.reply) {
        throw new Error(data.error || `请求失败 (${resp.status})`);
      }

      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: data.reply!,
        },
      ]);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : '请求异常，请稍后重试';
      setMessages((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          role: 'assistant',
          content: msg,
          isError: true,
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const isDark = theme === 'dark';
  const isOnLeftHalf =
    dragPos !== null &&
    typeof window !== 'undefined' &&
    dragPos.x + TRIGGER_SIZE / 2 < window.innerWidth / 2;

  return (
    <>
      {/* 1. 收起态：右下角常驻 澜小弧 悬浮入口（支持自由拖拽与贴边轻收） */}
      <AnimatePresence>
        {!isOpen && (
          <motion.div
            ref={triggerWrapRef}
            key="lanxiaohu-trigger"
            initial={prefersReducedMotion ? { opacity: 1 } : { opacity: 0, scale: 0.9, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.88, y: 10 }}
            transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            style={
              !isTucked && dragPos
                ? { left: dragPos.x, top: dragPos.y }
                : undefined
            }
            className={`fixed z-40 ${
              isTucked
                ? isNetworkTrafficPage
                  ? 'bottom-14 right-0'
                  : 'bottom-6 right-0'
                : dragPos
                  ? ''
                  : isNetworkTrafficPage
                    ? 'bottom-14 right-5 transition-[bottom,right] duration-200'
                    : 'bottom-6 right-6 transition-[bottom,right] duration-200'
            }`}
          >
            {isTucked ? (
              <button
                type="button"
                onClick={() => setIsTucked(false)}
                aria-label="展开澜小弧入口"
                title="展开澜小弧"
                className={`group flex items-center gap-1 pl-2 pr-1.5 py-2 rounded-l-2xl border border-r-0 shadow-lg cursor-pointer transition-transform duration-150 hover:-translate-x-0.5 ${
                  isDark
                    ? 'bg-[#171C2E] border-violet-400/25 text-slate-200'
                    : 'bg-white border-slate-200 text-slate-700'
                }`}
              >
                <ChevronLeft className="w-3.5 h-3.5 text-violet-500" />
                <MascotAvatar
                  src={MASCOT_IDLE_SRC}
                  alt="澜小弧"
                  className="w-9 h-9 object-contain -scale-x-100"
                />
              </button>
            ) : (
              <div
                className="relative flex items-center"
                onMouseEnter={() => {
                  if (!isDragging) setIsHoveringTrigger(true);
                }}
                onMouseLeave={() => setIsHoveringTrigger(false)}
              >
                {/* 悬停问候气泡（自动随屏幕左右半区切换方向） */}
                <AnimatePresence>
                  {isHoveringTrigger && !isDragging && (
                    <motion.div
                      initial={
                        prefersReducedMotion
                          ? { opacity: 1 }
                          : { opacity: 0, x: isOnLeftHalf ? -8 : 8, scale: 0.96 }
                      }
                      animate={{ opacity: 1, x: 0, scale: 1 }}
                      exit={
                        prefersReducedMotion
                          ? { opacity: 0 }
                          : { opacity: 0, x: isOnLeftHalf ? -6 : 6, scale: 0.96 }
                      }
                      transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
                      className={`pointer-events-none absolute whitespace-nowrap rounded-xl border px-3 py-2 text-[12px] shadow-lg ${
                        isOnLeftHalf ? 'left-[calc(100%+10px)]' : 'right-[calc(100%+10px)]'
                      } ${
                        isDark
                          ? 'bg-[#171C2E] border-violet-400/30 text-slate-100'
                          : 'bg-white border-slate-200/95 text-slate-800'
                      }`}
                    >
                      <div className="font-semibold leading-tight">Hi，我是澜小弧</div>
                      <div
                        className={`mt-0.5 text-[11px] leading-tight ${
                          isDark ? 'text-slate-400' : 'text-slate-500'
                        }`}
                      >
                        点击提问 · 按住可拖拽
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>

                {/* 贴边收起迷你按钮（悬停显现，避免遮挡业务区域） */}
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setIsTucked(true);
                    setIsHoveringTrigger(false);
                  }}
                  aria-label="贴边收起澜小弧"
                  title="贴边收起"
                  className={`absolute -top-1 -right-0.5 z-10 w-5 h-5 rounded-full border flex items-center justify-center transition-opacity duration-150 cursor-pointer ${
                    isHoveringTrigger && !isDragging
                      ? 'opacity-100'
                      : 'opacity-0 pointer-events-none'
                  } ${
                    isDark
                      ? 'bg-slate-800 border-slate-600 text-slate-300 hover:text-white'
                      : 'bg-white border-slate-200 text-slate-500 hover:text-slate-800 shadow-xs'
                  }`}
                >
                  <ChevronRight className="w-3 h-3" />
                </button>

                {/* 主触发按钮：无背景框透明小狐狸（支持自由拖拽，尺寸清晰放大，镜像朝向内侧） */}
                <button
                  type="button"
                  onPointerDown={handleTriggerPointerDown}
                  onClick={() => {
                    if (suppressClickRef.current) return;
                    setIsOpen(true);
                    setIsHoveringTrigger(false);
                  }}
                  aria-label="打开智能安全助手 澜小弧（按住可拖拽位置）"
                  className={`group relative flex flex-col items-center select-none touch-none focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-500 rounded-2xl ${
                    isDragging ? 'cursor-grabbing' : 'cursor-grab'
                  }`}
                >
                  <span
                    className={`inline-flex items-center justify-center transition-transform duration-200 ease-out ${
                      isDragging
                        ? 'scale-[1.06]'
                        : 'group-hover:-translate-y-1 group-hover:scale-[1.05]'
                    }`}
                  >
                    <MascotAvatar
                      src={isHoveringTrigger && !isDragging ? MASCOT_GREET_SRC : MASCOT_IDLE_SRC}
                      alt="澜小弧智能助手"
                      className={`w-[108px] h-[108px] object-contain drop-shadow-[0_10px_18px_rgba(15,23,42,0.2)] ${
                        isOnLeftHalf ? '' : '-scale-x-100'
                      }`}
                    />
                  </span>
                </button>
              </div>
            )}
          </motion.div>
        )}
      </AnimatePresence>

      {/* 2. 展开态：右下角悬浮式 / 右侧停靠式 澜小弧 助手面板 */}
      <AnimatePresence>
        {isOpen && (
          <motion.aside
            key="lanxiaohu-panel"
            aria-label="澜小弧智能安全助手"
            initial={
              prefersReducedMotion
                ? { opacity: 1 }
                : { opacity: 0, y: 18, scale: 0.96 }
            }
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={
              prefersReducedMotion
                ? { opacity: 0 }
                : { opacity: 0, y: 14, scale: 0.96 }
            }
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            className={`fixed z-50 flex flex-col overflow-hidden border ${
              isDocked
                ? 'top-3 bottom-3 right-3 w-[min(420px,calc(100vw-24px))] rounded-[20px]'
                : 'bottom-5 right-5 w-[min(404px,calc(100vw-28px))] h-[min(670px,calc(100vh-100px))] rounded-[22px]'
            } ${
              isDark
                ? 'bg-[#121726] border-slate-700/80 text-slate-100 shadow-[0_24px_64px_-12px_rgba(0,0,0,0.72)]'
                : 'bg-white border-slate-200/95 text-slate-900 shadow-[0_20px_56px_-12px_rgba(15,23,42,0.22)]'
            }`}
          >
            {/* 顶部柔和淡紫氛围背景（参考腾讯云 KiKi 卡片顶部轻雾光） */}
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 top-0 h-44"
              style={{
                background: isDark
                  ? 'radial-gradient(ellipse 90% 80% at 50% 0%, rgba(124, 58, 237, 0.22) 0%, rgba(56, 189, 248, 0.06) 45%, rgba(18, 23, 38, 0) 100%)'
                  : 'radial-gradient(ellipse 95% 85% at 40% 0%, rgba(224, 215, 255, 0.68) 0%, rgba(224, 242, 254, 0.32) 48%, rgba(255, 255, 255, 0) 100%)',
              }}
            />

            {/* 顶部精简操作栏 */}
            <header className="relative z-10 shrink-0 px-4 pt-3.5 pb-2 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                {hasConversation ? (
                  <>
                    <MascotAvatar
                      src={MASCOT_IDLE_SRC}
                      alt="澜小弧"
                      className="w-8 h-8 object-contain shrink-0"
                    />
                    <div className="min-w-0">
                      <div className="text-[13.5px] font-semibold leading-tight truncate">
                        澜小弧
                      </div>
                      <div
                        className={`text-[11px] leading-tight truncate ${
                          isDark ? 'text-slate-400' : 'text-slate-500'
                        }`}
                      >
                        {contextLabel}
                      </div>
                    </div>
                  </>
                ) : (
                  <span
                    className={`text-[11.5px] truncate ${
                      isDark ? 'text-slate-400' : 'text-slate-500'
                    }`}
                  >
                    当前上下文 · {contextLabel}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-0.5 shrink-0">
                <button
                  type="button"
                  onClick={handleResetSession}
                  disabled={!hasConversation || loading}
                  title="新建对话"
                  aria-label="新建对话"
                  className={`p-2 rounded-lg transition-colors cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed ${
                    isDark
                      ? 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/80'
                      : 'text-slate-500 hover:text-slate-900 hover:bg-slate-900/5'
                  }`}
                >
                  <MessageSquarePlus className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={() => setIsDocked((prev) => !prev)}
                  title={isDocked ? '切换为悬浮卡片' : '切换为右侧全高展开'}
                  aria-label={isDocked ? '切换为悬浮卡片' : '切换为右侧全高展开'}
                  className={`p-2 rounded-lg transition-colors cursor-pointer ${
                    isDark
                      ? 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/80'
                      : 'text-slate-500 hover:text-slate-900 hover:bg-slate-900/5'
                  }`}
                >
                  {isDocked ? (
                    <PictureInPicture2 className="w-4 h-4" />
                  ) : (
                    <PanelRight className="w-4 h-4" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setIsOpen(false)}
                  title="收起为右下角图标"
                  aria-label="关闭澜小弧"
                  className={`p-2 rounded-lg transition-colors cursor-pointer ${
                    isDark
                      ? 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/80'
                      : 'text-slate-500 hover:text-slate-900 hover:bg-slate-900/5'
                  }`}
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </header>

            {/* 主内容区：欢迎引导态 / 多轮对话流 */}
            <div className="relative z-10 flex-1 min-h-0 overflow-y-auto workspace-scroll px-5 py-3">
              {!hasConversation ? (
                <div className="pt-3 pb-2 flex flex-col">
                  {/* 无底框透明小狐狸形象 */}
                  <MascotAvatar
                    src={MASCOT_GREET_SRC}
                    alt="澜小弧打招呼"
                    className="w-[92px] h-[92px] object-contain drop-shadow-[0_6px_12px_rgba(15,23,42,0.14)]"
                  />

                  {/* 问候主标题 */}
                  <h2
                    className={`mt-4 text-[21px] font-bold leading-[1.35] tracking-tight text-balance ${
                      isDark ? 'text-white' : 'text-slate-900'
                    }`}
                  >
                    Hi，我是安全助手 澜小弧 ~
                    <br />
                    欢迎随时提问
                  </h2>

                  <p
                    className={`mt-2 text-[12.5px] leading-relaxed ${
                      isDark ? 'text-slate-400' : 'text-slate-500'
                    }`}
                  >
                    支持威胁告警研判、漏洞排查指令生成与访问关系风险分析，帮你快速定位并处置安全问题。
                  </p>

                  {/* 场景化快捷提问列表（复刻参考图清爽卡片行 + 右箭头） */}
                  <div className="mt-5 space-y-2.5">
                    {quickPrompts.map((item) => (
                      <button
                        key={item.label}
                        type="button"
                        disabled={loading}
                        onClick={() => sendMessage(item.prompt)}
                        className={`group w-full flex items-center justify-between gap-3 rounded-2xl border px-3.5 py-3 text-left transition-all duration-150 cursor-pointer disabled:opacity-50 ${
                          isDark
                            ? 'bg-slate-800/65 border-slate-700/80 hover:border-violet-400/60 hover:bg-slate-800 text-slate-100'
                            : 'bg-white border-slate-200/90 hover:border-violet-300 hover:bg-violet-50/40 text-slate-800 shadow-[0_2px_8px_rgba(15,23,42,0.03)]'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <Sparkles
                            className={`w-4 h-4 shrink-0 ${
                              isDark ? 'text-violet-400' : 'text-violet-600'
                            }`}
                          />
                          <span className="text-[13px] font-medium leading-snug truncate">
                            {item.label}
                          </span>
                        </div>
                        <ArrowRight
                          className={`w-4 h-4 shrink-0 transition-transform duration-150 group-hover:translate-x-0.5 ${
                            isDark
                              ? 'text-slate-500 group-hover:text-violet-300'
                              : 'text-slate-400 group-hover:text-violet-600'
                          }`}
                        />
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="space-y-4 py-1">
                  {messages.map((m) => (
                    <div
                      key={m.id}
                      className={`flex gap-2.5 ${
                        m.role === 'user' ? 'justify-end' : 'justify-start items-start'
                      }`}
                    >
                      {m.role === 'assistant' && (
                        <MascotAvatar
                          src={MASCOT_IDLE_SRC}
                          alt="澜小弧"
                          className="w-8 h-8 mt-0.5 object-contain shrink-0"
                        />
                      )}

                      <div className={`max-w-[84%] ${m.role === 'user' ? '' : 'space-y-1.5'}`}>
                        <div
                          className={`rounded-2xl px-3.5 py-2.5 text-[13px] leading-relaxed whitespace-pre-wrap break-words ${
                            m.role === 'user'
                              ? 'bg-violet-600 text-white rounded-br-md'
                              : m.isError
                                ? isDark
                                  ? 'bg-rose-950/60 border border-rose-800/70 text-rose-200 rounded-tl-md'
                                  : 'bg-rose-50 border border-rose-200 text-rose-700 rounded-tl-md'
                                : isDark
                                  ? 'bg-slate-800/90 border border-slate-700/70 text-slate-100 rounded-tl-md'
                                  : 'bg-slate-50 border border-slate-200/80 text-slate-800 rounded-tl-md'
                          }`}
                        >
                          {m.isError && (
                            <span className="inline-flex items-center gap-1 font-medium mr-1.5">
                              <ShieldAlert className="w-3.5 h-3.5 inline shrink-0" />
                              提示：
                            </span>
                          )}
                          {m.content}
                        </div>

                        {m.role === 'assistant' && !m.isError && (
                          <div className="flex items-center gap-2 pl-1">
                            <button
                              type="button"
                              onClick={() => handleCopy(m.id, m.content)}
                              className={`inline-flex items-center gap-1 text-[11px] transition-colors cursor-pointer ${
                                isDark
                                  ? 'text-slate-500 hover:text-slate-300'
                                  : 'text-slate-400 hover:text-slate-700'
                              }`}
                            >
                              {copiedId === m.id ? (
                                <>
                                  <Check className="w-3 h-3 text-emerald-500" />
                                  已复制
                                </>
                              ) : (
                                <>
                                  <Copy className="w-3 h-3" />
                                  复制建议
                                </>
                              )}
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  ))}

                  {loading && (
                    <div className="flex items-start gap-2.5">
                      <MascotAvatar
                        src={MASCOT_IDLE_SRC}
                        alt="澜小弧思考中"
                        className="w-8 h-8 mt-0.5 object-contain shrink-0"
                      />
                      <div
                        className={`rounded-2xl rounded-tl-md border px-3.5 py-2.5 text-[12.5px] ${
                          isDark
                            ? 'bg-slate-800/80 border-slate-700/70 text-slate-300'
                            : 'bg-slate-50 border-slate-200/80 text-slate-600'
                        }`}
                      >
                        澜小弧正在结合「{contextLabel}」分析研判...
                      </div>
                    </div>
                  )}
                  <div ref={bottomRef} />
                </div>
              )}
            </div>

            {/* 底部输入框区（圆角高亮边框输入卡片） */}
            <div className="relative z-10 shrink-0 px-4 pt-2 pb-4">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  sendMessage();
                }}
                className={`rounded-2xl border p-2.5 transition-all duration-150 ${
                  isDark
                    ? 'bg-[#171D30] border-slate-700 focus-within:border-violet-400 focus-within:ring-2 focus-within:ring-violet-500/20'
                    : 'bg-white border-slate-200/95 focus-within:border-violet-500 focus-within:ring-2 focus-within:ring-violet-500/15 shadow-[0_2px_12px_rgba(15,23,42,0.04)]'
                }`}
              >
                <textarea
                  ref={textareaRef}
                  rows={2}
                  value={input}
                  onChange={(e) => {
                    setInput(e.target.value);
                    handleResizeTextarea(e.target);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault();
                      sendMessage();
                    }
                  }}
                  placeholder="问问澜小弧，例如：分析当前异常外连或生成排查命令..."
                  className={`w-full resize-none bg-transparent px-1 text-[13px] leading-relaxed focus:outline-none ${
                    isDark
                      ? 'text-slate-100 placeholder:text-slate-500'
                      : 'text-slate-900 placeholder:text-slate-400'
                  }`}
                />

                <div className="mt-1.5 flex items-center justify-between gap-2 px-1">
                  <span
                    className={`text-[11px] truncate ${
                      isDark ? 'text-slate-500' : 'text-slate-400'
                    }`}
                  >
                    Enter 发送 · Shift+Enter 换行
                  </span>

                  <button
                    type="submit"
                    disabled={!input.trim() || loading}
                    aria-label="发送消息"
                    className="w-8 h-8 rounded-xl bg-violet-600 hover:bg-violet-700 disabled:opacity-40 disabled:cursor-not-allowed text-white flex items-center justify-center transition-colors cursor-pointer shrink-0"
                  >
                    <ArrowUp className="w-4 h-4" />
                  </button>
                </div>
              </form>
            </div>
          </motion.aside>
        )}
      </AnimatePresence>
    </>
  );
}
