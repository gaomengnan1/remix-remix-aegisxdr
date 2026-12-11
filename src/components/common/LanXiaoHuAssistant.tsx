import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  ArrowRight,
  ArrowUp,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Lightbulb,
  Loader2,
  Maximize2,
  MessageSquarePlus,
  ShieldAlert,
  Sparkles,
  Square,
  Wrench,
  X,
} from 'lucide-react';
import type { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import {
  MASCOT_GREET_SRC,
  MASCOT_IDLE_SRC,
  buildSimulatedResponsePlan,
  createSeedSessions,
  type ChatMessage,
  type ChatSession,
  type ToolCallRecord,
} from './lanxiaohu/agentCatalog';
import { MarkdownMessage } from './lanxiaohu/MarkdownMessage';
import {
  LanXiaoHuFullscreenView,
  UserChatAvatar,
} from './lanxiaohu/LanXiaoHuFullscreenView';

const HISTORY_STORAGE_KEY = 'aegis-lanxiaohu-history-v3';
const LEGACY_KEYS = ['aegis-lanxiaohu-history-v2', 'aegis-lanxiaohu-history'];

function loadStoredSessions(): ChatSession[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as ChatSession[];
      if (Array.isArray(parsed) && parsed.length > 0) {
        return parsed.filter(
          (item) => item && typeof item.id === 'string' && Array.isArray(item.messages)
        );
      }
    }

    const seeds = createSeedSessions(Date.now());
    for (const key of LEGACY_KEYS) {
      const legacyRaw = window.localStorage.getItem(key);
      if (!legacyRaw) continue;
      const legacyParsed = JSON.parse(legacyRaw) as ChatSession[];
      if (Array.isArray(legacyParsed)) {
        const userCustom = legacyParsed.filter(
          (item) =>
            item &&
            typeof item.id === 'string' &&
            !item.id.startsWith('seed-') &&
            Array.isArray(item.messages) &&
            item.messages.length > 0
        );
        if (userCustom.length > 0) {
          return [...userCustom, ...seeds];
        }
      }
    }
    return seeds;
  } catch {
    return createSeedSessions(Date.now());
  }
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
}

function getContextualPrompts(
  primaryId: PrimaryMenuId,
  secondaryId?: SecondaryMenuId
): QuickPromptItem[] {
  if (primaryId === 'assets' && secondaryId === 'network-traffic') {
    return [
      {
        label: '分析 10.24.18.14 攻击面与异常外连风险',
        prompt: '请按 IP 10.24.18.14 做攻击面风险分析并输出风险报告。',
      },
      {
        label: '统计当前平台资产概况与 Agent 覆盖率',
        prompt: '请统计当前平台资产概况，包含来源分布、安全域与 Agent 覆盖情况。',
      },
      {
        label: '排查异常外连与 CVE-2026-21409 只读命令',
        prompt: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。',
      },
    ];
  }

  if (
    (primaryId === 'assets' && secondaryId === 'vuln-list') ||
    (primaryId === 'risk' && secondaryId === 'vuln-intel')
  ) {
    return [
      {
        label: '按剧本排查 CVE-2026-21409 只读核验命令',
        prompt: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。',
      },
      {
        label: '按受影响指纹匹配资产（区分未装 Agent）',
        prompt: '请做漏洞情报受影响分析，区分已确认受影响与未装 Agent 资产。',
      },
      {
        label: '根据两高一弱风险数据生成治理方案和 HTML 报告',
        prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。',
      },
    ];
  }

  if (primaryId === 'incident') {
    return [
      {
        label: '研判 10.24.18.14 外连隧道攻击链与遏制步骤',
        prompt: '请按 IP 10.24.18.14 做攻击面风险分析并输出风险报告。',
      },
      {
        label: '生成受影响主机的只读现场核验命令',
        prompt: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。',
      },
      {
        label: '输出可导出的风险治理 HTML 报告',
        prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。',
      },
    ];
  }

  return [
    {
      label: '统计当前平台资产概况与 Agent 覆盖率',
      prompt: '请统计当前平台资产概况，包含来源分布、安全域与 Agent 覆盖情况。',
    },
    {
      label: '根据两高一弱风险数据生成治理方案和 HTML 报告',
      prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。',
    },
    {
      label: '按剧本生成 CVE-2026-21409 只读核验命令',
      prompt: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。',
    },
  ];
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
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
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [isTucked, setIsTucked] = useState(false);
  const [isHoveringTrigger, setIsHoveringTrigger] = useState(false);
  const [dragPos, setDragPos] = useState<{ x: number; y: number } | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [sessions, setSessions] = useState<ChatSession[]>(() => loadStoredSessions());
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeSessionIdRef = useRef<string | null>(null);
  const streamTokenRef = useRef(0);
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

  const latestAssistantMsg = useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i -= 1) {
      if (messages[i].role === 'assistant' && !messages[i].isError) {
        return messages[i];
      }
    }
    return null;
  }, [messages]);

  const floatingSuggestions =
    !loading && latestAssistantMsg && !latestAssistantMsg.isStreaming
      ? (latestAssistantMsg.suggestions ?? []).slice(0, 3)
      : [];

  useEffect(() => {
    if (isOpen) {
      bottomRef.current?.scrollIntoView({
        behavior: prefersReducedMotion || loading ? 'auto' : 'smooth',
      });
    }
  }, [messages, loading, isOpen, isFullscreen, prefersReducedMotion]);

  useEffect(() => {
    return () => {
      streamTokenRef.current += 1;
    };
  }, []);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (isFullscreen) {
        setIsFullscreen(false);
        return;
      }
      setIsOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, isFullscreen]);

  useEffect(() => {
    try {
      // Persist completed sessions cleanly (strip transient streaming flags)
      const cleaned = sessions.map((s) => ({
        ...s,
        messages: s.messages.map((m) => ({
          ...m,
          isStreaming: false,
          activeToolLabel: undefined,
        })),
      }));
      window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(cleaned));
    } catch {
      // ignore storage restrictions
    }
  }, [sessions]);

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
    el.style.height = `${Math.min(el.scrollHeight, 120)}px`;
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

  const updateAssistantMessage = (
    sessionId: string,
    assistantMsgId: string,
    updater: (msg: ChatMessage) => ChatMessage
  ) => {
    setMessages((prev) => {
      if (activeSessionIdRef.current !== sessionId) return prev;
      return prev.map((m) => (m.id === assistantMsgId ? updater(m) : m));
    });
    setSessions((prev) =>
      prev.map((s) =>
        s.id === sessionId
          ? {
              ...s,
              updatedAt: Date.now(),
              messages: s.messages.map((m) =>
                m.id === assistantMsgId ? updater(m) : m
              ),
            }
          : s
      )
    );
  };

  const handleStopStreaming = () => {
    streamTokenRef.current += 1;
    setLoading(false);
    const sid = activeSessionIdRef.current;
    if (!sid) return;
    setMessages((prev) =>
      prev.map((m) =>
        m.isStreaming
          ? {
              ...m,
              isStreaming: false,
              activeToolLabel: undefined,
              content: m.content.trim()
                ? `${m.content}\n\n*(已停止生成)*`
                : '*(已停止本次生成)*',
              toolCalls: m.toolCalls?.map((t) =>
                t.status === 'running' ? { ...t, status: 'done' } : t
              ),
            }
          : m
      )
    );
    setSessions((prev) =>
      prev.map((s) =>
        s.id === sid
          ? {
              ...s,
              messages: s.messages.map((m) =>
                m.isStreaming
                  ? {
                      ...m,
                      isStreaming: false,
                      activeToolLabel: undefined,
                      content: m.content.trim()
                        ? `${m.content}\n\n*(已停止生成)*`
                        : '*(已停止本次生成)*',
                      toolCalls: m.toolCalls?.map((t) =>
                        t.status === 'running' ? { ...t, status: 'done' } : t
                      ),
                    }
                  : m
              ),
            }
          : s
      )
    );
  };

  const handleResetSession = () => {
    if (loading) handleStopStreaming();
    activeSessionIdRef.current = null;
    setActiveSessionId(null);
    setMessages([]);
    setInput('');
    if (textareaRef.current) {
      textareaRef.current.style.height = 'auto';
    }
  };

  const openHistorySession = (session: ChatSession) => {
    if (loading) handleStopStreaming();
    activeSessionIdRef.current = session.id;
    setActiveSessionId(session.id);
    setMessages(session.messages);
    setInput('');
  };

  const handleDeleteSession = (sessionId: string) => {
    if (loading && activeSessionIdRef.current === sessionId) {
      handleStopStreaming();
    }
    setSessions((prev) => prev.filter((item) => item.id !== sessionId));
    if (activeSessionIdRef.current === sessionId) {
      activeSessionIdRef.current = null;
      setActiveSessionId(null);
      setMessages([]);
    }
  };

  /**
   * 本地模拟工具调用 + 流式输出引擎（无需连接外部 API）
   * 1. 逐个触发右侧工具调用卡片（running -> done）并同步中间对话区的实时工具进度条
   * 2. 工具全部完成后，平滑分块流式输出 Markdown 回答内容
   * 3. 流式结束后展示底部可折叠「后续建议」
   */
  const runSimulatedStream = async (
    sessionId: string,
    userPrompt: string,
    baseHistory: ChatMessage[]
  ) => {
    const runToken = streamTokenRef.current + 1;
    streamTokenRef.current = runToken;
    setLoading(true);

    const plan = buildSimulatedResponsePlan(userPrompt, contextLabel);
    const assistantMsgId = `a-${Date.now()}`;

    const initialAssistantMsg: ChatMessage = {
      id: assistantMsgId,
      role: 'assistant',
      content: '',
      isStreaming: true,
      activeToolLabel:
        plan.toolCalls.length > 0
          ? `正在调用工具 ${plan.toolCalls[0].name}`
          : '正在整理分析结果',
      agentId: plan.category,
      supportsHtmlReport: plan.supportsHtmlReport,
      toolCalls: [],
      suggestions: plan.suggestions,
      createdAt: Date.now(),
    };

    const withPlaceholder = [...baseHistory, initialAssistantMsg];
    if (activeSessionIdRef.current === sessionId) {
      setMessages(withPlaceholder);
    }
    setSessions((prev) =>
      prev.map((item) =>
        item.id === sessionId
          ? { ...item, updatedAt: Date.now(), messages: withPlaceholder }
          : item
      )
    );

    // Phase 1: Sequentially simulate tool calls (visible live in right panel & inline bar)
    const accumulatedTools: ToolCallRecord[] = [];
    for (let i = 0; i < plan.toolCalls.length; i += 1) {
      if (streamTokenRef.current !== runToken) return;
      const spec = plan.toolCalls[i];
      const toolId = `${assistantMsgId}-tool-${i}`;
      const runningTool: ToolCallRecord = {
        ...spec,
        id: toolId,
        status: 'running',
      };
      accumulatedTools.push(runningTool);

      const snapshotRunning = accumulatedTools.map((t) => ({ ...t }));
      updateAssistantMessage(sessionId, assistantMsgId, (m) => ({
        ...m,
        activeToolLabel: `正在调用工具 ${spec.name} · ${spec.label}`,
        toolCalls: snapshotRunning,
      }));

      await sleep(prefersReducedMotion ? 160 : 380 + (i % 2) * 140);
      if (streamTokenRef.current !== runToken) return;

      accumulatedTools[i] = { ...runningTool, status: 'done' };
      const snapshotDone = accumulatedTools.map((t) => ({ ...t }));
      updateAssistantMessage(sessionId, assistantMsgId, (m) => ({
        ...m,
        toolCalls: snapshotDone,
      }));
    }

    // Brief pause before text starts streaming
    await sleep(prefersReducedMotion ? 60 : 180);
    if (streamTokenRef.current !== runToken) return;

    // Phase 2: Stream Markdown text smoothly in natural chunks
    const fullText = plan.content;
    if (prefersReducedMotion) {
      updateAssistantMessage(sessionId, assistantMsgId, (m) => ({
        ...m,
        content: fullText,
        isStreaming: false,
        activeToolLabel: undefined,
      }));
      setLoading(false);
      return;
    }

    let cursor = 0;
    while (cursor < fullText.length) {
      if (streamTokenRef.current !== runToken) return;
      const step = 10 + Math.floor(Math.random() * 14);
      cursor = Math.min(fullText.length, cursor + step);
      const partial = fullText.slice(0, cursor);

      updateAssistantMessage(sessionId, assistantMsgId, (m) => ({
        ...m,
        content: partial,
        activeToolLabel: undefined,
      }));

      await sleep(24);
    }

    if (streamTokenRef.current !== runToken) return;

    // Phase 3: Finalize streaming & reveal suggestions + action bar
    updateAssistantMessage(sessionId, assistantMsgId, (m) => ({
      ...m,
      content: fullText,
      isStreaming: false,
      activeToolLabel: undefined,
    }));
    setLoading(false);
  };

  const sendMessage = async (textToSend?: string) => {
    const content = (textToSend ?? input).trim();
    if (!content || loading) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content,
      createdAt: Date.now(),
    };
    const nextHistory = [...messages, userMsg];

    let sessionId = activeSessionIdRef.current;
    let isNew = false;
    if (!sessionId) {
      sessionId = `s-${Date.now()}`;
      isNew = true;
      activeSessionIdRef.current = sessionId;
      setActiveSessionId(sessionId);
    }

    setMessages(nextHistory);
    setSessions((prev) => {
      const existing = prev.find((item) => item.id === sessionId);
      const next: ChatSession = {
        id: sessionId!,
        title: isNew
          ? content.slice(0, 26)
          : existing?.title || content.slice(0, 26),
        updatedAt: Date.now(),
        messages: nextHistory,
      };
      return [next, ...prev.filter((item) => item.id !== sessionId)];
    });

    if (!textToSend) {
      setInput('');
      if (textareaRef.current) {
        textareaRef.current.style.height = 'auto';
      }
    }

    await runSimulatedStream(sessionId, content, nextHistory);
  };

  const handleRegenerateLast = async () => {
    if (loading || messages.length === 0) return;
    const sessionId = activeSessionIdRef.current;
    if (!sessionId) return;

    const lastIdx = messages.length - 1;
    const trimmed =
      messages[lastIdx].role === 'assistant' ? messages.slice(0, lastIdx) : messages;
    const lastUser = [...trimmed].reverse().find((m) => m.role === 'user');
    if (!lastUser) return;

    setMessages(trimmed);
    setSessions((prev) =>
      prev.map((item) =>
        item.id === sessionId ? { ...item, messages: trimmed } : item
      )
    );
    await runSimulatedStream(sessionId, lastUser.content, trimmed);
  };

  const isDark = theme === 'dark';
  const isOnLeftHalf =
    dragPos !== null &&
    typeof window !== 'undefined' &&
    dragPos.x + TRIGGER_SIZE / 2 < window.innerWidth / 2;

  return (
    <>
      {/* 1. 收起态：右下角常驻 澜小弧 悬浮入口（支持拖拽与贴边收起） */}
      <AnimatePresence>
        {!isOpen && (
          <motion.div
            ref={triggerWrapRef}
            key="lanxiaohu-trigger"
            initial={
              prefersReducedMotion ? { opacity: 1 } : { opacity: 0, scale: 0.9, y: 12 }
            }
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={
              prefersReducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.88, y: 10 }
            }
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
                        isOnLeftHalf
                          ? 'left-[calc(100%+10px)]'
                          : 'right-[calc(100%+10px)]'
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
                      src={
                        isHoveringTrigger && !isDragging
                          ? MASCOT_GREET_SRC
                          : MASCOT_IDLE_SRC
                      }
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

      {/* 2. 展开态：右下角悬浮卡片（简洁对话 + 模拟流式 + 对称头像） */}
      <AnimatePresence>
        {isOpen && !isFullscreen && (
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
            className={`fixed z-50 bottom-5 right-5 flex w-[min(420px,calc(100vw-28px))] h-[min(680px,calc(100vh-96px))] flex-col overflow-hidden rounded-[22px] border ${
              isDark
                ? 'bg-[#111827] border-white/[0.1] text-slate-100 shadow-[0_24px_64px_-12px_rgba(0,0,0,0.75)]'
                : 'bg-white border-slate-200/95 text-slate-900 shadow-[0_20px_56px_-12px_rgba(15,23,42,0.22)]'
            }`}
          >
            {/* 顶部轻雾光 */}
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-0 top-0 h-44"
              style={{
                background: isDark
                  ? 'radial-gradient(ellipse 90% 80% at 50% 0%, rgba(124, 58, 237, 0.18) 0%, rgba(56, 189, 248, 0.04) 45%, rgba(17, 24, 39, 0) 100%)'
                  : 'radial-gradient(ellipse 95% 85% at 40% 0%, rgba(224, 215, 255, 0.58) 0%, rgba(224, 242, 254, 0.24) 48%, rgba(255, 255, 255, 0) 100%)',
              }}
            />

            {/* 顶部操作栏 */}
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
                  disabled={!hasConversation}
                  title="新建对话"
                  aria-label="新建对话"
                  className={`p-2 rounded-lg transition-colors cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed ${
                    isDark
                      ? 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.06]'
                      : 'text-slate-500 hover:text-slate-900 hover:bg-slate-900/5'
                  }`}
                >
                  <MessageSquarePlus className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={() => setIsFullscreen(true)}
                  title="展开全屏工作台（含工具调用记录）"
                  aria-label="展开全屏工作台"
                  className={`p-2 rounded-lg transition-colors cursor-pointer ${
                    isDark
                      ? 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.06]'
                      : 'text-slate-500 hover:text-slate-900 hover:bg-slate-900/5'
                  }`}
                >
                  <Maximize2 className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={() => setIsOpen(false)}
                  title="收起为右下角图标"
                  aria-label="关闭澜小弧"
                  className={`p-2 rounded-lg transition-colors cursor-pointer ${
                    isDark
                      ? 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.06]'
                      : 'text-slate-500 hover:text-slate-900 hover:bg-slate-900/5'
                  }`}
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </header>

            {/* 主内容区 */}
            <div className="relative z-10 flex-1 min-h-0 overflow-y-auto workspace-scroll px-5 py-3">
              {!hasConversation ? (
                <div className="pt-2 pb-2 flex flex-col">
                  <MascotAvatar
                    src={MASCOT_GREET_SRC}
                    alt="澜小弧打招呼"
                    className="w-[86px] h-[86px] object-contain drop-shadow-[0_6px_12px_rgba(15,23,42,0.14)]"
                  />

                  <h2
                    className={`mt-3.5 text-[20px] font-bold leading-[1.35] tracking-tight text-balance ${
                      isDark ? 'text-white' : 'text-slate-900'
                    }`}
                  >
                    Hi，我是安全助手 澜小弧 ~
                    <br />
                    欢迎随时提问
                  </h2>

                  <p
                    className={`mt-1.5 text-[12.5px] leading-relaxed ${
                      isDark ? 'text-slate-400' : 'text-slate-500'
                    }`}
                  >
                    支持资产统计查询、攻击面风险分析、漏洞排查命令与治理报告生成，自动调用工具实时回复。
                  </p>

                  {/* 场景化快捷提问（干净直接，无多余分类按钮） */}
                  <div className="mt-5 space-y-2.5">
                    {quickPrompts.map((item) => (
                      <button
                        key={item.label}
                        type="button"
                        disabled={loading}
                        onClick={() => sendMessage(item.prompt)}
                        className={`group w-full flex items-center justify-between gap-2.5 rounded-xl border px-3.5 py-2.5 text-left transition-all duration-150 cursor-pointer disabled:opacity-50 ${
                          isDark
                            ? 'bg-[#172136] border-white/[0.08] hover:border-violet-400/50 text-slate-100'
                            : 'bg-white border-slate-200/90 hover:border-violet-300 hover:bg-violet-50/40 text-slate-800 shadow-[0_2px_8px_rgba(15,23,42,0.03)]'
                        }`}
                      >
                        <span className="text-[12.5px] font-medium leading-snug truncate">
                          {item.label}
                        </span>
                        <ArrowRight
                          className={`w-3.5 h-3.5 shrink-0 transition-transform duration-150 group-hover:translate-x-0.5 ${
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
                  {messages.map((m) => {
                    const isUser = m.role === 'user';
                    const hasContent = m.content.trim().length > 0;
                    const toolCount = m.toolCalls?.length ?? 0;

                    if (isUser) {
                      return (
                        <div key={m.id} className="flex items-start justify-end gap-2">
                          <div className="max-w-[82%] rounded-2xl rounded-tr-md bg-violet-600 text-white px-3.5 py-2.5 text-[12.5px] leading-relaxed whitespace-pre-wrap break-words">
                            {m.content}
                          </div>
                          <UserChatAvatar isDark={isDark} size="sm" />
                        </div>
                      );
                    }

                    return (
                      <div key={m.id} className="flex items-start gap-2">
                        <MascotAvatar
                          src={MASCOT_IDLE_SRC}
                          alt="澜小弧"
                          className="w-7 h-7 mt-0.5 object-contain shrink-0"
                        />

                        <div className="flex-1 min-w-0 space-y-1.5">
                          {/* 工具实时执行提示 */}
                          {m.isStreaming && m.activeToolLabel && !hasContent && (
                            <div
                              className={`rounded-xl border px-3 py-2 text-[12px] flex items-center gap-2 ${
                                isDark
                                  ? 'bg-[#172136] border-violet-400/25 text-slate-200'
                                  : 'bg-slate-50 border-slate-200/85 text-slate-600'
                              }`}
                            >
                              <Loader2 className="w-3.5 h-3.5 text-violet-500 animate-spin shrink-0" />
                              <span className="truncate">{m.activeToolLabel}</span>
                            </div>
                          )}

                          {/* 正文气泡 */}
                          {(hasContent || m.isError) && (
                            <div
                              className={`rounded-2xl rounded-tl-md border px-3.5 py-2.5 text-[12.5px] leading-relaxed break-words ${
                                m.isError
                                  ? isDark
                                    ? 'bg-rose-950/60 border-rose-800/70 text-rose-200'
                                    : 'bg-rose-50 border-rose-200 text-rose-700'
                                  : isDark
                                    ? 'bg-[#172136] border-white/[0.08] text-slate-100'
                                    : 'bg-slate-50/90 border-slate-200/85 text-slate-800'
                              }`}
                            >
                              {m.isError ? (
                                <span className="inline-flex items-start gap-1.5">
                                  <ShieldAlert className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                                  <span>{m.content}</span>
                                </span>
                              ) : (
                                <MarkdownMessage
                                  content={m.content}
                                  isDark={isDark}
                                  compact
                                  isStreaming={Boolean(m.isStreaming)}
                                />
                              )}
                            </div>
                          )}

                          {!m.isError && !m.isStreaming && hasContent && (
                            <div className="flex flex-wrap items-center gap-3 pl-0.5">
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
                                    复制
                                  </>
                                )}
                              </button>
                              {toolCount > 0 && (
                                <button
                                  type="button"
                                  onClick={() => setIsFullscreen(true)}
                                  className={`inline-flex items-center gap-1 text-[11px] transition-colors cursor-pointer ${
                                    isDark
                                      ? 'text-violet-400/90 hover:text-violet-300'
                                      : 'text-violet-600/85 hover:text-violet-700'
                                  }`}
                                >
                                  <Wrench className="w-3 h-3" />
                                  查看 {toolCount} 次工具调用
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })}

                  {/* 悬浮窗内的紧凑后续建议 */}
                  {floatingSuggestions.length > 0 && (
                    <div className="pl-9 space-y-1.5">
                      <div
                        className={`flex items-center gap-1.5 text-[11px] font-medium ${
                          isDark ? 'text-slate-400' : 'text-slate-500'
                        }`}
                      >
                        <Lightbulb className="w-3 h-3 text-violet-500" />
                        后续建议
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {floatingSuggestions.map((s) => (
                          <button
                            key={s.label}
                            type="button"
                            onClick={() => sendMessage(s.prompt)}
                            className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11.5px] transition-colors cursor-pointer ${
                              isDark
                                ? 'bg-[#172136] border-white/[0.08] text-slate-300 hover:border-violet-400/50 hover:text-white'
                                : 'bg-white border-slate-200/90 text-slate-600 hover:border-violet-300 hover:text-violet-700'
                            }`}
                          >
                            <span>{s.label}</span>
                            <ArrowRight className="w-3 h-3 opacity-60" />
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  <div ref={bottomRef} />
                </div>
              )}
            </div>

            {/* 底部输入框 */}
            <div className="relative z-10 shrink-0 px-4 pt-2 pb-4">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (loading) {
                    handleStopStreaming();
                  } else {
                    sendMessage();
                  }
                }}
                className={`rounded-2xl border p-2.5 transition-all duration-150 ${
                  isDark
                    ? 'bg-[#172136] border-white/[0.1] focus-within:border-violet-400 focus-within:ring-2 focus-within:ring-violet-500/20'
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
                      if (!loading) sendMessage();
                    }
                  }}
                  placeholder="问问澜小弧，例如：统计当前资产概况或排查漏洞..."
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

                  {loading ? (
                    <button
                      type="button"
                      onClick={handleStopStreaming}
                      aria-label="停止生成"
                      title="停止生成"
                      className="w-8 h-8 rounded-xl bg-rose-500/15 text-rose-600 dark:text-rose-300 border border-rose-500/30 hover:bg-rose-500/25 flex items-center justify-center transition-colors cursor-pointer shrink-0"
                    >
                      <Square className="w-3.5 h-3.5 fill-current" />
                    </button>
                  ) : (
                    <button
                      type="submit"
                      disabled={!input.trim()}
                      aria-label="发送消息"
                      className="w-8 h-8 rounded-xl bg-violet-600 hover:bg-violet-700 disabled:opacity-40 disabled:cursor-not-allowed text-white flex items-center justify-center transition-colors cursor-pointer shrink-0"
                    >
                      <ArrowUp className="w-4 h-4" />
                    </button>
                  )}
                </div>
              </form>
            </div>
          </motion.aside>
        )}
      </AnimatePresence>

      {/* 3. 全屏态：澜小弧安全助手工作台（三栏：历史会话 + 流式对话 + 工具调用记录） */}
      <AnimatePresence>
        {isOpen && isFullscreen && (
          <LanXiaoHuFullscreenView
            isDark={isDark}
            prefersReducedMotion={prefersReducedMotion}
            contextLabel={contextLabel}
            sessions={sessions}
            activeSessionId={activeSessionId}
            messages={messages}
            input={input}
            loading={loading}
            copiedId={copiedId}
            textareaRef={textareaRef}
            bottomRef={bottomRef}
            onChangeInput={setInput}
            onResizeTextarea={handleResizeTextarea}
            onSendMessage={sendMessage}
            onStopStreaming={handleStopStreaming}
            onRegenerateLast={handleRegenerateLast}
            onResetSession={handleResetSession}
            onOpenSession={openHistorySession}
            onDeleteSession={handleDeleteSession}
            onCopy={handleCopy}
            onExitFullscreen={() => setIsFullscreen(false)}
            onCloseAll={() => {
              setIsFullscreen(false);
              setIsOpen(false);
            }}
          />
        )}
      </AnimatePresence>
    </>
  );
}
