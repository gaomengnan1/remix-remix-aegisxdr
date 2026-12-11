import React, { useEffect, useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  ArrowRight,
  ArrowUp,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileCode2,
  Lightbulb,
  Loader2,
  MessageSquare,
  Minimize2,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  Square,
  Trash2,
  Wrench,
  X,
} from 'lucide-react';
import {
  MASCOT_GREET_SRC,
  MASCOT_IDLE_SRC,
  WELCOME_SCENARIOS,
  buildStandaloneHtmlReport,
  type ChatMessage,
  type ChatSession,
  type ToolCallRecord,
} from './agentCatalog';
import { MarkdownMessage } from './MarkdownMessage';

const DAY_MS = 24 * 60 * 60 * 1000;
const WEEK_MS = 7 * DAY_MS;

function formatShortTime(ts?: number): string {
  if (!ts) return '';
  const diff = Date.now() - ts;
  if (diff < 60 * 1000) return '刚刚';
  if (diff < 60 * 60 * 1000) return `${Math.floor(diff / 60000)} 分钟前`;
  if (diff < DAY_MS) return `${Math.floor(diff / 3600000)} 小时前`;
  const d = new Date(ts);
  return `${d.getMonth() + 1}/${d.getDate()}`;
}

export function UserChatAvatar({
  isDark,
  size = 'md',
}: {
  isDark: boolean;
  size?: 'sm' | 'md';
}) {
  const sizeClass = size === 'sm' ? 'w-7 h-7 text-[11px]' : 'w-8 h-8 text-[12px]';
  return (
    <div
      aria-label="当前用户"
      title="林致远"
      className={`${sizeClass} rounded-full shrink-0 flex items-center justify-center font-semibold select-none border ${
        isDark
          ? 'bg-violet-500/20 border-violet-400/35 text-violet-200'
          : 'bg-violet-100 border-violet-200 text-violet-700'
      }`}
    >
      林
    </div>
  );
}

interface LanXiaoHuFullscreenViewProps {
  isDark: boolean;
  prefersReducedMotion: boolean | null;
  contextLabel: string;
  sessions: ChatSession[];
  activeSessionId: string | null;
  messages: ChatMessage[];
  input: string;
  loading: boolean;
  copiedId: string | null;
  textareaRef: React.RefObject<HTMLTextAreaElement | null>;
  bottomRef: React.RefObject<HTMLDivElement | null>;
  onChangeInput: (val: string) => void;
  onResizeTextarea: (el: HTMLTextAreaElement) => void;
  onSendMessage: (prompt?: string) => void;
  onStopStreaming: () => void;
  onRegenerateLast: () => void;
  onResetSession: () => void;
  onOpenSession: (session: ChatSession) => void;
  onDeleteSession: (sessionId: string) => void;
  onCopy: (id: string, text: string) => void;
  onExitFullscreen: () => void;
  onCloseAll: () => void;
}

export function LanXiaoHuFullscreenView({
  isDark,
  prefersReducedMotion,
  contextLabel,
  sessions,
  activeSessionId,
  messages,
  input,
  loading,
  copiedId,
  textareaRef,
  bottomRef,
  onChangeInput,
  onResizeTextarea,
  onSendMessage,
  onStopStreaming,
  onRegenerateLast,
  onResetSession,
  onOpenSession,
  onDeleteSession,
  onCopy,
  onExitFullscreen,
  onCloseAll,
}: LanXiaoHuFullscreenViewProps) {
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [toolPanelOpen, setToolPanelOpen] = useState(true);
  const [selectedToolMsgId, setSelectedToolMsgId] = useState<string | null>(null);
  const [expandedToolIds, setExpandedToolIds] = useState<Record<string, boolean>>({});
  const [suggestionsExpanded, setSuggestionsExpanded] = useState(true);
  const [historyQuery, setHistoryQuery] = useState('');
  const [reportPreview, setReportPreview] = useState<{
    title: string;
    html: string;
  } | null>(null);

  const activeSession = useMemo(
    () => sessions.find((item) => item.id === activeSessionId) ?? null,
    [sessions, activeSessionId]
  );

  const visibleSessions = useMemo(() => {
    const kw = historyQuery.trim().toLowerCase();
    if (!kw) return sessions;
    return sessions.filter((item) => item.title.toLowerCase().includes(kw));
  }, [sessions, historyQuery]);

  const groupedSessions = useMemo(() => {
    const now = Date.now();
    const today: ChatSession[] = [];
    const week: ChatSession[] = [];
    const earlier: ChatSession[] = [];
    visibleSessions.forEach((s) => {
      const age = now - s.updatedAt;
      if (age < DAY_MS) today.push(s);
      else if (age < WEEK_MS) week.push(s);
      else earlier.push(s);
    });
    return [
      { label: '今天', items: today },
      { label: '近 7 天', items: week },
      { label: '更早记录', items: earlier },
    ].filter((g) => g.items.length > 0);
  }, [visibleSessions]);

  const hasConversation = messages.length > 0;

  // Latest assistant message that has tool calls
  const latestToolMessage = useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i -= 1) {
      if (
        messages[i].role === 'assistant' &&
        messages[i].toolCalls &&
        messages[i].toolCalls!.length > 0
      ) {
        return messages[i];
      }
    }
    return null;
  }, [messages]);

  // Reset tool selection when session changes or a new streaming message starts
  useEffect(() => {
    setSelectedToolMsgId(null);
    setExpandedToolIds({});
    setSuggestionsExpanded(true);
  }, [activeSessionId]);

  useEffect(() => {
    if (loading && latestToolMessage) {
      setSelectedToolMsgId(latestToolMessage.id);
      setToolPanelOpen(true);
    }
  }, [loading, latestToolMessage?.id]);

  const inspectedToolMessage = useMemo(() => {
    if (selectedToolMsgId) {
      const found = messages.find((m) => m.id === selectedToolMsgId);
      if (found && found.toolCalls && found.toolCalls.length > 0) return found;
    }
    return latestToolMessage;
  }, [messages, selectedToolMsgId, latestToolMessage]);

  const activeTools: ToolCallRecord[] = inspectedToolMessage?.toolCalls ?? [];
  const hasAnyTools = activeTools.length > 0;
  const doneToolsCount = activeTools.filter((t) => t.status === 'done').length;
  const runningToolsCount = activeTools.filter((t) => t.status === 'running').length;

  const latestAssistantMsg = useMemo(() => {
    for (let i = messages.length - 1; i >= 0; i -= 1) {
      if (messages[i].role === 'assistant' && !messages[i].isError) {
        return messages[i];
      }
    }
    return null;
  }, [messages]);

  const latestSuggestions =
    !loading && latestAssistantMsg && !latestAssistantMsg.isStreaming
      ? latestAssistantMsg.suggestions ?? []
      : [];

  const toggleToolDetail = (toolId: string) => {
    setExpandedToolIds((prev) => ({ ...prev, [toolId]: !prev[toolId] }));
  };

  const handleOpenHtmlReport = (msg: ChatMessage) => {
    const title = activeSession?.title || '安全运营分析报告';
    const html = buildStandaloneHtmlReport({
      title,
      markdown: msg.content,
      generatedAt: msg.createdAt ?? Date.now(),
    });
    setReportPreview({ title, html });
  };

  const handleDownloadHtmlReport = (title: string, html: string) => {
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const safeName = title.replace(/[\\/:*?"<>|]/g, '_').slice(0, 40) || 'aegis-report';
    a.href = url;
    a.download = `${safeName}.html`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const canExportHtml = (msg: ChatMessage) =>
    Boolean(msg.supportsHtmlReport) ||
    /html|治理方案|风险分析报告/i.test(msg.content);

  return (
    <>
      {/* 轻柔背景遮罩 */}
      <motion.div
        key="lanxiaohu-fullscreen-scrim"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        transition={{ duration: 0.16 }}
        onClick={onExitFullscreen}
        className={`fixed inset-0 z-[59] ${
          isDark
            ? 'bg-slate-950/65 backdrop-blur-[3px]'
            : 'bg-slate-900/20 backdrop-blur-[3px]'
        }`}
      />

      <motion.div
        key="lanxiaohu-fullscreen"
        role="dialog"
        aria-modal="true"
        aria-label="澜小弧安全助手工作台"
        initial={prefersReducedMotion ? { opacity: 1 } : { opacity: 0, scale: 0.985, y: 10 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={prefersReducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.985, y: 8 }}
        transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
        className={`fixed inset-3 z-[60] flex overflow-hidden rounded-[22px] border ${
          isDark
            ? 'bg-[#111827] border-white/[0.1] text-slate-100 shadow-[0_28px_80px_-16px_rgba(0,0,0,0.82)]'
            : 'bg-[#F8FAFC] border-slate-200/90 text-slate-900 shadow-[0_28px_80px_-20px_rgba(15,23,42,0.28)]'
        }`}
      >
        {/* 1. 左侧历史会话栏（支持折叠） */}
        {sidebarOpen && (
          <aside
            className={`w-[258px] shrink-0 flex flex-col border-r ${
              isDark
                ? 'border-white/[0.08] bg-[#151D2F]'
                : 'border-slate-200/80 bg-white'
            }`}
          >
            <div className="h-14 px-3.5 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5 min-w-0">
                <img
                  src={MASCOT_IDLE_SRC}
                  alt="澜小弧"
                  draggable={false}
                  className="w-8 h-8 object-contain shrink-0"
                />
                <div className="min-w-0">
                  <div className="text-[14px] font-bold tracking-tight truncate">
                    澜小弧
                  </div>
                  <div
                    className={`text-[11px] leading-tight truncate ${
                      isDark ? 'text-slate-400' : 'text-slate-500'
                    }`}
                  >
                    智能安全助手
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSidebarOpen(false)}
                title="收起历史会话"
                aria-label="收起历史会话"
                className={`p-1.5 rounded-lg transition-colors cursor-pointer ${
                  isDark
                    ? 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.06]'
                    : 'text-slate-400 hover:text-slate-700 hover:bg-slate-100'
                }`}
              >
                <PanelLeftClose className="w-4 h-4" />
              </button>
            </div>

            <div className="px-3 pb-2.5 space-y-2">
              <button
                type="button"
                onClick={onResetSession}
                disabled={loading}
                className="w-full h-9 rounded-xl bg-violet-600 hover:bg-violet-700 text-white text-[13px] font-medium inline-flex items-center justify-center gap-1.5 transition-colors shadow-[0_6px_16px_-6px_rgba(124,58,237,0.5)] cursor-pointer disabled:opacity-50 whitespace-nowrap"
              >
                <Plus className="w-4 h-4" />
                新建对话
              </button>

              <div
                className={`h-9 flex items-center gap-2 px-2.5 rounded-xl border transition-colors ${
                  isDark
                    ? 'bg-[#111827] border-white/[0.08] focus-within:border-violet-400/50'
                    : 'bg-slate-50 border-slate-200/90 focus-within:border-violet-400 focus-within:bg-white'
                }`}
              >
                <Search className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <input
                  value={historyQuery}
                  onChange={(e) => setHistoryQuery(e.target.value)}
                  placeholder="搜索历史会话..."
                  aria-label="搜索历史会话"
                  className={`w-full bg-transparent text-[12.5px] focus:outline-none ${
                    isDark
                      ? 'text-slate-100 placeholder:text-slate-500'
                      : 'text-slate-800 placeholder:text-slate-400'
                  }`}
                />
                {historyQuery && (
                  <button
                    type="button"
                    onClick={() => setHistoryQuery('')}
                    aria-label="清空搜索"
                    className="text-slate-400 hover:text-slate-600 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll px-2.5 py-1.5 space-y-4">
              {groupedSessions.map((group) => (
                <div key={group.label}>
                  <div
                    className={`px-2.5 pb-1.5 text-[11px] font-medium ${
                      isDark ? 'text-slate-500' : 'text-slate-400'
                    }`}
                  >
                    {group.label}
                  </div>
                  <div className="space-y-0.5">
                    {group.items.map((session) => {
                      const selected = session.id === activeSessionId;
                      return (
                        <div
                          key={session.id}
                          className={`group relative flex items-center rounded-xl transition-colors ${
                            selected
                              ? isDark
                                ? 'bg-violet-500/15 text-white'
                                : 'bg-violet-50 text-violet-900'
                              : isDark
                                ? 'text-slate-300 hover:bg-white/[0.04]'
                                : 'text-slate-700 hover:bg-slate-100/80'
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => onOpenSession(session)}
                            className="flex-1 min-w-0 text-left px-2.5 py-2 pr-8 cursor-pointer"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <MessageSquare
                                className={`w-3.5 h-3.5 shrink-0 ${
                                  selected
                                    ? 'text-violet-500'
                                    : isDark
                                      ? 'text-slate-500'
                                      : 'text-slate-400'
                                }`}
                              />
                              <span className="text-[12.5px] font-medium truncate">
                                {session.title}
                              </span>
                            </div>
                            <div
                              className={`mt-0.5 pl-[22px] text-[10.5px] tabular-nums ${
                                selected
                                  ? isDark
                                    ? 'text-violet-300/75'
                                    : 'text-violet-600/75'
                                  : isDark
                                    ? 'text-slate-500'
                                    : 'text-slate-400'
                              }`}
                            >
                              {formatShortTime(session.updatedAt)}
                            </div>
                          </button>

                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onDeleteSession(session.id);
                            }}
                            title="删除会话"
                            aria-label={`删除会话 ${session.title}`}
                            className={`absolute right-1.5 p-1 rounded-md opacity-0 group-hover:opacity-100 focus:opacity-100 transition-opacity cursor-pointer ${
                              isDark
                                ? 'text-slate-400 hover:text-rose-300 hover:bg-rose-500/15'
                                : 'text-slate-400 hover:text-rose-600 hover:bg-rose-50'
                            }`}
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}

              {visibleSessions.length === 0 && (
                <div
                  className={`px-3 py-8 text-center text-[12px] ${
                    isDark ? 'text-slate-500' : 'text-slate-400'
                  }`}
                >
                  暂无匹配的历史会话
                </div>
              )}
            </div>

            <div
              className={`p-2.5 border-t ${
                isDark ? 'border-white/[0.08]' : 'border-slate-200/75'
              }`}
            >
              <button
                type="button"
                onClick={onExitFullscreen}
                className={`w-full h-8 px-2.5 rounded-lg text-[12px] font-medium inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                  isDark
                    ? 'text-slate-300 hover:text-white hover:bg-white/[0.06]'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                <Minimize2 className="w-3.5 h-3.5" />
                切回右下角悬浮窗
              </button>
            </div>
          </aside>
        )}

        {/* 2. 中间主对话区域 */}
        <section
          className={`relative flex-1 min-w-0 flex flex-col overflow-hidden ${
            isDark ? 'bg-[#111827]' : 'bg-[#F8FAFC]'
          }`}
        >
          {/* 顶部导航栏 */}
          <header
            className={`relative z-10 h-14 px-5 flex items-center justify-between gap-3 shrink-0 border-b ${
              isDark
                ? 'border-white/[0.07] bg-[#111827]/90 backdrop-blur-md'
                : 'border-slate-200/75 bg-white/90 backdrop-blur-md'
            }`}
          >
            <div className="flex items-center gap-2.5 min-w-0">
              {!sidebarOpen && (
                <button
                  type="button"
                  onClick={() => setSidebarOpen(true)}
                  title="展开历史会话"
                  aria-label="展开历史会话"
                  className={`p-1.5 rounded-lg transition-colors cursor-pointer ${
                    isDark
                      ? 'text-slate-400 hover:text-white hover:bg-white/[0.06]'
                      : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100'
                  }`}
                >
                  <PanelLeftOpen className="w-4 h-4" />
                </button>
              )}

              <h2 className="text-[14px] font-semibold truncate">
                {activeSession?.title || '安全助手'}
              </h2>

              <span
                className={`hidden sm:inline text-[12px] truncate ${
                  isDark ? 'text-slate-500' : 'text-slate-400'
                }`}
              >
                · {contextLabel}
              </span>
            </div>

            <div className="flex items-center gap-1 shrink-0">
              {hasAnyTools && (
                <button
                  type="button"
                  onClick={() => setToolPanelOpen((prev) => !prev)}
                  title={toolPanelOpen ? '收起工具调用记录' : '展开工具调用记录'}
                  className={`h-8 px-2.5 rounded-lg text-[12px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap ${
                    toolPanelOpen
                      ? isDark
                        ? 'bg-violet-500/15 text-violet-200'
                        : 'bg-violet-50 text-violet-700'
                      : isDark
                        ? 'text-slate-300 hover:text-white hover:bg-white/[0.06]'
                        : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                  }`}
                >
                  {toolPanelOpen ? (
                    <PanelRightClose className="w-3.5 h-3.5" />
                  ) : (
                    <PanelRightOpen className="w-3.5 h-3.5" />
                  )}
                  <span className="tabular-nums">工具记录 ({activeTools.length})</span>
                </button>
              )}

              <button
                type="button"
                onClick={onExitFullscreen}
                title="收起为悬浮窗"
                aria-label="收起为悬浮窗"
                className={`p-2 rounded-lg transition-colors cursor-pointer ${
                  isDark
                    ? 'text-slate-400 hover:text-white hover:bg-white/[0.06]'
                    : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                <Minimize2 className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={onCloseAll}
                title="关闭助手"
                aria-label="关闭助手"
                className={`p-2 rounded-lg transition-colors cursor-pointer ${
                  isDark
                    ? 'text-slate-400 hover:text-white hover:bg-white/[0.06]'
                    : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </header>

          {/* 中部内容区：简洁欢迎态 / 对话流 */}
          <div className="relative z-10 flex-1 min-h-0 overflow-y-auto workspace-scroll px-6 py-6">
            {!hasConversation ? (
              <div className="max-w-[780px] mx-auto pt-6 pb-4">
                <div className="flex flex-col items-center text-center mb-8">
                  <img
                    src={MASCOT_GREET_SRC}
                    alt="澜小弧打招呼"
                    draggable={false}
                    className="w-[84px] h-[84px] object-contain drop-shadow-[0_8px_18px_rgba(15,23,42,0.14)]"
                  />
                  <h3
                    className={`mt-3 text-[24px] font-bold tracking-tight text-balance ${
                      isDark ? 'text-white' : 'text-slate-900'
                    }`}
                  >
                    Hi，我是安全助手 澜小弧
                  </h3>
                  <p
                    className={`mt-2 max-w-[560px] text-[13.5px] leading-relaxed ${
                      isDark ? 'text-slate-400' : 'text-slate-500'
                    }`}
                  >
                    直接输入你的问题，我会自动调用平台查询、风险分析与漏洞核验工具，实时流式输出分析结论与处置建议。
                  </p>
                </div>

                {/* 4 张干净的自然场景快捷卡片（不强调内部五大专项） */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {WELCOME_SCENARIOS.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onSendMessage(item.examplePrompt)}
                      className={`group flex flex-col justify-between rounded-2xl border p-4 text-left transition-all duration-150 cursor-pointer ${
                        isDark
                          ? 'bg-[#172136] border-white/[0.08] hover:border-violet-400/45 hover:bg-[#1b2740]'
                          : 'bg-white border-slate-200/85 hover:border-violet-300 hover:shadow-[0_10px_24px_-16px_rgba(15,23,42,0.2)]'
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className={`text-[14px] font-semibold ${
                              isDark ? 'text-white' : 'text-slate-900'
                            }`}
                          >
                            {item.title}
                          </span>
                          <ArrowRight
                            className={`w-4 h-4 shrink-0 transition-transform duration-150 group-hover:translate-x-0.5 ${
                              isDark
                                ? 'text-slate-500 group-hover:text-violet-300'
                                : 'text-slate-400 group-hover:text-violet-600'
                            }`}
                          />
                        </div>
                        <p
                          className={`mt-1.5 text-[12.5px] leading-relaxed ${
                            isDark ? 'text-slate-400' : 'text-slate-500'
                          }`}
                        >
                          {item.subtitle}
                        </p>
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <div className="max-w-[820px] mx-auto space-y-6 pb-4">
                {messages.map((m, idx) => {
                  const isUser = m.role === 'user';
                  const isLatestAssistant =
                    !isUser && idx === messages.length - 1 && !m.isError;
                  const msgTools = m.toolCalls ?? [];

                  // 用户消息：右侧气泡 + 对称用户头像
                  if (isUser) {
                    return (
                      <div key={m.id} className="flex items-start justify-end gap-3">
                        <div className="max-w-[76%] flex flex-col items-end gap-1.5">
                          <div className="rounded-2xl rounded-tr-md bg-violet-600 text-white px-4 py-2.5 text-[13.5px] leading-relaxed whitespace-pre-wrap break-words shadow-[0_6px_20px_-10px_rgba(124,58,237,0.55)]">
                            {m.content}
                          </div>
                          <div className="flex items-center gap-2.5 pr-1">
                            {m.createdAt && (
                              <span
                                className={`text-[11px] tabular-nums ${
                                  isDark ? 'text-slate-500' : 'text-slate-400'
                                }`}
                              >
                                {formatShortTime(m.createdAt)}
                              </span>
                            )}
                            <button
                              type="button"
                              onClick={() => onCopy(m.id, m.content)}
                              className={`inline-flex items-center gap-1 text-[11px] cursor-pointer ${
                                isDark
                                  ? 'text-slate-500 hover:text-slate-300'
                                  : 'text-slate-400 hover:text-slate-600'
                              }`}
                            >
                              {copiedId === m.id ? (
                                <Check className="w-3 h-3 text-emerald-500" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                              {copiedId === m.id ? '已复制' : '复制'}
                            </button>
                          </div>
                        </div>
                        <UserChatAvatar isDark={isDark} size="md" />
                      </div>
                    );
                  }

                  // 助手消息：左侧 澜小弧 头像 + 工具执行态 / 流式回复正文
                  const hasContent = m.content.trim().length > 0;
                  return (
                    <div key={m.id} className="flex items-start gap-3">
                      <img
                        src={MASCOT_IDLE_SRC}
                        alt="澜小弧"
                        draggable={false}
                        className="w-8 h-8 mt-0.5 object-contain shrink-0"
                      />

                      <div className="flex-1 min-w-0 space-y-2">
                        {/* 简洁无胶囊头部元数据 */}
                        <div className="flex flex-wrap items-center gap-2 text-[12px]">
                          <span
                            className={`font-semibold ${
                              isDark ? 'text-white' : 'text-slate-900'
                            }`}
                          >
                            澜小弧
                          </span>
                          {m.createdAt && (
                            <>
                              <span className="text-slate-400">·</span>
                              <span
                                className={`text-[11px] tabular-nums ${
                                  isDark ? 'text-slate-500' : 'text-slate-400'
                                }`}
                              >
                                {formatShortTime(m.createdAt)}
                              </span>
                            </>
                          )}
                          {msgTools.length > 0 && (
                            <>
                              <span className="text-slate-400">·</span>
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedToolMsgId(m.id);
                                  setToolPanelOpen(true);
                                }}
                                className={`inline-flex items-center gap-1 text-[11.5px] transition-colors cursor-pointer ${
                                  inspectedToolMessage?.id === m.id && toolPanelOpen
                                    ? isDark
                                      ? 'text-violet-300 font-medium'
                                      : 'text-violet-600 font-medium'
                                    : isDark
                                      ? 'text-slate-400 hover:text-violet-300'
                                      : 'text-slate-500 hover:text-violet-600'
                                }`}
                              >
                                <Wrench className="w-3 h-3" />
                                <span className="tabular-nums">
                                  已调用 {msgTools.length} 个工具
                                </span>
                              </button>
                            </>
                          )}
                        </div>

                        {/* 工具实时调用条（对标截图 4 正在调用工具 sql_exec 的体验） */}
                        {m.isStreaming && m.activeToolLabel && !hasContent && (
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedToolMsgId(m.id);
                              setToolPanelOpen(true);
                            }}
                            className={`w-full flex items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 text-left transition-colors cursor-pointer ${
                              isDark
                                ? 'bg-[#172136] border-violet-400/25 text-slate-200 hover:border-violet-400/45'
                                : 'bg-white border-slate-200/90 text-slate-700 hover:border-violet-300 shadow-[0_2px_10px_-6px_rgba(15,23,42,0.1)]'
                            }`}
                          >
                            <div className="flex items-center gap-2.5 min-w-0 text-[12.5px]">
                              <Loader2 className="w-4 h-4 text-violet-500 animate-spin shrink-0" />
                              <span className="truncate">
                                {m.activeToolLabel}
                              </span>
                              <span
                                className={`text-[11.5px] shrink-0 ${
                                  isDark ? 'text-slate-400' : 'text-slate-400'
                                }`}
                              >
                                （分析中，请稍候...）
                              </span>
                            </div>
                            <span
                              className={`text-[11px] shrink-0 ${
                                isDark ? 'text-violet-300' : 'text-violet-600'
                              }`}
                            >
                              查看右侧详情
                            </span>
                          </button>
                        )}

                        {/* 正文卡片（流式渲染 + 错误态） */}
                        {(hasContent || m.isError) && (
                          <div
                            className={`rounded-2xl rounded-tl-md border px-4 py-3.5 ${
                              m.isError
                                ? isDark
                                  ? 'bg-rose-950/50 border-rose-800/70 text-rose-200'
                                  : 'bg-rose-50 border-rose-200 text-rose-700'
                                : isDark
                                  ? 'bg-[#172136] border-white/[0.08] text-slate-100'
                                  : 'bg-white border-slate-200/85 text-slate-800 shadow-[0_6px_20px_-14px_rgba(15,23,42,0.14)]'
                            }`}
                          >
                            {m.isError ? (
                              <div className="flex items-start gap-2 text-[13px] leading-relaxed">
                                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                                <span>{m.content}</span>
                              </div>
                            ) : (
                              <MarkdownMessage
                                content={m.content}
                                isDark={isDark}
                                isStreaming={Boolean(m.isStreaming)}
                              />
                            )}
                          </div>
                        )}

                        {/* 底部工具操作行（生成完毕后展示） */}
                        {!m.isError && !m.isStreaming && hasContent && (
                          <div className="flex flex-wrap items-center gap-2 pt-0.5">
                            <button
                              type="button"
                              onClick={() => onCopy(m.id, m.content)}
                              className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11.5px] transition-colors cursor-pointer ${
                                isDark
                                  ? 'text-slate-400 hover:text-slate-200 hover:bg-white/[0.06]'
                                  : 'text-slate-500 hover:text-slate-800 hover:bg-slate-200/60'
                              }`}
                            >
                              {copiedId === m.id ? (
                                <>
                                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                                  已复制
                                </>
                              ) : (
                                <>
                                  <Copy className="w-3.5 h-3.5" />
                                  复制
                                </>
                              )}
                            </button>

                            {isLatestAssistant && (
                              <button
                                type="button"
                                disabled={loading}
                                onClick={onRegenerateLast}
                                className={`inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[11.5px] transition-colors cursor-pointer disabled:opacity-40 ${
                                  isDark
                                    ? 'text-slate-400 hover:text-slate-200 hover:bg-white/[0.06]'
                                    : 'text-slate-500 hover:text-slate-800 hover:bg-slate-200/60'
                                }`}
                              >
                                <RotateCcw className="w-3.5 h-3.5" />
                                重新生成
                              </button>
                            )}

                            {canExportHtml(m) && (
                              <button
                                type="button"
                                onClick={() => handleOpenHtmlReport(m)}
                                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11.5px] font-medium transition-colors cursor-pointer ${
                                  isDark
                                    ? 'border-emerald-400/30 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20'
                                    : 'border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100/80'
                                }`}
                              >
                                <FileCode2 className="w-3.5 h-3.5" />
                                预览 / 导出 HTML 报告
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}

                {/* 折叠式「后续建议」面板（对标截图 5，流式完成后出现） */}
                {latestSuggestions.length > 0 && (
                  <div className="pl-11">
                    <div
                      className={`rounded-2xl border transition-colors ${
                        isDark
                          ? 'bg-[#151D2F]/90 border-white/[0.08]'
                          : 'bg-white border-slate-200/85'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => setSuggestionsExpanded((prev) => !prev)}
                        className="w-full flex items-center justify-between gap-2 px-3.5 py-2.5 text-left cursor-pointer"
                      >
                        <div className="flex items-center gap-2 text-[12.5px] font-medium">
                          <Lightbulb className="w-3.5 h-3.5 text-violet-500" />
                          <span className={isDark ? 'text-slate-200' : 'text-slate-700'}>
                            后续建议
                          </span>
                        </div>
                        {suggestionsExpanded ? (
                          <ChevronUp className="w-4 h-4 text-slate-400" />
                        ) : (
                          <ChevronDown className="w-4 h-4 text-slate-400" />
                        )}
                      </button>

                      {suggestionsExpanded && (
                        <div className="px-3.5 pb-3 pt-0.5 flex flex-wrap gap-2">
                          {latestSuggestions.map((item) => (
                            <button
                              key={item.label}
                              type="button"
                              onClick={() => onSendMessage(item.prompt)}
                              className={`group inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-[12px] font-medium transition-all cursor-pointer ${
                                isDark
                                  ? 'bg-[#111827] border-white/[0.08] text-slate-200 hover:border-violet-400/50 hover:text-white'
                                  : 'bg-slate-50/70 border-slate-200/90 text-slate-700 hover:border-violet-300 hover:bg-violet-50/50 hover:text-violet-700'
                              }`}
                            >
                              <span>{item.label}</span>
                              <ArrowRight className="w-3 h-3 opacity-60 transition-transform group-hover:translate-x-0.5" />
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                <div ref={bottomRef} />
              </div>
            )}
          </div>

          {/* 底部极简输入框（去掉了五大专项选择条，保留干净的发送与停止控制） */}
          <div className="relative z-10 shrink-0 px-6 pb-5 pt-2">
            <div className="max-w-[820px] mx-auto">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (loading) {
                    onStopStreaming();
                  } else {
                    onSendMessage();
                  }
                }}
                className={`rounded-2xl border p-3 transition-all duration-150 ${
                  isDark
                    ? 'bg-[#172136] border-white/[0.12] focus-within:border-violet-400 focus-within:ring-2 focus-within:ring-violet-500/20'
                    : 'bg-white border-slate-200/95 focus-within:border-violet-500 focus-within:ring-2 focus-within:ring-violet-500/15 shadow-[0_10px_28px_-16px_rgba(15,23,42,0.14)]'
                }`}
              >
                <textarea
                  ref={textareaRef}
                  rows={2}
                  value={input}
                  onChange={(e) => {
                    onChangeInput(e.target.value);
                    onResizeTextarea(e.target);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                      e.preventDefault();
                      if (!loading) onSendMessage();
                    }
                  }}
                  placeholder="向澜小弧提问，例如：统计当前资产概况、分析 10.24.18.14 攻击面或排查 CVE 漏洞..."
                  className={`w-full resize-none bg-transparent px-1 text-[13.5px] leading-relaxed focus:outline-none ${
                    isDark
                      ? 'text-slate-100 placeholder:text-slate-500'
                      : 'text-slate-900 placeholder:text-slate-400'
                  }`}
                />

                <div className="mt-2 flex items-center justify-between gap-3 px-1">
                  <span
                    className={`text-[11.5px] truncate ${
                      isDark ? 'text-slate-500' : 'text-slate-400'
                    }`}
                  >
                    Enter 发送 · Shift+Enter 换行
                  </span>

                  {loading ? (
                    <button
                      type="button"
                      onClick={onStopStreaming}
                      className={`h-8 px-3.5 rounded-xl border text-[12.5px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 ${
                        isDark
                          ? 'border-rose-400/35 bg-rose-500/15 text-rose-200 hover:bg-rose-500/25'
                          : 'border-rose-200 bg-rose-50 text-rose-600 hover:bg-rose-100'
                      }`}
                    >
                      <Square className="w-3 h-3 fill-current" />
                      停止生成
                    </button>
                  ) : (
                    <button
                      type="submit"
                      disabled={!input.trim()}
                      aria-label="发送消息"
                      className="h-8 px-3.5 rounded-xl bg-violet-600 hover:bg-violet-700 disabled:opacity-40 disabled:cursor-not-allowed text-white text-[12.5px] font-medium inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0"
                    >
                      <span>发送</span>
                      <ArrowUp className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </form>
            </div>
          </div>
        </section>

        {/* 3. 右侧「工具调用记录」侧栏（对标截图 4，支持实时状态与查看参数/结果） */}
        {hasAnyTools && toolPanelOpen && (
          <aside
            className={`hidden lg:flex w-[320px] shrink-0 flex-col border-l ${
              isDark
                ? 'border-white/[0.08] bg-[#151D2F]'
                : 'border-slate-200/80 bg-white'
            }`}
          >
            <div
              className={`h-14 px-4 flex items-center justify-between gap-2 border-b shrink-0 ${
                isDark ? 'border-white/[0.07]' : 'border-slate-200/75'
              }`}
            >
              <div className="flex items-center gap-2 min-w-0">
                {runningToolsCount > 0 ? (
                  <Loader2 className="w-4 h-4 text-violet-500 animate-spin shrink-0" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
                )}
                <span className="text-[13px] font-semibold truncate">
                  工具调用记录
                </span>
                <span
                  className={`text-[11.5px] tabular-nums ${
                    isDark ? 'text-slate-400' : 'text-slate-500'
                  }`}
                >
                  {activeTools.length}
                </span>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <span
                  className={`text-[11.5px] font-medium tabular-nums ${
                    runningToolsCount > 0
                      ? isDark
                        ? 'text-violet-300'
                        : 'text-violet-600'
                      : isDark
                        ? 'text-emerald-400'
                        : 'text-emerald-600'
                  }`}
                >
                  {runningToolsCount > 0
                    ? `执行中 ${doneToolsCount}/${activeTools.length}`
                    : `${doneToolsCount} 完成`}
                </span>
                <button
                  type="button"
                  onClick={() => setToolPanelOpen(false)}
                  title="收起工具调用记录"
                  aria-label="收起工具调用记录"
                  className={`p-1 rounded-md transition-colors cursor-pointer ${
                    isDark
                      ? 'text-slate-400 hover:text-white hover:bg-white/[0.06]'
                      : 'text-slate-400 hover:text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll p-3 space-y-2.5">
              {activeTools.map((tool) => {
                const expanded = Boolean(expandedToolIds[tool.id]);
                const isRunning = tool.status === 'running';

                return (
                  <div
                    key={tool.id}
                    className={`rounded-xl border p-3 transition-colors ${
                      isRunning
                        ? isDark
                          ? 'bg-violet-500/[0.08] border-violet-400/35'
                          : 'bg-violet-50/40 border-violet-200'
                        : isDark
                          ? 'bg-[#111827]/75 border-white/[0.08]'
                          : 'bg-slate-50/60 border-slate-200/80'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        {isRunning ? (
                          <Loader2 className="w-4 h-4 text-violet-500 animate-spin shrink-0" />
                        ) : (
                          <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
                        )}
                        <span
                          className={`font-mono text-[12px] font-semibold truncate ${
                            isDark ? 'text-slate-100' : 'text-slate-800'
                          }`}
                        >
                          {tool.name}
                        </span>
                      </div>

                      {tool.durationMs && !isRunning && (
                        <span
                          className={`font-mono text-[10.5px] tabular-nums shrink-0 ${
                            isDark ? 'text-slate-500' : 'text-slate-400'
                          }`}
                        >
                          {tool.durationMs}ms
                        </span>
                      )}
                    </div>

                    <div
                      className={`mt-1 text-[11.5px] ${
                        isDark ? 'text-slate-300' : 'text-slate-600'
                      }`}
                    >
                      {tool.label}
                    </div>

                    <div
                      className={`mt-1 font-mono text-[11px] truncate ${
                        isDark ? 'text-slate-500' : 'text-slate-400'
                      }`}
                    >
                      {tool.paramsPreview}
                    </div>

                    <button
                      type="button"
                      onClick={() => toggleToolDetail(tool.id)}
                      className={`mt-2 inline-flex items-center gap-1 text-[11px] font-medium transition-colors cursor-pointer ${
                        isDark
                          ? 'text-slate-400 hover:text-violet-300'
                          : 'text-slate-500 hover:text-violet-600'
                      }`}
                    >
                      <span>{expanded ? '收起参数 / 结果' : '查看参数 / 结果'}</span>
                      {expanded ? (
                        <ChevronUp className="w-3 h-3" />
                      ) : (
                        <ChevronDown className="w-3 h-3" />
                      )}
                    </button>

                    {expanded && (
                      <div
                        className={`mt-2.5 pt-2.5 border-t space-y-2 text-[11px] ${
                          isDark ? 'border-white/[0.08]' : 'border-slate-200/80'
                        }`}
                      >
                        <div>
                          <div
                            className={`mb-1 text-[10.5px] font-medium ${
                              isDark ? 'text-slate-400' : 'text-slate-500'
                            }`}
                          >
                            调用参数
                          </div>
                          <pre
                            className={`overflow-x-auto rounded-lg p-2 font-mono text-[10.5px] leading-relaxed ${
                              isDark
                                ? 'bg-[#0b101d] text-slate-300'
                                : 'bg-white border border-slate-200/80 text-slate-700'
                            }`}
                          >
                            {tool.paramsDetail}
                          </pre>
                        </div>

                        <div>
                          <div
                            className={`mb-1 text-[10.5px] font-medium ${
                              isDark ? 'text-slate-400' : 'text-slate-500'
                            }`}
                          >
                            返回结果
                          </div>
                          <pre
                            className={`overflow-x-auto rounded-lg p-2 font-mono text-[10.5px] leading-relaxed ${
                              isDark
                                ? 'bg-[#0b101d] text-emerald-200/90'
                                : 'bg-white border border-slate-200/80 text-slate-700'
                            }`}
                          >
                            {isRunning ? '执行中，等待工具返回...' : tool.resultDetail}
                          </pre>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </aside>
        )}
      </motion.div>

      {/* 安全沙箱 HTML 报告预览弹窗 */}
      <AnimatePresence>
        {reportPreview && (
          <motion.div
            key="html-report-modal"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-[70] flex items-center justify-center bg-slate-950/60 backdrop-blur-[2px] p-4"
            onClick={() => setReportPreview(null)}
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.97, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.97, y: 8 }}
              transition={{ duration: 0.16 }}
              onClick={(e) => e.stopPropagation()}
              className={`w-[min(980px,95vw)] h-[min(820px,88vh)] flex flex-col overflow-hidden rounded-2xl border shadow-2xl ${
                isDark
                  ? 'bg-[#151D2F] border-white/10 text-slate-100'
                  : 'bg-white border-slate-200 text-slate-900'
              }`}
            >
              <div
                className={`h-13 px-4 flex items-center justify-between gap-3 border-b shrink-0 ${
                  isDark ? 'border-white/[0.08]' : 'border-slate-200/80'
                }`}
              >
                <div className="flex items-center gap-2 min-w-0">
                  <FileCode2 className="w-4 h-4 text-emerald-500 shrink-0" />
                  <span className="text-[13.5px] font-semibold truncate">
                    HTML 报告预览 · {reportPreview.title}
                  </span>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() =>
                      handleDownloadHtmlReport(reportPreview.title, reportPreview.html)
                    }
                    className="h-8 px-3 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-[12px] font-medium inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    下载 .html 报告
                  </button>
                  <button
                    type="button"
                    onClick={() => setReportPreview(null)}
                    aria-label="关闭预览"
                    className={`p-1.5 rounded-lg cursor-pointer ${
                      isDark
                        ? 'text-slate-400 hover:text-white hover:bg-white/[0.06]'
                        : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100'
                    }`}
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>

              <div className="flex-1 min-h-0 bg-[#f4f7fb]">
                <iframe
                  title="HTML 安全报告预览"
                  sandbox=""
                  srcDoc={reportPreview.html}
                  className="w-full h-full border-0"
                />
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </>
  );
}
