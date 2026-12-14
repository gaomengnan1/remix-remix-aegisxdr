import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import {
  ArrowUpRight,
  ChevronDown,
  LogOut,
  Moon,
  Orbit,
  Settings,
  Sun,
} from 'lucide-react';
import {
  MENU_STRUCTURE,
  PRIMARY_NAV_HIDDEN_IDS,
  PrimaryMenuId,
  SecondaryMenuId,
} from '../../types/navigation';

interface TopCapsuleNavProps {
  activePrimaryId: PrimaryMenuId;
  onSelectPrimary: (id: PrimaryMenuId) => void;
  onNavigate: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
  onOpenSettings?: () => void;
  onLogout: () => void;
  userName: string;
  renderRightCapsule?: boolean;
}

/** 三维风险拓扑工作台独立页（新标签打开） */
export const NETWORK_GOVERNANCE_APP_PATH = '/network-governance';

const CAPSULE_BASE_CLASS =
  'pointer-events-auto inline-flex items-center rounded-full bg-white/78 dark:bg-slate-900/78 backdrop-blur-2xl backdrop-saturate-150 border border-white/90 dark:border-white/12 ring-1 ring-slate-900/[0.04] dark:ring-white/[0.06] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_10px_28px_-8px_rgba(15,23,42,0.08),0_2px_6px_-1px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_14px_32px_-8px_rgba(2,6,23,0.65)]';

export function TopCapsuleRightActions({
  activePrimaryId,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
  userName,
}: Pick<
  TopCapsuleNavProps,
  'activePrimaryId' | 'onNavigate' | 'theme' | 'onToggleTheme' | 'onLogout' | 'userName'
>) {
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  return (
    <div className="pointer-events-none inline-flex items-center gap-2 shrink-0">
      {/* 独立突出入口：三维风险拓扑分析工作台 */}
      <a
        href={NETWORK_GOVERNANCE_APP_PATH}
        aria-label="打开三维拓扑分析工作台"
        title="网络风险治理与主动防护 · 三维拓扑分析"
        className="group relative overflow-hidden pointer-events-auto inline-flex items-center gap-1.5 h-11 pl-2 pr-2.5 rounded-full whitespace-nowrap shrink-0 cursor-pointer backdrop-blur-2xl backdrop-saturate-150 bg-white/88 dark:bg-[#161B30]/88 border border-violet-300/75 dark:border-violet-400/35 ring-1 ring-violet-500/[0.08] dark:ring-violet-400/[0.12] shadow-[inset_0_1px_0_rgba(255,255,255,0.96),0_8px_20px_-6px_rgba(109,40,217,0.20),0_2px_6px_-1px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.16),0_10px_24px_-6px_rgba(109,40,217,0.42)] hover:border-violet-400 dark:hover:border-violet-300/55 hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.98),0_10px_24px_-5px_rgba(109,40,217,0.28)] dark:hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_12px_28px_-6px_rgba(124,58,237,0.52)] transition-all duration-200 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
      >
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 opacity-70 group-hover:opacity-100 transition-opacity duration-300"
          style={{
            background:
              'radial-gradient(circle at 20% 50%, rgba(124, 58, 237, 0.12), transparent 58%), radial-gradient(circle at 88% 50%, rgba(56, 189, 248, 0.10), transparent 52%)',
          }}
        />
        <span className="relative z-10 w-6 h-6 rounded-full bg-gradient-to-br from-violet-500/16 via-indigo-500/12 to-sky-500/16 dark:from-violet-400/25 dark:via-indigo-400/20 dark:to-sky-400/20 ring-1 ring-inset ring-violet-500/25 dark:ring-violet-300/30 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0 transition-transform duration-300 group-hover:rotate-45">
          <Orbit className="w-3.5 h-3.5" strokeWidth={2} />
        </span>
        <span className="relative z-10 text-xs font-semibold tracking-tight text-slate-800 dark:text-slate-100 group-hover:text-violet-950 dark:group-hover:text-white transition-colors">
          拓扑分析
        </span>
        <ArrowUpRight
          className="relative z-10 w-3 h-3 text-slate-400 dark:text-slate-400 group-hover:text-violet-600 dark:group-hover:text-violet-300 shrink-0 transition-all duration-200 group-hover:translate-x-[1.5px] group-hover:-translate-y-[1.5px]"
          strokeWidth={2.2}
        />
      </a>

      {/* 系统工具与用户胶囊 */}
      <div className={`${CAPSULE_BASE_CLASS} h-11 gap-1 px-1.5 shrink-0`}>
        {/* Settings: 点击直接跳转到设置首个二级菜单（系统状态） */}
        <button
          type="button"
          onClick={() => onNavigate('config', 'system-status')}
          aria-label="设置"
          title="进入系统设置"
          className={`w-8 h-8 rounded-full flex items-center justify-center transition-colors shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
            activePrimaryId === 'config'
              ? 'text-violet-700 dark:text-violet-300 bg-violet-500/[0.12] dark:bg-white/10'
              : 'text-slate-600 dark:text-slate-300 hover:text-violet-800 dark:hover:text-white hover:bg-violet-500/[0.08] dark:hover:bg-white/10'
          }`}
        >
          <Settings className="w-4 h-4" />
        </button>

        {/* Light / Dark Theme Toggle */}
        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? '切换为浅色模式' : '切换为深色模式'}
          title={theme === 'dark' ? '切换为浅色模式' : '切换为深色模式'}
          className="w-8 h-8 rounded-full flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-violet-800 dark:hover:text-white hover:bg-violet-500/[0.08] dark:hover:bg-white/10 transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
        >
          {theme === 'dark' ? (
            <Sun className="w-4 h-4" />
          ) : (
            <Moon className="w-4 h-4" />
          )}
        </button>

        <span
          aria-hidden="true"
          className="h-4 w-px bg-slate-900/10 dark:bg-white/15 mx-0.5 shrink-0"
        />

        {/* Current Logged-in User */}
        <div ref={userMenuRef} className="relative">
          <button
            type="button"
            onClick={() => setUserMenuOpen((v) => !v)}
            className="h-8 inline-flex items-center gap-2 pl-1 pr-2.5 rounded-full hover:bg-violet-500/[0.08] dark:hover:bg-white/10 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
          >
          <span className="w-6 h-6 rounded-full bg-gradient-to-br from-violet-600 to-purple-800 text-white text-[11px] font-semibold flex items-center justify-center shrink-0 shadow-xs">
            {userName.slice(0, 1)}
          </span>
          <span className="text-xs font-medium text-slate-800 dark:text-slate-100 whitespace-nowrap">
            {userName}
          </span>
          <ChevronDown className="w-3 h-3 text-slate-400 shrink-0" />
        </button>

        {userMenuOpen && (
          <div className="absolute right-0 mt-2.5 w-36 rounded-2xl bg-white/95 dark:bg-slate-900/95 backdrop-blur-xl border border-slate-200 dark:border-slate-800 shadow-xl p-1.5 text-left z-50">
            <button
              type="button"
              onClick={() => {
                setUserMenuOpen(false);
                onLogout();
              }}
              className="w-full inline-flex items-center gap-2 px-3 py-2 rounded-xl text-xs font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition-colors"
            >
              <LogOut className="w-3.5 h-3.5 shrink-0" />
              <span>退出登录</span>
            </button>
          </div>
        )}
      </div>
      </div>
    </div>
  );
}

export function TopCapsuleNav({
  activePrimaryId,
  onSelectPrimary,
  onNavigate,
  theme,
  onToggleTheme,
  onLogout,
  userName,
  renderRightCapsule = true,
}: TopCapsuleNavProps) {
  const navRef = useRef<HTMLElement>(null);
  const buttonRefs = useRef<Partial<Record<PrimaryMenuId, HTMLButtonElement | null>>>({});
  const [pillRect, setPillRect] = useState<{ left: number; width: number; ready: boolean }>({
    left: 0,
    width: 0,
    ready: false,
  });

  const primaryNavItems = MENU_STRUCTURE.filter(
    (item) => !PRIMARY_NAV_HIDDEN_IDS.includes(item.id)
  );

  const isActivePrimaryInBar = primaryNavItems.some((item) => item.id === activePrimaryId);

  useLayoutEffect(() => {
    const updatePill = () => {
      const btn = buttonRefs.current[activePrimaryId];
      if (!btn) {
        setPillRect((prev) => (prev.ready ? { ...prev, ready: false } : prev));
        return;
      }
      const nextLeft = btn.offsetLeft;
      const nextWidth = btn.offsetWidth;
      setPillRect((prev) =>
        prev.left === nextLeft && prev.width === nextWidth && prev.ready
          ? prev
          : { left: nextLeft, width: nextWidth, ready: true }
      );
    };

    updatePill();
    const navEl = navRef.current;
    if (!navEl || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(updatePill);
    ro.observe(navEl);
    return () => ro.disconnect();
  }, [activePrimaryId, isActivePrimaryInBar]);

  return (
    <header className="pointer-events-none absolute top-0 inset-x-0 z-30 px-10 pt-5 pb-3">
      <div className="w-full flex items-center justify-between gap-3">
        {/* Left: Primary Navigation Frosted Glass Capsule */}
        <div
          className={`${CAPSULE_BASE_CLASS} ${
            renderRightCapsule ? 'max-w-full' : 'max-w-[calc(100%-340px)]'
          } h-11 gap-1.5 pl-3.5 pr-1.5`}
        >
          {/* Brand Mark & Wordmark */}
          <button
            type="button"
            onClick={() => onSelectPrimary('workbench')}
            className="h-8 inline-flex items-center gap-2 pr-1.5 rounded-full hover:opacity-85 transition-opacity whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/45"
          >
            <span
              aria-hidden="true"
              className="w-5 h-5 rounded-md bg-gradient-to-br from-violet-600 to-purple-900 shadow-[inset_0_1px_0_rgba(255,255,255,0.32),0_2px_6px_rgba(109,40,217,0.35)] shrink-0"
            />
            <span className="text-sm font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
              AegisXDR
            </span>
          </button>

          {/* Subtle Glass Divider */}
          <span
            aria-hidden="true"
            className="h-4 w-px bg-slate-900/10 dark:bg-white/15 mx-1 shrink-0"
          />

          {/* Primary Navigation Links */}
          <nav
            ref={navRef}
            aria-label="一级导航菜单"
            className="relative h-9 flex items-center gap-1 overflow-x-auto lg:overflow-visible no-scrollbar py-0.5 px-1"
          >
            {/* Persistent GPU-sliding active pill (local coordinates so parent drawer motion never causes drift or neon reset) */}
            <span
              aria-hidden="true"
              style={{
                width: pillRect.width,
                transform: `translate3d(${pillRect.left}px, 0, 0)`,
              }}
              className={`glass-board-transition pointer-events-none absolute left-0 top-0.5 bottom-0.5 rounded-full shadow-[0_4px_16px_-4px_rgba(139,92,246,0.32),0_2px_6px_-2px_rgba(56,189,248,0.16)] dark:shadow-[0_4px_20px_-3px_rgba(139,92,246,0.55),0_0_12px_-4px_rgba(217,70,239,0.3)] transition-[transform,width,opacity] duration-[320ms] ease-[cubic-bezier(0.32,0.72,0,1)] ${
                pillRect.ready && isActivePrimaryInBar ? 'opacity-100' : 'opacity-0'
              }`}
            >
              {/* Frosted Glass Core + Flowing Internal Aurora + Sweeping Sheen */}
              <span className="absolute inset-0 rounded-full overflow-hidden bg-white/72 dark:bg-slate-900/68 shadow-[inset_0_1px_1px_rgba(255,255,255,0.92)] dark:shadow-[inset_0_1px_1px_rgba(255,255,255,0.22)]">
                <span
                  aria-hidden="true"
                  className="animate-aurora-drift pointer-events-none absolute -inset-y-2 -inset-x-4 opacity-80 dark:opacity-95 blur-[8px]"
                  style={{
                    background:
                      'radial-gradient(circle at 28% 50%, rgba(139, 92, 246, 0.34), transparent 55%), radial-gradient(circle at 72% 45%, rgba(217, 70, 239, 0.24), transparent 55%), radial-gradient(circle at 50% 80%, rgba(56, 189, 248, 0.22), transparent 58%)',
                  }}
                />
                <span
                  aria-hidden="true"
                  className="animate-glass-sheen pointer-events-none absolute inset-y-0 w-1/2 bg-gradient-to-r from-transparent via-white/55 dark:via-white/25 to-transparent"
                />
              </span>

              {/* Rotating Conic Neon Edge Ring */}
              <span
                aria-hidden="true"
                className="neon-glass-ring pointer-events-none absolute inset-0 rounded-full overflow-hidden"
              >
                <span
                  className="animate-neon-spin absolute left-1/2 top-1/2 w-[220%] aspect-square"
                  style={{
                    background:
                      'conic-gradient(from 0deg, rgba(139, 92, 246, 0.22) 0deg, rgba(139, 92, 246, 0.92) 75deg, rgba(232, 121, 249, 0.85) 135deg, rgba(56, 189, 248, 0.78) 195deg, rgba(139, 92, 246, 0.22) 275deg, rgba(139, 92, 246, 0.22) 360deg)',
                  }}
                />
              </span>
            </span>

            {primaryNavItems.map((item) => {
              const isActive = item.id === activePrimaryId;
              return (
                <button
                  key={item.id}
                  ref={(el) => {
                    buttonRefs.current[item.id] = el;
                  }}
                  type="button"
                  onClick={() => onSelectPrimary(item.id)}
                  className={`relative h-8 inline-flex items-center px-4 rounded-full text-[13px] transition-colors duration-200 whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/50 ${
                    isActive
                      ? 'text-violet-950 dark:text-white font-semibold'
                      : 'text-slate-600 dark:text-slate-300 font-medium hover:text-violet-800 dark:hover:text-white hover:bg-violet-500/[0.06] dark:hover:bg-white/[0.07]'
                  }`}
                >
                  <span className="relative z-10">{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Right: Settings, Theme Toggle, Current User Capsule */}
        {renderRightCapsule && (
          <TopCapsuleRightActions
            activePrimaryId={activePrimaryId}
            onNavigate={onNavigate}
            theme={theme}
            onToggleTheme={onToggleTheme}
            onLogout={onLogout}
            userName={userName}
          />
        )}
      </div>
    </header>
  );
}
