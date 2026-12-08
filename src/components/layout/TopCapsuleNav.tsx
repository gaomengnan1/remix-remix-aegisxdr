import React, { useEffect, useRef, useState } from 'react';
import { motion, useReducedMotion } from 'motion/react';
import {
  ChevronDown,
  Gauge,
  HardDrive,
  LayoutGrid,
  LogOut,
  Moon,
  Radar,
  Settings,
  Settings2,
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
  onOpenSettings: () => void;
  onLogout: () => void;
  userName: string;
}

const SETTINGS_MENU_ITEMS: {
  id: SecondaryMenuId;
  label: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  {
    id: 'system-status',
    label: '系统状态',
    description: '服务健康 · 系统信息 · 授权',
    icon: Gauge,
  },
  {
    id: 'ndr-config',
    label: 'NDR 配置',
    description: '旁路镜像与协议解析',
    icon: Radar,
  },
  {
    id: 'agent-management',
    label: 'Agent 管理',
    description: '版本推送与安装卸载',
    icon: HardDrive,
  },
  {
    id: 'ui-kit',
    label: '组件规范',
    description: '交互组件样式规范库',
    icon: LayoutGrid,
  },
];

export function TopCapsuleNav({
  activePrimaryId,
  onSelectPrimary,
  onNavigate,
  theme,
  onToggleTheme,
  onOpenSettings,
  onLogout,
  userName,
}: TopCapsuleNavProps) {
  const prefersReducedMotion = useReducedMotion();

  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);
  const settingsRef = useRef<HTMLDivElement>(null);
  const settingsCloseTimerRef = useRef<number | null>(null);

  const primaryNavItems = MENU_STRUCTURE.filter(
    (item) => !PRIMARY_NAV_HIDDEN_IDS.includes(item.id)
  );

  const openSettingsMenu = () => {
    if (settingsCloseTimerRef.current) {
      window.clearTimeout(settingsCloseTimerRef.current);
      settingsCloseTimerRef.current = null;
    }
    setSettingsOpen(true);
  };

  const scheduleCloseSettingsMenu = () => {
    if (settingsCloseTimerRef.current) {
      window.clearTimeout(settingsCloseTimerRef.current);
    }
    settingsCloseTimerRef.current = window.setTimeout(() => {
      setSettingsOpen(false);
    }, 160);
  };

  useEffect(() => {
    return () => {
      if (settingsCloseTimerRef.current) window.clearTimeout(settingsCloseTimerRef.current);
    };
  }, []);

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(e.target as Node)) {
        setUserMenuOpen(false);
      }
      if (settingsRef.current && !settingsRef.current.contains(e.target as Node)) {
        setSettingsOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const capsuleBaseClass =
    'pointer-events-auto inline-flex items-center rounded-full bg-white/75 dark:bg-slate-900/75 backdrop-blur-2xl backdrop-saturate-150 border border-white/90 dark:border-white/12 ring-1 ring-slate-900/[0.04] dark:ring-white/[0.06] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_10px_28px_-8px_rgba(15,23,42,0.08),0_2px_6px_-1px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_14px_32px_-8px_rgba(2,6,23,0.65)]';

  return (
    <header className="pointer-events-none absolute top-0 inset-x-0 z-30 px-10 pt-5 pb-3">
      <div className="w-full flex items-center justify-between gap-3">
        {/* Left: Primary Navigation Frosted Glass Capsule */}
        <div className={`${capsuleBaseClass} max-w-full gap-1.5 py-1 pl-3.5 pr-1.5`}>
          {/* Brand Mark & Wordmark */}
          <button
            type="button"
            onClick={() => onSelectPrimary('workbench')}
            className="inline-flex items-center gap-2 pr-1.5 py-1 rounded-full hover:opacity-85 transition-opacity whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/45"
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
            aria-label="一级导航菜单"
            className="flex items-center gap-1 overflow-x-auto lg:overflow-visible no-scrollbar py-0.5 px-1"
          >
            {primaryNavItems.map((item) => {
              const isActive = item.id === activePrimaryId;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectPrimary(item.id)}
                  className={`relative px-4 py-1.5 rounded-full text-[13px] transition-colors duration-200 whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/50 ${
                    isActive
                      ? 'text-violet-950 dark:text-white font-semibold'
                      : 'text-slate-600 dark:text-slate-300 font-medium hover:text-violet-800 dark:hover:text-white hover:bg-violet-500/[0.06] dark:hover:bg-white/[0.07]'
                  }`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="top-capsule-active-bg"
                      transition={
                        prefersReducedMotion
                          ? { duration: 0 }
                          : { type: 'spring', stiffness: 420, damping: 34 }
                      }
                      className="absolute inset-0 rounded-full shadow-[0_4px_16px_-4px_rgba(139,92,246,0.32),0_2px_6px_-2px_rgba(56,189,248,0.16)] dark:shadow-[0_4px_20px_-3px_rgba(139,92,246,0.55),0_0_12px_-4px_rgba(217,70,239,0.3)]"
                    >
                      {/* Frosted Glass Core + Flowing Internal Aurora + Sweeping Sheen */}
                      <span className="absolute inset-0 rounded-full overflow-hidden bg-white/62 dark:bg-slate-900/60 backdrop-blur-xl backdrop-saturate-150 shadow-[inset_0_1px_1px_rgba(255,255,255,0.92)] dark:shadow-[inset_0_1px_1px_rgba(255,255,255,0.22)]">
                        {/* Flowing Neon Aurora */}
                        <span
                          aria-hidden="true"
                          className="animate-aurora-drift pointer-events-none absolute -inset-y-2 -inset-x-4 opacity-80 dark:opacity-95 blur-[8px]"
                          style={{
                            background:
                              'radial-gradient(circle at 28% 50%, rgba(139, 92, 246, 0.34), transparent 55%), radial-gradient(circle at 72% 45%, rgba(217, 70, 239, 0.24), transparent 55%), radial-gradient(circle at 50% 80%, rgba(56, 189, 248, 0.22), transparent 58%)',
                          }}
                        />
                        {/* Diagonal Specular Sheen */}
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
                    </motion.span>
                  )}
                  <span className="relative z-10">{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Right: Settings, Theme Toggle, Current User Capsule */}
        <div className={`${capsuleBaseClass} gap-1 p-1.5 shrink-0`}>
          {/* Settings: 配置入口移入右侧设置菜单 */}
          <div
            ref={settingsRef}
            className="relative"
            onMouseEnter={openSettingsMenu}
            onMouseLeave={scheduleCloseSettingsMenu}
          >
            <button
              type="button"
              onClick={() => setSettingsOpen((v) => !v)}
              aria-label="设置"
              aria-expanded={settingsOpen}
              title="设置"
              className={`p-2 rounded-full transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
                activePrimaryId === 'config' || settingsOpen
                  ? 'text-violet-700 dark:text-violet-300 bg-violet-500/[0.12] dark:bg-white/10'
                  : 'text-slate-600 dark:text-slate-300 hover:text-violet-800 dark:hover:text-white hover:bg-violet-500/[0.08] dark:hover:bg-white/10'
              }`}
            >
              <Settings className="w-4 h-4" />
            </button>

            {settingsOpen ? (
              <div
                className="absolute right-0 mt-2.5 w-[280px] rounded-2xl bg-white/95 dark:bg-slate-900/95 backdrop-blur-xl border border-slate-200 dark:border-slate-800 shadow-xl p-1.5 text-left z-50"
                onMouseEnter={openSettingsMenu}
                onMouseLeave={scheduleCloseSettingsMenu}
              >
                <p className="px-2.5 pt-1.5 pb-2 text-[10px] uppercase tracking-wide text-slate-400">
                  设置
                </p>
                {SETTINGS_MENU_ITEMS.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setSettingsOpen(false);
                        onNavigate('config', item.id);
                      }}
                      className="w-full flex items-start gap-2.5 px-2.5 py-2 rounded-xl hover:bg-violet-50 dark:hover:bg-violet-500/10 transition-colors"
                    >
                      <span className="mt-0.5 inline-flex h-7 w-7 items-center justify-center rounded-lg bg-slate-100 dark:bg-white/[0.06] text-slate-600 dark:text-slate-300 shrink-0">
                        <Icon className="w-3.5 h-3.5" />
                      </span>
                      <span className="min-w-0 text-left">
                        <span className="block text-[12.5px] font-medium text-slate-800 dark:text-slate-100">
                          {item.label}
                        </span>
                        <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                          {item.description}
                        </span>
                      </span>
                    </button>
                  );
                })}
                <div className="my-1.5 h-px bg-slate-200/80 dark:bg-white/[0.08]" />
                <button
                  type="button"
                  onClick={() => {
                    setSettingsOpen(false);
                    onOpenSettings();
                  }}
                  className="w-full flex items-center gap-2.5 px-2.5 py-2 rounded-xl hover:bg-slate-50 dark:hover:bg-white/[0.05] transition-colors"
                >
                  <span className="inline-flex h-7 w-7 items-center justify-center rounded-lg bg-slate-100 dark:bg-white/[0.06] text-slate-600 dark:text-slate-300 shrink-0">
                    <Settings2 className="w-3.5 h-3.5" />
                  </span>
                  <span className="text-[12.5px] font-medium text-slate-800 dark:text-slate-100">
                    偏好设置
                  </span>
                </button>
              </div>
            ) : null}
          </div>

          {/* Light / Dark Theme Toggle */}
          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? '切换为浅色模式' : '切换为深色模式'}
            title={theme === 'dark' ? '切换为浅色模式' : '切换为深色模式'}
            className="p-2 rounded-full text-slate-600 dark:text-slate-300 hover:text-violet-800 dark:hover:text-white hover:bg-violet-500/[0.08] dark:hover:bg-white/10 transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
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
              className="inline-flex items-center gap-2 pl-1 pr-2.5 py-1 rounded-full hover:bg-violet-500/[0.08] dark:hover:bg-white/10 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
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
    </header>
  );
}
