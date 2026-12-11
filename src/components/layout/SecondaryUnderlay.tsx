import React from 'react';
import { motion, useReducedMotion } from 'motion/react';
import {
  Activity,
  BookOpenCheck,
  Boxes,
  Cpu,
  FileWarning,
  Gauge,
  Globe,
  HardDrive,
  Layers,
  LayoutGrid,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  ScanSearch,
  ScrollText,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  UserRound,
  Users,
} from 'lucide-react';
import { PrimaryMenuId, PrimaryMenuItem, SecondaryMenuId } from '../../types/navigation';

const PRIMARY_ICONS: Record<PrimaryMenuId, React.ComponentType<{ className?: string }>> = {
  workbench: LayoutGrid,
  'risk-governance': Shield,
  risk: Radar,
  assets: Layers,
  objects: Boxes,
  incident: ScrollText,
  config: Settings,
};

const SECONDARY_ICONS: Record<SecondaryMenuId, React.ComponentType<{ className?: string }>> = {
  'vuln-intel': FileWarning,
  'scan-tasks': ScanSearch,
  'two-high-one-weak': ShieldAlert,
  'attack-surface': Globe,
  exposure: Globe,
  'asset-list': Server,
  'vuln-list': ShieldCheck,
  'policy-table': SlidersHorizontal,
  'network-traffic': Activity,
  'obj-asset-subnet': Network,
  'obj-domain-resource': Globe,
  'obj-high-risk-port': ShieldAlert,
  'obj-asset-category': Boxes,
  'obj-asset-owner': UserRound,
  'detection-rules': BookOpenCheck,
  'alert-logs': ShieldAlert,
  'block-logs': ShieldBan,
  'block-logs-policy': ShieldBan,
  'block-logs-ndr': ShieldBan,
  'scan-defense': ShieldBan,
  'threat-detection': ShieldAlert,
  'system-status': Gauge,
  'component-monitor': Activity,
  'ndr-config': Radar,
  'agent-management': HardDrive,
  'hawk-management': ScanSearch,
  'general-config': SlidersHorizontal,
  'model-management': Cpu,
  'user-management': Users,
  'operation-logs': ScrollText,
  'ui-kit': LayoutGrid,
};

interface SecondaryUnderlayProps {
  activePrimary: PrimaryMenuItem;
  activeSecondaryId: SecondaryMenuId;
  onSelectSecondary: (id: SecondaryMenuId) => void;
  isRevealed: boolean;
  isCollapsed: boolean;
  onToggleCollapse: () => void;
  theme: 'light' | 'dark';
}

export function SecondaryUnderlay({
  activePrimary,
  activeSecondaryId,
  onSelectSecondary,
  isRevealed,
  isCollapsed,
  onToggleCollapse,
  theme,
}: SecondaryUnderlayProps) {
  const prefersReducedMotion = useReducedMotion();
  const PrimaryIcon = PRIMARY_ICONS[activePrimary.id] ?? LayoutGrid;

  return (
    <motion.aside
      aria-label="二级导航菜单"
      aria-hidden={!isRevealed}
      initial={false}
      animate={{ width: isCollapsed ? 72 : 212 }}
      transition={
        prefersReducedMotion
          ? { duration: 0 }
          : { type: 'spring', stiffness: 220, damping: 28, mass: 0.9 }
      }
      className={`fixed inset-y-0 left-0 z-0 text-slate-200 flex flex-col select-none overflow-hidden transition-colors duration-300 ${
        theme === 'dark' ? 'bg-[#232632]' : 'bg-[#191F2E]'
      }`}
    >
      {/* Clean smoked-graphite depth gradient */}
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            theme === 'dark'
              ? 'linear-gradient(180deg, #262936 0%, #20232E 100%)'
              : 'linear-gradient(180deg, #1E2434 0%, #151A27 100%)',
        }}
      />

      {/* Right-edge ambient recess shadow (light mode only; dark mode relies on curved board shadow) */}
      {theme !== 'dark' && (
        <div
          className="pointer-events-none absolute inset-y-0 right-0 w-7"
          style={{
            background: 'linear-gradient(90deg, transparent 0%, rgba(2, 6, 23, 0.7) 100%)',
          }}
        />
      )}

      <motion.div
        initial={false}
        animate={{
          opacity: isRevealed ? 1 : 0.25,
          x: prefersReducedMotion ? 0 : isRevealed ? 0 : -18,
          scale: prefersReducedMotion ? 1 : isRevealed ? 1 : 0.97,
        }}
        transition={
          prefersReducedMotion
            ? { duration: 0 }
            : { type: 'spring', stiffness: 280, damping: 30, mass: 0.85 }
        }
        className={`relative z-10 flex flex-col h-full pt-5 pb-5 ${
          isCollapsed ? 'px-2.5' : 'px-3'
        }`}
      >
        {/* Module Header inside revealed drawer (vertically aligned with TopCapsuleNav) */}
        {isCollapsed ? (
          <div className="h-11 pb-3 mb-0.5 border-b border-white/[0.08] flex items-center justify-center box-content">
            <button
              type="button"
              tabIndex={isRevealed ? 0 : -1}
              onClick={onToggleCollapse}
              title={`展开「${activePrimary.label}」导航`}
              aria-label="展开左侧导航"
              className="w-10 h-10 rounded-xl bg-white/[0.06] hover:bg-violet-500/20 border border-white/10 hover:border-violet-400/40 text-slate-300 hover:text-white flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/65"
            >
              <PanelLeftOpen className="w-4 h-4" />
            </button>
          </div>
        ) : (
          <div className="h-11 px-2.5 pb-3 mb-0.5 border-b border-white/[0.08] flex items-center justify-between gap-2 box-content">
            <h2 className="flex items-center gap-2.5 min-w-0 text-[14px] font-semibold text-white/95 font-display tracking-tight">
              <PrimaryIcon className="w-4 h-4 text-violet-300 shrink-0" />
              <span className="truncate">{activePrimary.label}</span>
            </h2>
            <button
              type="button"
              tabIndex={isRevealed ? 0 : -1}
              onClick={onToggleCollapse}
              title="折叠为图标导航"
              aria-label="折叠左侧导航"
              className="w-7 h-7 -mr-1 rounded-lg text-slate-400 hover:text-white hover:bg-white/[0.08] flex items-center justify-center transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/65"
            >
              <PanelLeftClose className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Secondary Navigation List */}
        <nav
          className={`mt-3.5 flex-1 overflow-y-auto underlay-scroll space-y-1.5 ${
            isCollapsed ? 'px-0.5' : 'pr-0.5'
          }`}
        >
          {activePrimary.secondaryItems.map((item) => {
            const Icon = SECONDARY_ICONS[item.id];
            const isActive =
              item.id === activeSecondaryId ||
              (item.id === 'block-logs' &&
                (activeSecondaryId === 'block-logs-policy' ||
                  activeSecondaryId === 'block-logs-ndr'));
            return (
              <button
                key={item.id}
                type="button"
                tabIndex={isRevealed ? 0 : -1}
                onClick={() => onSelectSecondary(item.id)}
                title={isCollapsed ? item.label : undefined}
                aria-label={item.label}
                className={`group relative flex items-center transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/65 ${
                  isCollapsed
                    ? 'w-11 h-11 mx-auto justify-center rounded-xl'
                    : 'w-full text-left px-2.5 py-2 rounded-xl gap-2.5'
                } ${
                  isActive
                    ? 'text-white'
                    : 'text-slate-300 hover:text-white hover:bg-white/[0.06]'
                }`}
              >
                {isActive && (
                  <motion.span
                    layoutId="secondary-active-bg"
                    transition={{ type: 'spring', stiffness: 380, damping: 32 }}
                    className="absolute inset-0 rounded-xl bg-white/[0.11] backdrop-blur-md ring-1 ring-white/18 shadow-[inset_0_1px_0_rgba(255,255,255,0.20),0_4px_14px_-2px_rgba(0,0,0,0.32)]"
                  />
                )}
                <Icon
                  className={`relative z-10 shrink-0 transition-colors ${
                    isCollapsed ? 'w-[18px] h-[18px]' : 'w-4 h-4'
                  } ${
                    isActive ? 'text-violet-300' : 'text-slate-400 group-hover:text-violet-300'
                  }`}
                />
                {!isCollapsed && (
                  <div className="relative z-10 min-w-0 flex-1 flex items-center justify-between gap-1.5">
                    <span className="text-[13px] font-medium whitespace-nowrap truncate">
                      {item.label}
                    </span>
                  </div>
                )}
              </button>
            );
          })}
        </nav>

        {/* Bottom spatial hint / collapse toggle */}
        {!isCollapsed && (
          <div className="mt-3 pt-3 border-t border-white/10 px-2.5">
            <p className="text-[11px] text-slate-400/85 leading-relaxed">
              点击顶部「Dashboard」「两高一弱」或「事件管理」即可平滑收回此面板
            </p>
          </div>
        )}
      </motion.div>
    </motion.aside>
  );
}
