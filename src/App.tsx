/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useMemo, useState, useTransition } from 'react';
import { LanXiaoHuAssistant } from './components/common/LanXiaoHuAssistant';
import { SettingsModal } from './components/common/SettingsModal';
import { SecondaryUnderlay } from './components/layout/SecondaryUnderlay';
import {
  NETWORK_GOVERNANCE_APP_PATH,
  TopCapsuleNav,
  TopCapsuleRightActions,
} from './components/layout/TopCapsuleNav';
import { AssetsView } from './components/views/AssetsView';
import { ConfigView } from './components/views/ConfigView';
import { IncidentView } from './components/views/IncidentView';
import { ObjectsView } from './components/views/ObjectsView';
import { RiskDiscoveryView } from './components/views/RiskDiscoveryView';
import { RiskGovernanceView } from './components/views/RiskGovernanceView';
import { WorkbenchView } from './components/views/WorkbenchView';
import { AegisToastProvider } from './components/aegis/AegisToast';
import { AuditLogProvider } from './context/AuditLogContext';
import { IncidentProvider } from './context/IncidentContext';
import { RiskDiscoveryProvider } from './context/RiskDiscoveryContext';
import { ThreatEngineProvider } from './context/ThreatEngineContext';
import { NetworkGovernanceWorkbench } from './modules/network-governance';
import { MENU_STRUCTURE, PrimaryMenuId, SecondaryMenuId } from './types/navigation';

const DRAWER_EXPANDED_WIDTH = 212;
const DRAWER_COLLAPSED_WIDTH = 72;

function isNetworkGovernanceStandaloneRoute() {
  if (typeof window === 'undefined') return false;
  const path = window.location.pathname.replace(/\/+$/, '') || '/';
  return (
    path === NETWORK_GOVERNANCE_APP_PATH ||
    path.endsWith(NETWORK_GOVERNANCE_APP_PATH) ||
    new URLSearchParams(window.location.search).get('app') === 'network-governance'
  );
}

function closeOrLeaveNetworkGovernance() {
  window.location.assign('/');
}

export default function App() {
  if (isNetworkGovernanceStandaloneRoute()) {
    if (typeof document !== 'undefined') {
      document.title = '网络风险治理与主动防护工作台';
    }
    return (
      <NetworkGovernanceWorkbench onExit={closeOrLeaveNetworkGovernance} />
    );
  }

  return (
    <AuditLogProvider>
      <RiskDiscoveryProvider>
        <AegisToastProvider>
          <ThreatEngineProvider>
            <IncidentProvider>
              <AppShell />
            </IncidentProvider>
          </ThreatEngineProvider>
        </AegisToastProvider>
      </RiskDiscoveryProvider>
    </AuditLogProvider>
  );
}

function AppShell() {
  const [, startNavTransition] = useTransition();
  const [activePrimaryId, setActivePrimaryId] = useState<PrimaryMenuId>('workbench');
  const [lastDrawerPrimaryId, setLastDrawerPrimaryId] = useState<PrimaryMenuId>('assets');
  const [secondarySelectionByPrimary, setSecondarySelectionByPrimary] = useState<
    Partial<Record<PrimaryMenuId, SecondaryMenuId>>
  >({
    'risk-governance': 'two-high-one-weak',
    risk: 'vuln-intel',
    assets: 'asset-list',
    objects: 'obj-asset-subnet',
    config: 'system-status',
  });
  const [renderedPrimaryId, setRenderedPrimaryId] = useState<PrimaryMenuId>('workbench');
  const [renderedSecondaryByPrimary, setRenderedSecondaryByPrimary] = useState<
    Partial<Record<PrimaryMenuId, SecondaryMenuId>>
  >({
    'risk-governance': 'two-high-one-weak',
    risk: 'vuln-intel',
    assets: 'asset-list',
    objects: 'obj-asset-subnet',
    config: 'system-status',
  });
  const [isSidebarCollapsed, setIsSidebarCollapsed] = useState(false);
  const [theme, setTheme] = useState<'light' | 'dark'>('light');
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [isLoggedOut, setIsLoggedOut] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
  }, [theme]);

  const activePrimary = useMemo(
    () => MENU_STRUCTURE.find((m) => m.id === activePrimaryId) || MENU_STRUCTURE[0],
    [activePrimaryId]
  );

  // Keep showing the last opened drawer's items underneath while the glass board slides closed
  const underlayPrimary = useMemo(() => {
    if (activePrimary.hasSubmenu) return activePrimary;
    return MENU_STRUCTURE.find((m) => m.id === lastDrawerPrimaryId) || MENU_STRUCTURE[1];
  }, [activePrimary, lastDrawerPrimaryId]);

  const activeSecondaryId: SecondaryMenuId =
    secondarySelectionByPrimary[underlayPrimary.id] ||
    underlayPrimary.secondaryItems[0]?.id ||
    'vuln-intel';

  const renderedPrimaryMeta = useMemo(
    () => MENU_STRUCTURE.find((m) => m.id === renderedPrimaryId) || MENU_STRUCTURE[0],
    [renderedPrimaryId]
  );
  const renderedSecondaryId: SecondaryMenuId =
    renderedSecondaryByPrimary[renderedPrimaryMeta.id] ||
    renderedPrimaryMeta.secondaryItems[0]?.id ||
    'vuln-intel';

  const isDrawerRevealed = activePrimary.hasSubmenu;
  const drawerWidth = isSidebarCollapsed ? DRAWER_COLLAPSED_WIDTH : DRAWER_EXPANDED_WIDTH;
  const activeOffset = isDrawerRevealed ? drawerWidth : 0;

  const handleSelectPrimary = (id: PrimaryMenuId) => {
    const target = MENU_STRUCTURE.find((m) => m.id === id);
    if (!target) return;
    setActivePrimaryId(id);
    if (target.hasSubmenu) {
      setLastDrawerPrimaryId(id);
      if (!secondarySelectionByPrimary[id] && target.secondaryItems[0]) {
        setSecondarySelectionByPrimary((prev) => ({
          ...prev,
          [id]: target.secondaryItems[0].id,
        }));
      }
    }
    startNavTransition(() => {
      setRenderedPrimaryId(id);
      if (target.hasSubmenu && !renderedSecondaryByPrimary[id] && target.secondaryItems[0]) {
        setRenderedSecondaryByPrimary((prev) => ({
          ...prev,
          [id]: target.secondaryItems[0].id,
        }));
      }
    });
  };

  const handleSelectSecondary = (subId: SecondaryMenuId) => {
    const targetPrimary = activePrimaryId;
    setSecondarySelectionByPrimary((prev) => ({
      ...prev,
      [targetPrimary]: subId,
    }));
    startNavTransition(() => {
      setRenderedSecondaryByPrimary((prev) => ({
        ...prev,
        [targetPrimary]: subId,
      }));
    });
  };

  const handleNavigate = (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => {
    const target = MENU_STRUCTURE.find((m) => m.id === primary);
    if (!target) return;
    setActivePrimaryId(primary);
    if (target.hasSubmenu) {
      setLastDrawerPrimaryId(primary);
    }
    if (secondary) {
      setSecondarySelectionByPrimary((prev) => ({
        ...prev,
        [primary]: secondary,
      }));
    } else if (target.hasSubmenu && !secondarySelectionByPrimary[primary] && target.secondaryItems[0]) {
      setSecondarySelectionByPrimary((prev) => ({
        ...prev,
        [primary]: target.secondaryItems[0].id,
      }));
    }
    startNavTransition(() => {
      setRenderedPrimaryId(primary);
      if (secondary) {
        setRenderedSecondaryByPrimary((prev) => ({
          ...prev,
          [primary]: secondary,
        }));
      } else if (target.hasSubmenu && !renderedSecondaryByPrimary[primary] && target.secondaryItems[0]) {
        setRenderedSecondaryByPrimary((prev) => ({
          ...prev,
          [primary]: target.secondaryItems[0].id,
        }));
      }
    });
  };

  const renderPageContent = () => {
    switch (renderedPrimaryId) {
      case 'workbench':
        return <WorkbenchView onNavigate={handleNavigate} />;
      case 'risk-governance':
        return (
          <RiskGovernanceView
            activeSubId={renderedSecondaryByPrimary['risk-governance'] || 'two-high-one-weak'}
            onNavigate={handleNavigate}
          />
        );
      case 'risk':
        return (
          <RiskDiscoveryView
            activeSubId={renderedSecondaryByPrimary.risk || 'vuln-intel'}
            onNavigate={handleNavigate}
          />
        );
      case 'assets':
        return (
          <AssetsView
            activeSubId={renderedSecondaryByPrimary.assets || 'asset-list'}
          />
        );
      case 'objects':
        return (
          <ObjectsView
            activeSubId={renderedSecondaryByPrimary.objects || 'obj-asset-subnet'}
          />
        );
      case 'incident':
        return <IncidentView />;
      case 'config':
        return (
          <ConfigView
            activeSubId={renderedSecondaryByPrimary.config || 'system-status'}
            onNavigate={handleNavigate}
          />
        );
      default:
        return null;
    }
  };

  if (isLoggedOut) {
    return (
      <div className="w-screen h-screen flex items-center justify-center bg-[#F4F7FB] dark:bg-[#0B111D] px-6">
        <div className="w-full max-w-sm rounded-2xl bg-white/85 dark:bg-slate-900/85 backdrop-blur-xl border border-slate-200/90 dark:border-slate-800 shadow-2xl p-6 text-center space-y-5">
          <div className="mx-auto w-11 h-11 rounded-xl bg-gradient-to-br from-violet-600 to-purple-900 shadow-md" />
          <div>
            <h1 className="text-lg font-semibold text-slate-900 dark:text-white font-display">
              已退出 AegisXDR 控制台
            </h1>
            <p className="mt-1.5 text-[13px] text-slate-500 dark:text-slate-400">
              当前账号会话已安全注销，点击下方按钮可重新登录。
            </p>
          </div>
          <button
            type="button"
            onClick={() => setIsLoggedOut(false)}
            className="w-full px-4 py-2 rounded-xl bg-violet-600 hover:bg-violet-700 text-white text-sm font-medium transition-colors"
          >
            重新登录（林致远）
          </button>
        </div>
      </div>
    );
  }

  return (
    <div
      className="relative w-screen h-screen overflow-hidden"
      style={{
        background:
          theme === 'dark'
            ? 'linear-gradient(180deg, #262936 0%, #20232E 100%)'
            : 'linear-gradient(180deg, #1E2434 0%, #151A27 100%)',
      }}
    >
      {/* Underlying Left Layer: Secondary Navigation Panel (covered in full-screen mode) */}
      <SecondaryUnderlay
        activePrimary={underlayPrimary}
        activeSecondaryId={activeSecondaryId}
        onSelectSecondary={handleSelectSecondary}
        isRevealed={isDrawerRevealed}
        isCollapsed={isSidebarCollapsed}
        onToggleCollapse={() => setIsSidebarCollapsed((prev) => !prev)}
        theme={theme}
      />

      {/* Unified Foreground Glass Board ("大玻璃板"): Top Capsule Nav + Main Body slide together on GPU translate3d */}
      <div
        style={{
          transform: `translate3d(${activeOffset}px, 0, 0)`,
          borderTopLeftRadius: isDrawerRevealed ? 22 : 0,
          borderBottomLeftRadius: isDrawerRevealed ? 22 : 0,
          willChange: 'transform, border-radius',
        }}
        className="glass-board-transition absolute inset-y-0 left-0 w-screen z-10 flex flex-col bg-[#F4F7FB] dark:bg-[#111827] transition-[transform,border-radius] duration-[360ms] ease-[cubic-bezier(0.32,0.72,0,1)]"
      >
        {/* Curved left elevated cast shadow following the 22px corner radius */}
        <div
          aria-hidden="true"
          className={`glass-board-transition pointer-events-none absolute inset-0 z-0 rounded-l-[inherit] transition-opacity duration-[360ms] ease-[cubic-bezier(0.32,0.72,0,1)] ${
            isDrawerRevealed ? 'opacity-100' : 'opacity-0'
          }`}
          style={{
            boxShadow:
              theme === 'dark'
                ? '-16px 0 36px -4px rgba(0, 0, 0, 0.65), -4px 0 12px -2px rgba(0, 0, 0, 0.45)'
                : '-16px 0 36px -6px rgba(2, 6, 23, 0.65), -4px 0 12px -2px rgba(2, 6, 23, 0.42)',
          }}
        />

        {/* Curved corner inset rim highlight that follows the 22px corners and feathers out cleanly */}
        <div
          aria-hidden="true"
          className={`glass-board-transition pointer-events-none absolute inset-0 z-30 rounded-l-[inherit] transition-opacity duration-[360ms] ease-[cubic-bezier(0.32,0.72,0,1)] ${
            isDrawerRevealed ? 'opacity-100' : 'opacity-0'
          }`}
          style={{
            borderLeft:
              theme === 'dark'
                ? '1px solid rgba(255, 255, 255, 0.16)'
                : '1px solid rgba(255, 255, 255, 0.85)',
            borderTop:
              theme === 'dark'
                ? '1px solid rgba(255, 255, 255, 0.12)'
                : '1px solid rgba(255, 255, 255, 0.72)',
            borderBottom:
              theme === 'dark'
                ? '1px solid rgba(255, 255, 255, 0.08)'
                : '1px solid rgba(255, 255, 255, 0.42)',
            WebkitMaskImage:
              'linear-gradient(90deg, #000 0px, #000 32px, transparent 110px)',
            maskImage:
              'linear-gradient(90deg, #000 0px, #000 32px, transparent 110px)',
          }}
        />

        {/* Inner clipped glass board content */}
        <div
          className="relative z-10 flex-1 min-h-0 flex flex-col overflow-hidden rounded-l-[inherit]"
          style={{
            background:
              theme === 'dark'
                ? 'radial-gradient(ellipse 65% 28% at 32% 0%, rgba(124, 58, 237, 0.08) 0%, rgba(17, 24, 39, 0) 72%), #111827'
                : 'radial-gradient(ellipse 65% 28% at 32% 0%, rgba(221, 214, 254, 0.36) 0%, rgba(244, 247, 251, 0) 72%), #F4F7FB',
          }}
        >
          <div
            className="relative flex-1 min-h-0 flex flex-col"
            style={{ width: activeOffset > 0 ? `calc(100% - ${activeOffset}px)` : '100%' }}
          >
            {/* Top Floating Frosted Capsule Navigation Bar (Left capsule glides with board) */}
            <TopCapsuleNav
              activePrimaryId={activePrimaryId}
              onSelectPrimary={handleSelectPrimary}
              onNavigate={handleNavigate}
              theme={theme}
              onToggleTheme={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
              onOpenSettings={() => setSettingsOpen(true)}
              onLogout={() => setIsLoggedOut(true)}
              userName="林致远"
              renderRightCapsule={false}
            />

            {/* Core Content Viewport scrolling smoothly underneath the frosted capsule */}
            {(() => {
              const isViewportLockedPage = false;
              const isWorkbenchPage = renderedPrimaryId === 'workbench';
              const isIncidentPage = renderedPrimaryId === 'incident';
              const assetsSubId = renderedSecondaryByPrimary.assets || 'asset-list';
              const isAssetListPage =
                renderedPrimaryId === 'assets' && assetsSubId === 'asset-list';
              const isVulnListPage =
                renderedPrimaryId === 'assets' && assetsSubId === 'vuln-list';
              const isPolicyListPage =
                renderedPrimaryId === 'assets' && assetsSubId === 'policy-table';
              const isNetworkTrafficPage =
                renderedPrimaryId === 'assets' && assetsSubId === 'network-traffic';
              const isAssetsLedgerPage =
                isAssetListPage || isVulnListPage || isPolicyListPage;
              const isObjectsPage = renderedPrimaryId === 'objects';
              const isScanTaskPage =
                renderedPrimaryId === 'risk' &&
                (renderedSecondaryByPrimary.risk || 'vuln-intel') === 'scan-tasks';
              const isVulnIntelPage =
                renderedPrimaryId === 'risk' &&
                (renderedSecondaryByPrimary.risk || 'vuln-intel') === 'vuln-intel';
              const riskGovSubId =
                renderedSecondaryByPrimary['risk-governance'] || 'two-high-one-weak';
              const isExposurePage =
                renderedPrimaryId === 'risk-governance' && riskGovSubId === 'exposure';
              const isTwoHighOneWeakPage =
                renderedPrimaryId === 'risk-governance' && riskGovSubId === 'two-high-one-weak';
              const isAttackSurfacePage =
                renderedPrimaryId === 'risk-governance' && riskGovSubId === 'attack-surface';
              const isThreatAlertsPage =
                renderedPrimaryId === 'risk-governance' && riskGovSubId === 'alert-logs';
              const isBlockLogsPage =
                renderedPrimaryId === 'risk-governance' &&
                (riskGovSubId === 'block-logs' ||
                  riskGovSubId === 'block-logs-policy' ||
                  riskGovSubId === 'block-logs-ndr');
              const configSubId =
                renderedSecondaryByPrimary.config || 'system-status';
              const isSystemStatusPage =
                renderedPrimaryId === 'config' && configSubId === 'system-status';
              const isNdrConfigPage =
                renderedPrimaryId === 'config' && configSubId === 'ndr-config';
              const isConfigFillPage =
                renderedPrimaryId === 'config' &&
                (configSubId === 'agent-management' ||
                  configSubId === 'general-config' ||
                  configSubId === 'model-management' ||
                  configSubId === 'user-management' ||
                  configSubId === 'operation-logs');
              const isStrictLockedListPage =
                isVulnIntelPage ||
                isTwoHighOneWeakPage ||
                isAttackSurfacePage ||
                isThreatAlertsPage ||
                isBlockLogsPage;
              const isFillHeightPage =
                isViewportLockedPage ||
                isIncidentPage ||
                isAssetsLedgerPage ||
                isNetworkTrafficPage ||
                isObjectsPage ||
                isScanTaskPage ||
                isExposurePage ||
                isStrictLockedListPage ||
                isSystemStatusPage ||
                isNdrConfigPage ||
                isConfigFillPage;
              return (
                <main
                  className={
                    isFillHeightPage
                      ? `flex-1 min-h-0 ${
                          isStrictLockedListPage
                            ? 'overflow-hidden'
                            : 'overflow-y-auto lg:overflow-hidden workspace-scroll'
                        } flex flex-col ${
                          isNetworkTrafficPage
                            ? 'px-4 lg:px-5 pb-3 pt-[82px]'
                            : isIncidentPage ||
                                isAssetsLedgerPage ||
                                isObjectsPage ||
                                isScanTaskPage ||
                                isExposurePage ||
                                isStrictLockedListPage ||
                                isSystemStatusPage ||
                                isNdrConfigPage ||
                                isConfigFillPage
                              ? 'px-6 lg:px-10 pb-4 pt-[86px]'
                              : 'px-6 lg:px-10 pb-5 pt-[86px]'
                        }`
                      : isWorkbenchPage
                        ? 'flex-1 min-h-0 overflow-y-auto workspace-scroll flex flex-col px-6 lg:px-10 pb-5 pt-[86px]'
                        : 'flex-1 min-h-0 overflow-y-auto workspace-scroll px-10 pb-10 pt-[90px]'
                  }
                >
                  <div
                    key={`${renderedPrimaryId}-${renderedSecondaryId}`}
                    className={
                      isFillHeightPage
                        ? `animate-page-settle w-full flex-1 min-h-0 flex flex-col ${
                            isStrictLockedListPage
                              ? 'overflow-hidden'
                              : 'lg:overflow-hidden'
                          }`
                        : isWorkbenchPage
                          ? 'animate-page-settle w-full flex-1 flex flex-col'
                          : 'animate-page-settle w-full'
                    }
                  >
                    {renderPageContent()}
                  </div>
                </main>
              );
            })()}
          </div>
        </div>
      </div>

      {/* Stationary Top-Right Capsule (pinned to viewport right edge so GPU board slide never shifts it) */}
      <div className="pointer-events-none absolute top-5 right-10 z-20">
        <TopCapsuleRightActions
          activePrimaryId={activePrimaryId}
          onNavigate={handleNavigate}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
          onLogout={() => setIsLoggedOut(true)}
          userName="林致远"
        />
      </div>

      {/* Global Bottom-Right AI Assistant: 澜小弧 */}
      <LanXiaoHuAssistant
        activePrimaryId={activePrimaryId}
        activeSecondaryId={
          activePrimary.hasSubmenu ? secondarySelectionByPrimary[activePrimaryId] : undefined
        }
        activeModuleLabel={activePrimary.label}
        activeSubModuleLabel={
          activePrimary.hasSubmenu
            ? activePrimary.secondaryItems.find(
                (item) => item.id === secondarySelectionByPrimary[activePrimaryId]
              )?.label
            : undefined
        }
        theme={theme}
      />

      {/* System Settings Modal */}
      <SettingsModal
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        theme={theme}
        onChangeTheme={setTheme}
        onNavigateConfig={handleNavigate}
      />
    </div>
  );
}
