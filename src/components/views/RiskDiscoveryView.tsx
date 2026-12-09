import React from 'react';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { VulnIntelWorkspace } from './VulnIntelWorkspace';
import { ScanTaskWorkspace } from './ScanTaskWorkspace';

interface RiskDiscoveryViewProps {
  activeSubId: SecondaryMenuId;
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

export function RiskDiscoveryView({ activeSubId, onNavigate }: RiskDiscoveryViewProps) {
  const { setScanTargetTab } = useRiskDiscovery();

  if (activeSubId === 'scan-tasks') {
    return (
      <ScanTaskWorkspace
        edition="refined"
        pageTitle="扫描任务"
        pageSubtitle="资产探测、漏洞扫描、关键漏洞与弱口令任务统一调度与执行时间线"
      />
    );
  }

  return (
    <VulnIntelWorkspace
      edition="classic"
      pageTitle="漏洞情报"
      pageSubtitle="云端增量漏洞情报同步、一步指纹匹配与待处置漏洞闭环"
      onNavigateToVulnList={() => onNavigate?.('assets', 'vuln-list')}
      onNavigateToScanTasks={(tab) => {
        setScanTargetTab(tab);
        onNavigate?.('risk', 'scan-tasks');
      }}
    />
  );
}
