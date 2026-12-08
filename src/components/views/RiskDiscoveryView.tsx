import React from 'react';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { PageHeader } from '../common/SecurityPrimitives';
import { AegisTabs } from '../ui';
import { VulnIntelWorkspace } from './VulnIntelWorkspace';
import { ScanTaskWorkspace } from './ScanTaskWorkspace';

interface RiskDiscoveryViewProps {
  activeSubId: SecondaryMenuId;
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

export function RiskDiscoveryView({ activeSubId, onNavigate }: RiskDiscoveryViewProps) {
  const { setScanTargetTab, riskUiEdition, setRiskUiEdition } = useRiskDiscovery();

  const editionSwitcher = (
    <AegisTabs
      variant="segmented"
      value={riskUiEdition}
      onChange={setRiskUiEdition}
      ariaLabel="切换界面风格版本"
      items={[
        { id: 'classic', label: '当前原版' },
        { id: 'refined', label: '风格优化版' },
      ]}
    />
  );

  if (activeSubId === 'scan-tasks') {
    return (
      <div className="space-y-5">
        <PageHeader
          title="扫描任务"
          subtitle={
            riskUiEdition === 'refined'
              ? '管理资产探测、漏洞扫描、关键漏洞专项与弱口令任务及子任务执行时间线'
              : ''
          }
          actions={editionSwitcher}
        />
        <ScanTaskWorkspace edition={riskUiEdition} />
      </div>
    );
  }

  return (
    <VulnIntelWorkspace
      edition="classic"
      pageTitle="漏洞情报"
      pageSubtitle="云端增量漏洞情报同步、自动化两步受影响资产比对与盲区补扫闭环"
      onNavigateToVulnList={() => onNavigate?.('assets', 'vuln-list')}
      onNavigateToScanTasks={(tab) => {
        setScanTargetTab(tab);
        onNavigate?.('risk', 'scan-tasks');
      }}
    />
  );
}
