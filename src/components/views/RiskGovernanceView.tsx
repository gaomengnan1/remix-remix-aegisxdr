import React from 'react';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { AttackSurfaceView } from './AttackSurfaceView';
import { ExposureSurfaceView } from './ExposureSurfaceView';
import { TwoHighOneWeakView } from './TwoHighOneWeakView';
import { BlockLogsTab, BlockLogsView } from './threat/BlockLogsView';
import { UnifiedThreatAlertsView } from './threat/UnifiedThreatAlertsView';

interface RiskGovernanceViewProps {
  activeSubId: SecondaryMenuId;
  onNavigate: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

function isBlockLogs(subId: SecondaryMenuId) {
  return (
    subId === 'block-logs' ||
    subId === 'block-logs-policy' ||
    subId === 'block-logs-ndr'
  );
}

export function RiskGovernanceView({ activeSubId, onNavigate }: RiskGovernanceViewProps) {
  if (activeSubId === 'exposure') {
    return <ExposureSurfaceView onOpenIncident={() => onNavigate('incident')} />;
  }

  if (activeSubId === 'attack-surface') {
    return <AttackSurfaceView />;
  }

  if (activeSubId === 'alert-logs') {
    return <UnifiedThreatAlertsView onNavigate={onNavigate} />;
  }

  if (isBlockLogs(activeSubId)) {
    return (
      <BlockLogsView
        activeSubId={activeSubId}
        onTabNavigate={(tab: BlockLogsTab) =>
          onNavigate('risk-governance', tab === 'ndr' ? 'block-logs-ndr' : 'block-logs-policy')
        }
      />
    );
  }

  return <TwoHighOneWeakView onOpenIncident={() => onNavigate('incident')} />;
}
