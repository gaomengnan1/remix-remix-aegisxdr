import React from 'react';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { BlockLogsView } from './threat/BlockLogsView';
import { UnifiedThreatAlertsView } from './threat/UnifiedThreatAlertsView';

interface ThreatViewProps {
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

export function ThreatView({ activeSubId, onNavigate }: ThreatViewProps) {
  if (isBlockLogs(activeSubId)) {
    return <BlockLogsView />;
  }

  // 兼容旧入口：漏洞利用 / 扫描探测 / 威胁检测 / 检测规则库 → 统一威胁告警表
  return <UnifiedThreatAlertsView onNavigate={onNavigate} />;
}
