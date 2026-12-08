import React from 'react';
import { SecondaryMenuId } from '../../types/navigation';
import { AttackSurfaceView } from './AttackSurfaceView';
import { ExposureSurfaceView } from './ExposureSurfaceView';
import { TwoHighOneWeakView } from './TwoHighOneWeakView';

interface RiskGovernanceViewProps {
  activeSubId: SecondaryMenuId;
}

export function RiskGovernanceView({ activeSubId }: RiskGovernanceViewProps) {
  if (activeSubId === 'exposure') {
    return <ExposureSurfaceView />;
  }

  if (activeSubId === 'attack-surface') {
    return <AttackSurfaceView />;
  }

  return <TwoHighOneWeakView />;
}
