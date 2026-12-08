import React from 'react';
import { SecondaryMenuId } from '../../types/navigation';
import { AssetListView } from './AssetListView';
import { NetworkTrafficView } from './NetworkTrafficView';
import { PolicyTableView } from './PolicyTableView';
import { VulnListView } from './VulnListView';

interface AssetsViewProps {
  activeSubId: SecondaryMenuId;
}

export function AssetsView({ activeSubId }: AssetsViewProps) {
  if (activeSubId === 'asset-list') {
    return <AssetListView />;
  }

  if (activeSubId === 'vuln-list') {
    return <VulnListView />;
  }

  if (activeSubId === 'policy-table') {
    return <PolicyTableView />;
  }

  if (activeSubId === 'network-traffic') {
    return <NetworkTrafficView />;
  }

  return <div className="min-h-[360px]" />;
}
