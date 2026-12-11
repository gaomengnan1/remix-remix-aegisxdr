import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  ShieldCheck,
  ShieldOff,
  XCircle,
} from 'lucide-react';
import {
  AssetListRecord,
  AssetPortRecord,
  matchAssetExposures,
  matchPortExposures,
  ZombieConfig,
} from '../../data/assetListData';
import { ExposureAssetRecord } from '../../data/exposureAssets';
import { AegisButton, AegisModal } from '../ui';
import { ZombieStatusBadge } from './ZombieStatusBadge';

interface ZombiePortProbeModalProps {
  asset: AssetListRecord | null;
  config: ZombieConfig;
  exposureAssets?: ExposureAssetRecord[];
  onClose: () => void;
  onOpenDetailForVerify: (asset: AssetListRecord) => void;
}

function getProbeStatusBadge(status: AssetPortRecord['probeStatus']) {
  switch (status) {
    case '存活':
      return {
        label: '存活',
        icon: <CheckCircle2 className="w-3 h-3 shrink-0" />,
        className:
          'bg-emerald-500/10 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300 border-emerald-500/25',
      };
    case '失活':
      return {
        label: '失活',
        icon: <XCircle className="w-3 h-3 shrink-0" />,
        className:
          'bg-rose-500/10 text-rose-700 dark:bg-rose-500/15 dark:text-rose-300 border-rose-500/25',
      };
    case '已收敛':
    default:
      return {
        label: '已收敛',
        icon: <ShieldOff className="w-3 h-3 shrink-0" />,
        className:
          'bg-slate-200/80 text-slate-600 dark:bg-white/[0.07] dark:text-slate-300 border-slate-300/80 dark:border-white/[0.1]',
      };
  }
}

export function ZombiePortProbeModal({
  asset,
  config,
  exposureAssets = [],
  onClose,
  onOpenDetailForVerify,
}: ZombiePortProbeModalProps) {
  const loadedCacheRef = useRef<Record<string, boolean>>({});
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!asset) {
      setLoading(false);
      return;
    }
    if (loadedCacheRef.current[asset.id]) {
      setLoading(false);
      return;
    }
    setLoading(true);
    const timer = window.setTimeout(() => {
      loadedCacheRef.current[asset.id] = true;
      setLoading(false);
    }, 220);
    return () => window.clearTimeout(timer);
  }, [asset]);

  return (
    <AegisModal
      open={Boolean(asset)}
      onClose={onClose}
      size="wide"
      title={asset ? `端口探活与流量详情 · ${asset.ip}` : '端口探活详情'}
      subtitle={
        asset
          ? `${asset.name} · ${asset.os} · 全部端口需同时满足连续无访问 / 探活失败阈值才触发对应原因`
          : undefined
      }
      footer={
        <>
          <AegisButton variant="default" onClick={onClose}>
            关闭
          </AegisButton>
          {asset && (
            <AegisButton
              variant="primary"
              leftIcon={<ShieldCheck className="w-3.5 h-3.5" />}
              onClick={() => {
                onClose();
                onOpenDetailForVerify(asset);
              }}
            >
              前往详情执行验证
            </AegisButton>
          )}
        </>
      }
    >
      {asset && (
        <div className="space-y-4">
          {/* 顶部资产僵尸状态与阈值对照 */}
          <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.025] px-4 py-3 flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1.5">
              <ZombieStatusBadge asset={asset} size="header" showOutOfSurfaceNote />
              <div className="text-[11.5px] text-slate-500 dark:text-slate-400 font-mono tabular-nums flex flex-wrap items-center gap-x-3 gap-y-1">
                <span>
                  资产累计无访问：<strong className="text-slate-800 dark:text-slate-200">{asset.noAccessDays} 天</strong>
                  <span className="text-slate-400"> / 阈值 {config.noAccessThresholdDays} 天</span>
                </span>
                <span>·</span>
                <span>
                  累计探活失败：<strong className="text-slate-800 dark:text-slate-200">{asset.probeFailDays} 天</strong>
                  <span className="text-slate-400"> / 阈值 {config.inactivePortThresholdDays} 天</span>
                </span>
              </div>
            </div>
            <div className="text-right text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums space-y-0.5">
              <div className="inline-flex items-center gap-1">
                <Clock className="w-3 h-3 text-slate-400" />
                <span>最近访问：{asset.lastAccessAt}</span>
              </div>
              <div>
                探活开关：
                <span className={config.probeEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}>
                  {config.probeEnabled ? '开启（持续探测）' : '关闭（失败天数冻结）'}
                </span>
              </div>
            </div>
          </div>

          {/* 懒加载端口详情列表 */}
          {loading ? (
            <div className="space-y-2 py-2">
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mb-2">
                <Activity className="w-3.5 h-3.5 animate-pulse text-violet-500" />
                <span>正在懒加载各端口最新探活与流量访问快照...</span>
              </div>
              {[1, 2, 3, 4].map((idx) => (
                <div
                  key={idx}
                  className="h-11 rounded-xl bg-slate-100/90 dark:bg-white/[0.04] animate-pulse"
                />
              ))}
            </div>
          ) : (
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-100/80 dark:bg-white/[0.04] border-b border-slate-200/80 dark:border-white/[0.07] text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-3.5">端口 / 服务</th>
                    <th className="py-2.5 px-3">暴露面</th>
                    <th className="py-2.5 px-3">探活状态</th>
                    <th className="py-2.5 px-3">连续无访问</th>
                    <th className="py-2.5 px-3">失败天数</th>
                    <th className="py-2.5 px-3.5 text-right">最后访问时间</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                  {(() => {
                    const matchedExposures = matchAssetExposures(asset, exposureAssets);
                    return asset.ports.map((port) => {
                      const badge = getProbeStatusBadge(port.probeStatus);
                      const isExposed =
                        matchPortExposures(port.port, matchedExposures).length > 0;
                      return (
                        <tr
                          key={`${port.port}-${port.protocol}`}
                          className="hover:bg-slate-50/80 dark:hover:bg-white/[0.025] transition-colors"
                        >
                          <td className="py-2.5 px-3.5 whitespace-nowrap">
                            <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                              {port.port}/{port.protocol}
                            </span>
                            <span className="ml-2 text-slate-500 dark:text-slate-400">
                              {port.service}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            {isExposed ? (
                              <span className="text-rose-600 dark:text-rose-400 font-medium">
                                已暴露
                              </span>
                            ) : (
                              <span className="text-slate-400 dark:text-slate-500">—</span>
                            )}
                          </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium ${badge.className}`}
                          >
                            {badge.icon}
                            <span>{badge.label}</span>
                          </span>
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                          {port.noAccessDays} 天
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                          {port.probeFailDays} 天
                        </td>
                        <td className="py-2.5 px-3.5 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {port.lastAccessAt}
                        </td>
                        </tr>
                      );
                    });
                  })()}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </AegisModal>
  );
}
