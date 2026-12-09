import React from 'react';
import {
  ChevronUp,
  Database,
  Ghost,
  Network,
  Search,
  Settings2,
} from 'lucide-react';
import { AssetListRecord, ZombieConfig } from '../../data/assetListData';
import { AegisButton } from '../ui';
import { ZombieStatusBadge } from './ZombieStatusBadge';

interface ZombieAssetPanelProps {
  zombieAssets: AssetListRecord[];
  config: ZombieConfig;
  activeSearchIp: string;
  onLocateIp: (ip: string) => void;
  onOpenPorts: (asset: AssetListRecord) => void;
  onOpenDetail: (asset: AssetListRecord) => void;
  onOpenConfig: () => void;
  onCollapse: () => void;
}

export function ZombieAssetPanel({
  zombieAssets,
  config,
  activeSearchIp,
  onLocateIp,
  onOpenPorts,
  onOpenDetail,
  onOpenConfig,
  onCollapse,
}: ZombieAssetPanelProps) {
  const inactivePortCount = zombieAssets.filter((a) => a.inactivePortZombie === 1).length;
  const noAccessOnlyCount = zombieAssets.filter(
    (a) => a.noAccessZombie === 1 && a.inactivePortZombie === 0
  ).length;

  return (
    <section
      aria-label="僵尸资产专属面板"
      className="shrink-0 rounded-2xl border border-slate-200/90 dark:border-white/[0.09] bg-gradient-to-b from-slate-50/95 to-white/90 dark:from-[#161F33]/92 dark:to-[#12192A]/90 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] overflow-hidden"
    >
      {/* 面板头部：阈值说明文案 + 配置入口 + 收起 */}
      <div className="px-4 py-2.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
          <div className="inline-flex items-center gap-2 shrink-0">
            <span className="w-6 h-6 rounded-lg bg-slate-200/80 dark:bg-slate-700/70 text-slate-600 dark:text-slate-200 flex items-center justify-center">
              <Ghost className="w-3.5 h-3.5" />
            </span>
            <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
              僵尸资产
            </h3>
            <span className="font-mono text-xs font-semibold px-1.5 py-0.5 rounded-md bg-slate-200/80 dark:bg-white/[0.08] text-slate-700 dark:text-slate-200 tabular-nums">
              {zombieAssets.length} 台
            </span>
          </div>

          <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed">
            当前判定阈值：全部端口连续无访问 ≥{' '}
            <strong className="font-mono text-slate-700 dark:text-slate-200">
              {config.noAccessThresholdDays} 天
            </strong>
            （保留风险分与攻击面），或连续探活失败 ≥{' '}
            <strong className="font-mono text-slate-700 dark:text-slate-200">
              {config.inactivePortThresholdDays} 天
            </strong>
            （风险清零并移出攻击面 · 探活
            <span
              className={
                config.probeEnabled
                  ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                  : 'text-amber-600 dark:text-amber-400 font-medium'
              }
            >
              {config.probeEnabled ? '已开启' : '已关闭冻结'}
            </span>
            ）
            {zombieAssets.length > 0 && (
              <span className="ml-2 text-slate-400 dark:text-slate-500 font-mono tabular-nums">
                [仅无访问 {noAccessOnlyCount} · 含无活跃端口 {inactivePortCount}]
              </span>
            )}
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<Settings2 className="w-3.5 h-3.5" />}
            onClick={onOpenConfig}
          >
            配置
          </AegisButton>
          <AegisButton
            variant="ghost"
            size="table"
            leftIcon={<ChevronUp className="w-3.5 h-3.5" />}
            onClick={onCollapse}
          >
            收起
          </AegisButton>
        </div>
      </div>

      {/* 卡片网格：限定高度内部滚动，保证列表页面依然维持单屏视口 */}
      {zombieAssets.length === 0 ? (
        <div className="px-4 py-6 text-center text-xs text-slate-500 dark:text-slate-400">
          当前阈值下暂无僵尸资产，所有资产均存在有效访问流量或活跃端口。
        </div>
      ) : (
        <div className="p-3 max-h-[192px] overflow-y-auto workspace-scroll">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-2.5">
            {zombieAssets.map((asset) => {
              const isLocated = activeSearchIp.trim() === asset.ip;
              return (
                <div
                  key={asset.id}
                  className={`rounded-xl border p-3 transition-colors flex flex-col justify-between gap-2 ${
                    isLocated
                      ? 'border-violet-400/80 dark:border-violet-400/50 bg-violet-50/60 dark:bg-violet-500/[0.08]'
                      : 'border-slate-200/85 dark:border-white/[0.08] bg-white/90 dark:bg-[#172136]/85 hover:border-slate-300 dark:hover:border-white/[0.15]'
                  }`}
                >
                  <div className="space-y-1.5 min-w-0">
                    {/* 顶部：可点击 IP + 次要状态 */}
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        title="点击将 IP 写入下方列表搜索框并定位刷新"
                        onClick={() => onLocateIp(asset.ip)}
                        className="group/ip inline-flex items-center gap-1.5 font-mono text-[13px] font-semibold text-slate-800 dark:text-slate-100 hover:text-violet-700 dark:hover:text-violet-300 transition-colors tabular-nums truncate cursor-pointer"
                      >
                        <span className="underline decoration-dotted decoration-slate-300 dark:decoration-slate-600 underline-offset-4 group-hover/ip:decoration-violet-400">
                          {asset.ip}
                        </span>
                        <Search className="w-3 h-3 text-slate-400 group-hover/ip:text-violet-500 shrink-0" />
                      </button>

                      <span className="text-[10.5px] font-mono text-slate-400 dark:text-slate-500 whitespace-nowrap tabular-nums">
                        {asset.inactivePortZombie === 1 ? '已移出攻击面' : `风险 ${asset.riskScore}`}
                      </span>
                    </div>

                    {/* 原因标签 */}
                    <ZombieStatusBadge asset={asset} variant="compact" />

                    {/* 次要信息：系统名 / OS / 负责人 */}
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      <span className="font-medium text-slate-700 dark:text-slate-200">
                        {asset.name}
                      </span>
                      <span className="mx-1 text-slate-300 dark:text-slate-600">·</span>
                      <span>{asset.os}</span>
                      <span className="mx-1 text-slate-300 dark:text-slate-600">·</span>
                      <span>{asset.owner}</span>
                    </div>
                  </div>

                  {/* 底部：累计天数 + 端口 / 详情中性按钮 */}
                  <div className="pt-2 border-t border-slate-200/65 dark:border-white/[0.06] flex items-center justify-between gap-2">
                    <span className="text-[10.5px] font-mono text-slate-400 dark:text-slate-500 tabular-nums truncate">
                      无访问 {asset.noAccessDays}d · 失败 {asset.probeFailDays}d
                    </span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => onOpenPorts(asset)}
                        className="inline-flex items-center gap-1 h-6 px-2 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/90 dark:bg-white/[0.04] text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.09] hover:text-slate-900 dark:hover:text-white transition-colors"
                      >
                        <Network className="w-3 h-3" />
                        <span>端口</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenDetail(asset)}
                        className="inline-flex items-center gap-1 h-6 px-2 rounded-md border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/90 dark:bg-white/[0.04] text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.09] hover:text-slate-900 dark:hover:text-white transition-colors"
                      >
                        <Database className="w-3 h-3" />
                        <span>详情</span>
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
