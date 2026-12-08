import React, { useState } from 'react';
import { ArrowRight, Check, Moon, Sun, X } from 'lucide-react';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';

interface SettingsModalProps {
  open: boolean;
  onClose: () => void;
  theme: 'light' | 'dark';
  onChangeTheme: (next: 'light' | 'dark') => void;
  onNavigateConfig: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

export function SettingsModal({
  open,
  onClose,
  theme,
  onChangeTheme,
  onNavigateConfig,
}: SettingsModalProps) {
  const [refreshInterval, setRefreshInterval] = useState<'10s' | '30s' | '60s'>('30s');
  const [desktopAlert, setDesktopAlert] = useState(true);
  const [savedToast, setSavedToast] = useState(false);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div
        className="fixed inset-0 bg-slate-950/40 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative z-10 w-full max-w-md rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              系统偏好设置
            </h2>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
              个性化主题外观、刷新策略与平台配置入口
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭设置"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5 text-[13px]">
          {/* Theme Switch */}
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100">
                界面外观模式
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                支持浅色磨砂玻璃与深色暗夜双主题
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => onChangeTheme('light')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium transition-colors ${
                  theme === 'light'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                <Sun className="w-3.5 h-3.5" />
                浅色
              </button>
              <button
                type="button"
                onClick={() => onChangeTheme('dark')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium transition-colors ${
                  theme === 'dark'
                    ? 'bg-violet-600 text-white shadow-xs'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                <Moon className="w-3.5 h-3.5" />
                深色
              </button>
            </div>
          </div>

          {/* Auto Refresh Interval */}
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100">
                告警数据轮询周期
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                工作台与告警列表自动刷新间隔
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-800">
              {(['10s', '30s', '60s'] as const).map((val) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setRefreshInterval(val)}
                  className={`px-2.5 py-1 rounded-lg text-xs font-mono transition-colors ${
                    refreshInterval === val
                      ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {val}
                </button>
              ))}
            </div>
          </div>

          {/* Desktop Notification */}
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100">
                P0 严重事件弹窗提醒
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                捕获高危外连或逃逸事件时立即提示
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={desktopAlert}
              onClick={() => setDesktopAlert((v) => !v)}
              className={`relative inline-flex h-5 w-9 items-center rounded-full transition-colors ${
                desktopAlert ? 'bg-violet-600' : 'bg-slate-300 dark:bg-slate-700'
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                  desktopAlert ? 'translate-x-4.5' : 'translate-x-1'
                }`}
              />
            </button>
          </div>

          {/* Quick Links to Settings Module */}
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => {
                onNavigateConfig('config', 'system-status');
                onClose();
              }}
              className="flex items-center justify-between px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-800/80 hover:bg-violet-50 dark:hover:bg-violet-950/40 border border-slate-200/80 dark:border-slate-700 text-[13px] font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              <span>系统状态</span>
              <ArrowRight className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
            </button>
            <button
              type="button"
              onClick={() => {
                onNavigateConfig('config', 'ndr-config');
                onClose();
              }}
              className="flex items-center justify-between px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-800/80 hover:bg-violet-50 dark:hover:bg-violet-950/40 border border-slate-200/80 dark:border-slate-700 text-[13px] font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              <span>NDR 配置</span>
              <ArrowRight className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />
            </button>
          </div>

          {savedToast && (
            <div className="px-3 py-2 rounded-xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 text-[13px] text-emerald-700 dark:text-emerald-300 flex items-center gap-1.5">
              <Check className="w-3.5 h-3.5" />
              <span>偏好设置已应用</span>
            </div>
          )}
        </div>

        <div className="px-6 py-3.5 bg-slate-50 dark:bg-slate-800/50 border-t border-slate-200 dark:border-slate-800 flex justify-end gap-2.5">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-xl text-sm font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-200/60 dark:hover:bg-slate-700 transition-colors"
          >
            关闭
          </button>
          <button
            type="button"
            onClick={() => {
              setSavedToast(true);
              setTimeout(() => setSavedToast(false), 1800);
            }}
            className="px-4 py-2 rounded-xl bg-violet-600 hover:bg-violet-700 text-white text-sm font-medium transition-colors"
          >
            保存偏好
          </button>
        </div>
      </div>
    </div>
  );
}
