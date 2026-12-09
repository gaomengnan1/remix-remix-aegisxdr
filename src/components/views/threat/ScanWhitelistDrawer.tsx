import React, { useMemo, useState } from 'react';
import { Plus, Search, Trash2, X } from 'lucide-react';
import { useThreatEngine } from '../../../context/ThreatEngineContext';
import { AegisButton, AegisDrawer, AegisEmptyState, AegisInput } from '../../ui';

interface ScanWhitelistDrawerProps {
  open: boolean;
  onClose: () => void;
}

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function ScanWhitelistDrawer({ open, onClose }: ScanWhitelistDrawerProps) {
  const { whitelist, addWhitelistIp, removeWhitelistIp } = useThreatEngine();

  const [query, setQuery] = useState('');
  const [showAddForm, setShowAddForm] = useState(false);
  const [newIp, setNewIp] = useState('');
  const [newNote, setNewNote] = useState('');
  const [ipError, setIpError] = useState('');
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return whitelist;
    return whitelist.filter(
      (entry) =>
        entry.ip.toLowerCase().includes(q) ||
        entry.note.toLowerCase().includes(q) ||
        entry.operator.toLowerCase().includes(q)
    );
  }, [whitelist, query]);

  const handleSubmit = () => {
    const trimmed = newIp.trim();
    if (!IPV4_REGEX.test(trimmed)) {
      setIpError('请输入合法的 IPv4 地址（例如 10.60.66.10）');
      return;
    }
    const ok = addWhitelistIp(trimmed, newNote.trim() || '防扫描白名单手动录入', '手动录入');
    if (ok) {
      setNewIp('');
      setNewNote('');
      setIpError('');
      setShowAddForm(false);
    }
  };

  return (
    <AegisDrawer
      open={open}
      onClose={onClose}
      size="md"
      title={`防扫描白名单（${whitelist.length}）`}
      subtitle="仅作用于「扫描探测」行为；命中白名单的源 IP 将全局停止扫描检测与阻断"
    >
      <div className="space-y-4">
        <div className="flex items-center gap-2.5">
          <div className="flex-1">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="搜索白名单 IP、用途备注或操作人..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <AegisButton
            variant="primary"
            leftIcon={<Plus className="w-3.5 h-3.5" />}
            onClick={() => {
              setShowAddForm((prev) => !prev);
              setIpError('');
            }}
          >
            添加 IP
          </AegisButton>
        </div>

        {showAddForm && (
          <div className="rounded-xl border border-violet-200/80 dark:border-violet-500/30 bg-violet-50/40 dark:bg-violet-500/[0.06] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                新增防扫描白名单 IP
              </p>
              <button
                type="button"
                onClick={() => setShowAddForm(false)}
                className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            <AegisInput
              label="源 IPv4 地址"
              required
              placeholder="例如：10.60.66.10"
              value={newIp}
              status={ipError ? 'error' : 'default'}
              helperText={ipError || undefined}
              onChange={(e) => {
                setNewIp(e.target.value);
                if (ipError) setIpError('');
              }}
            />
            <AegisInput
              label="用途与备注"
              placeholder="例如：内部漏扫节点 / 监控拨测服务器"
              value={newNote}
              onChange={(e) => setNewNote(e.target.value)}
            />
            <div className="flex items-center justify-end gap-2 pt-1">
              <AegisButton variant="default" onClick={() => setShowAddForm(false)}>
                取消
              </AegisButton>
              <AegisButton variant="primary" onClick={handleSubmit}>
                确认加入白名单
              </AegisButton>
            </div>
          </div>
        )}

        {filtered.length === 0 ? (
          <AegisEmptyState
            variant="glass"
            title="暂无匹配的白名单 IP"
            description="可将内部合规漏扫器或拨测探针加入全局防扫描白名单。"
            actionLabel="添加白名单 IP"
            onAction={() => setShowAddForm(true)}
          />
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-white/[0.06] rounded-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden">
            {filtered.map((entry) => {
              const confirming = confirmRemoveId === entry.id;
              return (
                <div
                  key={entry.id}
                  className="p-3.5 bg-white dark:bg-transparent space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[13px] font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
                      {entry.ip}
                    </span>

                    {confirming ? (
                      <div className="flex items-center gap-2 text-xs">
                        <button
                          type="button"
                          onClick={() => {
                            removeWhitelistIp(entry.id);
                            setConfirmRemoveId(null);
                          }}
                          className="font-medium text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                        >
                          确认移出
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmRemoveId(null)}
                          className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                        >
                          取消
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmRemoveId(entry.id)}
                        className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 transition-colors cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>移出</span>
                      </button>
                    )}
                  </div>

                  <p className="text-xs text-slate-700 dark:text-slate-200">{entry.note}</p>
                  <p className="text-[11px] text-slate-400 dark:text-slate-500 font-mono tabular-nums">
                    {entry.source} · {entry.operator} · {entry.addedAt}
                  </p>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </AegisDrawer>
  );
}
