import React, { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Calendar, ChevronLeft, ChevronRight } from 'lucide-react';

const WEEKDAYS = ['一', '二', '三', '四', '五', '六', '日'];

function pad(n: number) {
  return String(n).padStart(2, '0');
}

function toValue(date: Date) {
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function parseValue(value: string): Date | null {
  if (!value) return null;
  const matched = value.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/);
  if (!matched) return null;
  const [, year, month, day, hour, minute] = matched;
  return new Date(Number(year), Number(month) - 1, Number(day), Number(hour), Number(minute));
}

function sameDay(a: Date, b: Date) {
  return (
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate()
  );
}

function buildMonthCells(view: Date) {
  const year = view.getFullYear();
  const month = view.getMonth();
  const first = new Date(year, month, 1);
  const lead = (first.getDay() + 6) % 7;
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const cells: Array<{ date: Date; inMonth: boolean }> = [];
  for (let i = lead; i > 0; i -= 1) {
    cells.push({ date: new Date(year, month, 1 - i), inMonth: false });
  }
  for (let day = 1; day <= daysInMonth; day += 1) {
    cells.push({ date: new Date(year, month, day), inMonth: true });
  }
  while (cells.length % 7 !== 0) {
    const last = cells[cells.length - 1].date;
    cells.push({
      date: new Date(last.getFullYear(), last.getMonth(), last.getDate() + 1),
      inMonth: false,
    });
  }
  return cells;
}

interface AegisDateTimeFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}

export function AegisDateTimeField({
  label,
  value,
  onChange,
  placeholder = '请选择时间',
}: AegisDateTimeFieldProps) {
  const fieldId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [panelPos, setPanelPos] = useState<{
    left: number;
    width: number;
    top?: number;
    bottom?: number;
  } | null>(null);
  const selected = parseValue(value);
  const [view, setView] = useState(() => selected ?? new Date());

  const updatePosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const width = 392;
    const left = Math.max(8, Math.min(rect.left, window.innerWidth - width - 8));
    const panelHeight = 328;
    const spaceBelow = window.innerHeight - rect.bottom;
    const spaceAbove = rect.top;
    const next =
      spaceBelow < panelHeight && spaceAbove > spaceBelow
        ? { left, width, bottom: window.innerHeight - rect.top + 6 }
        : { left, width, top: rect.bottom + 6 };
    setPanelPos((prev) =>
      prev &&
      prev.left === next.left &&
      prev.width === next.width &&
      prev.top === next.top &&
      prev.bottom === next.bottom
        ? prev
        : next,
    );
  }, []);

  useEffect(() => {
    if (!open) return;
    setView(parseValue(value) ?? new Date());
    const onPointer = (event: MouseEvent) => {
      const target = event.target as Node;
      if (rootRef.current?.contains(target) || panelRef.current?.contains(target)) return;
      setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onPointer);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onPointer);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
    const onMove = () => updatePosition();
    window.addEventListener('resize', onMove);
    window.addEventListener('scroll', onMove, true);
    return () => {
      window.removeEventListener('resize', onMove);
      window.removeEventListener('scroll', onMove, true);
    };
  }, [open, updatePosition]);

  const cells = useMemo(() => buildMonthCells(view), [view]);
  const today = new Date();
  const hour = selected?.getHours() ?? today.getHours();
  const minute = selected?.getMinutes() ?? today.getMinutes();

  const commit = (next: Date) => onChange(toValue(next));

  const pickDay = (date: Date) => {
    const next = new Date(date);
    next.setHours(hour, minute, 0, 0);
    commit(next);
    setView(next);
  };

  const pickHour = (nextHour: number) => {
    const base = selected ? new Date(selected) : new Date(view);
    base.setHours(nextHour, minute, 0, 0);
    commit(base);
  };

  const pickMinute = (nextMinute: number) => {
    const base = selected ? new Date(selected) : new Date(view);
    base.setHours(hour, nextMinute, 0, 0);
    commit(base);
  };

  const display = selected
    ? `${selected.getFullYear()}-${pad(selected.getMonth() + 1)}-${pad(selected.getDate())} ${pad(selected.getHours())}:${pad(selected.getMinutes())}`
    : '';

  return (
    <div ref={rootRef} className="space-y-1.5">
      <label htmlFor={fieldId} className="block text-[12px] font-medium text-slate-700 dark:text-slate-300">
        {label}
      </label>
      <button
        id={fieldId}
        ref={triggerRef}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        className={`w-full h-9 px-3 rounded-xl text-[13px] font-mono tabular-nums bg-white/90 dark:bg-[#0F172A]/80 border text-left flex items-center justify-between gap-2 transition-colors cursor-pointer focus:outline-none focus:border-violet-500 focus:ring-2 focus:ring-violet-500/20 ${
          open
            ? 'border-violet-500 ring-2 ring-violet-500/20'
            : 'border-slate-200/90 dark:border-white/[0.12]'
        }`}
      >
        <span className={display ? 'text-slate-900 dark:text-slate-100' : 'text-slate-400'}>
          {display || placeholder}
        </span>
        <Calendar className="w-3.5 h-3.5 text-slate-400 shrink-0" />
      </button>
      {open && panelPos
        ? createPortal(
            <div
              ref={panelRef}
              role="dialog"
              aria-label={`${label}选择`}
              style={panelPos}
              className="fixed z-[1100] rounded-2xl border border-white/85 dark:border-white/12 bg-white/95 dark:bg-[#111827]/96 backdrop-blur-2xl shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_24px_48px_-16px_rgba(15,23,42,0.28)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_28px_56px_-12px_rgba(0,0,0,0.8)] p-3"
            >
              <div className="flex gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between h-8 mb-1">
                    <button
                      type="button"
                      aria-label="上个月"
                      onClick={() => setView(new Date(view.getFullYear(), view.getMonth() - 1, 1))}
                      className="w-7 h-7 rounded-lg text-slate-500 hover:bg-violet-50 hover:text-violet-700 dark:hover:bg-white/8 dark:hover:text-violet-200 flex items-center justify-center cursor-pointer"
                    >
                      <ChevronLeft className="w-4 h-4" />
                    </button>
                    <span className="text-[13px] font-semibold text-slate-800 dark:text-slate-100">
                      {view.getFullYear()}年{view.getMonth() + 1}月
                    </span>
                    <button
                      type="button"
                      aria-label="下个月"
                      onClick={() => setView(new Date(view.getFullYear(), view.getMonth() + 1, 1))}
                      className="w-7 h-7 rounded-lg text-slate-500 hover:bg-violet-50 hover:text-violet-700 dark:hover:bg-white/8 dark:hover:text-violet-200 flex items-center justify-center cursor-pointer"
                    >
                      <ChevronRight className="w-4 h-4" />
                    </button>
                  </div>
                  <div className="grid grid-cols-7 mb-1">
                    {WEEKDAYS.map((day) => (
                      <span
                        key={day}
                        className="h-7 text-center text-[11px] font-medium text-slate-400 leading-7"
                      >
                        {day}
                      </span>
                    ))}
                  </div>
                  <div className="grid grid-cols-7 gap-y-0.5">
                    {cells.map((cell) => {
                      const isSelected = selected ? sameDay(cell.date, selected) : false;
                      const isToday = sameDay(cell.date, today);
                      return (
                        <button
                          key={cell.date.toISOString()}
                          type="button"
                          onClick={() => pickDay(cell.date)}
                          className={`h-8 rounded-lg text-[12px] tabular-nums cursor-pointer transition-colors ${
                            isSelected
                              ? 'bg-violet-600 text-white font-semibold shadow-[0_6px_14px_-6px_rgba(124,58,237,0.7)]'
                              : isToday
                                ? 'text-violet-700 dark:text-violet-300 ring-1 ring-inset ring-violet-400/70 font-semibold'
                                : cell.inMonth
                                  ? 'text-slate-700 dark:text-slate-200 hover:bg-violet-50 dark:hover:bg-violet-500/15'
                                  : 'text-slate-300 dark:text-slate-600 hover:bg-slate-50 dark:hover:bg-white/5'
                          }`}
                        >
                          {cell.date.getDate()}
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div className="w-[92px] shrink-0 flex gap-1.5 border-l border-slate-200/80 dark:border-white/10 pl-3">
                  <TimeColumn label="时" count={24} selected={hour} onPick={pickHour} />
                  <TimeColumn label="分" count={60} selected={minute} onPick={pickMinute} />
                </div>
              </div>
              <div className="mt-2 pt-2 border-t border-slate-200/70 dark:border-white/10 flex items-center justify-between">
                <button
                  type="button"
                  onClick={() => {
                    onChange('');
                    setOpen(false);
                  }}
                  className="h-7 px-2 rounded-lg text-[12px] font-medium text-violet-600 hover:bg-violet-50 dark:text-violet-300 dark:hover:bg-violet-500/15 cursor-pointer"
                >
                  清除
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const now = new Date();
                    commit(now);
                    setView(now);
                    setOpen(false);
                  }}
                  className="h-7 px-2 rounded-lg text-[12px] font-medium text-violet-600 hover:bg-violet-50 dark:text-violet-300 dark:hover:bg-violet-500/15 cursor-pointer"
                >
                  今天
                </button>
              </div>
            </div>,
            document.body,
          )
        : null}
    </div>
  );
}

function TimeColumn({
  label,
  count,
  selected,
  onPick,
}: {
  label: string;
  count: number;
  selected: number;
  onPick: (value: number) => void;
}) {
  const scrollerRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const scroller = scrollerRef.current;
    const item = scroller?.querySelector<HTMLElement>('[data-active="true"]');
    if (!scroller || !item) return;
    scroller.scrollTop = item.offsetTop - scroller.clientHeight / 2 + item.clientHeight / 2;
  }, [selected]);

  return (
    <div className="flex-1 min-w-0">
      <div className="h-6 text-center text-[11px] font-medium text-slate-400">{label}</div>
      <div
        ref={scrollerRef}
        className="h-[216px] overflow-y-auto overscroll-contain pr-0.5 [scrollbar-width:thin] [scrollbar-color:rgba(139,92,246,0.45)_transparent] [&::-webkit-scrollbar]:w-1 [&::-webkit-scrollbar-thumb]:rounded-full [&::-webkit-scrollbar-thumb]:bg-violet-300/80"
      >
        {Array.from({ length: count }, (_, index) => {
          const active = index === selected;
          return (
            <button
              key={index}
              type="button"
              data-active={active ? 'true' : undefined}
              onClick={() => onPick(index)}
              className={`w-full h-7 mb-0.5 rounded-lg text-[12px] font-mono tabular-nums cursor-pointer ${
                active
                  ? 'bg-violet-600 text-white font-semibold'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-violet-50 dark:hover:bg-violet-500/15'
              }`}
            >
              {pad(index)}
            </button>
          );
        })}
      </div>
    </div>
  );
}
