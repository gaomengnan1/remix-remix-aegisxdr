import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { AlertCircle, Check, CheckCircle2, ChevronDown, Search, X } from 'lucide-react';
import type { AegisInputStatus } from './AegisInput';

export interface AegisSelectOption {
  value: string;
  label: string;
  hint?: string;
  group?: string;
  disabled?: boolean;
}

export type AegisSelectVariant = 'standard' | 'searchable' | 'multi' | 'grouped' | 'tag-multi';

interface BaseSelectProps {
  options: AegisSelectOption[];
  placeholder?: string;
  label?: string;
  required?: boolean;
  status?: AegisInputStatus;
  helperText?: string;
  variant?: AegisSelectVariant;
  clearable?: boolean;
  disabled?: boolean;
  active?: boolean;
  className?: string;
}

interface SingleSelectProps extends BaseSelectProps {
  variant?: 'standard' | 'searchable' | 'grouped';
  value: string;
  onChange: (val: string) => void;
}

interface MultiSelectProps extends BaseSelectProps {
  variant: 'multi' | 'tag-multi';
  value: string[];
  onChange: (val: string[]) => void;
}

export type AegisSelectProps = SingleSelectProps | MultiSelectProps;

export function AegisSelect(props: AegisSelectProps) {
  const {
    options,
    placeholder = '请选择...',
    label,
    required = false,
    status = 'default',
    helperText,
    variant = 'standard',
    clearable = false,
    disabled = false,
    active,
    className = '',
  } = props;

  const prefersReducedMotion = useReducedMotion();
  const helperId = useId();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(-1);
  const [menuPos, setMenuPos] = useState<{
    left: number;
    minWidth: number;
    top?: number;
    bottom?: number;
    placement: 'bottom' | 'top';
  } | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);

  const updateMenuPosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    if (rect.bottom < 0 || rect.top > window.innerHeight) {
      setOpen(false);
      return;
    }

    const minWidth = Math.max(rect.width, 136);
    const maxSafeLeft = Math.max(8, window.innerWidth - minWidth - 8);
    const left = Math.max(8, Math.min(rect.left, maxSafeLeft));
    const spaceBelow = window.innerHeight - rect.bottom;
    const spaceAbove = rect.top;
    const placement: 'bottom' | 'top' =
      spaceBelow < 240 && spaceAbove > spaceBelow ? 'top' : 'bottom';

    if (placement === 'top') {
      setMenuPos({
        left,
        minWidth,
        bottom: window.innerHeight - rect.top + 6,
        placement: 'top',
      });
    } else {
      setMenuPos({
        left,
        minWidth,
        top: rect.bottom + 6,
        placement: 'bottom',
      });
    }
  }, []);

  useEffect(() => {
    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        containerRef.current &&
        !containerRef.current.contains(target) &&
        (!popoverRef.current || !popoverRef.current.contains(target))
      ) {
        setOpen(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    updateMenuPosition();
    const handleScrollOrResize = (e: Event) => {
      if (e.type === 'scroll' && e.target instanceof Node && popoverRef.current?.contains(e.target)) {
        return;
      }
      updateMenuPosition();
    };
    window.addEventListener('scroll', handleScrollOrResize, true);
    window.addEventListener('resize', handleScrollOrResize);
    return () => {
      window.removeEventListener('scroll', handleScrollOrResize, true);
      window.removeEventListener('resize', handleScrollOrResize);
    };
  }, [open, updateMenuPosition]);

  const filteredOptions = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (opt) =>
        opt.label.toLowerCase().includes(q) ||
        (opt.hint && opt.hint.toLowerCase().includes(q))
    );
  }, [options, query]);

  const groupedSections = useMemo(() => {
    if (variant !== 'grouped') return null;
    const map = new Map<string, AegisSelectOption[]>();
    filteredOptions.forEach((opt) => {
      const grp = opt.group || '其他选项';
      map.set(grp, [...(map.get(grp) || []), opt]);
    });
    return Array.from(map.entries());
  }, [filteredOptions, variant]);

  const isMulti = props.variant === 'multi' || props.variant === 'tag-multi';

  const selectedItems = useMemo(() => {
    if (!isMulti) return [];
    return options.filter((o) => props.value.includes(o.value));
  }, [isMulti, options, props.value]);

  const triggerDisplay = useMemo(() => {
    if (isMulti) {
      if (selectedItems.length === 0) return null;
      if (selectedItems.length <= 2) return selectedItems.map((s) => s.label).join('、');
      return `${selectedItems[0].label} 等 ${selectedItems.length} 项`;
    }
    const single = options.find((o) => o.value === props.value);
    return single?.label || null;
  }, [isMulti, options, props.value, selectedItems]);

  const handleToggleOption = (optionValue: string, optDisabled?: boolean) => {
    if (optDisabled) return;
    if (props.variant === 'multi' || props.variant === 'tag-multi') {
      const exists = props.value.includes(optionValue);
      props.onChange(
        exists
          ? props.value.filter((v) => v !== optionValue)
          : [...props.value, optionValue]
      );
    } else {
      (props as SingleSelectProps).onChange(optionValue);
      setOpen(false);
      setQuery('');
    }
  };

  const handleTriggerKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (!open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      e.preventDefault();
      setOpen(true);
      setActiveIndex(0);
      return;
    }
    if (!open || filteredOptions.length === 0) return;

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % filteredOptions.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (prev <= 0 ? filteredOptions.length - 1 : prev - 1));
    } else if (e.key === 'Enter' && activeIndex >= 0 && filteredOptions[activeIndex]) {
      e.preventDefault();
      const target = filteredOptions[activeIndex];
      handleToggleOption(target.value, target.disabled);
    }
  };

  const triggerStateClass = disabled
    ? 'bg-slate-100/80 dark:bg-slate-800/45 border-slate-200/80 dark:border-slate-700/60 opacity-65 cursor-not-allowed'
    : status === 'error'
    ? open
      ? 'bg-rose-50/45 dark:bg-rose-950/20 border-rose-500 dark:border-rose-400'
      : 'bg-rose-50/45 dark:bg-rose-950/20 border-rose-400 dark:border-rose-500/80 hover:border-rose-500 focus-visible:border-rose-500'
    : status === 'success'
    ? open
      ? 'bg-emerald-50/35 dark:bg-emerald-950/15 border-emerald-500'
      : 'bg-emerald-50/35 dark:bg-emerald-950/15 border-emerald-400 dark:border-emerald-500/75 focus-visible:border-emerald-500'
    : open
    ? 'bg-white dark:bg-slate-900/90 border-violet-500 dark:border-violet-400'
    : active
    ? 'bg-violet-50/60 dark:bg-violet-500/[0.1] border-violet-400/75 dark:border-violet-400/50 hover:border-violet-500 dark:hover:border-violet-400 focus-visible:border-violet-500'
    : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 hover:border-slate-300 dark:hover:border-slate-600 focus-visible:border-violet-500 dark:focus-visible:border-violet-400';

  const helperColor =
    status === 'error'
      ? 'text-rose-600 dark:text-rose-400'
      : status === 'success'
      ? 'text-emerald-600 dark:text-emerald-400'
      : 'text-slate-500 dark:text-slate-400';

  const hasClearableValue = isMulti
    ? props.value.length > 0
    : clearable && Boolean((props as SingleSelectProps).value);

  const renderOptionButton = (opt: AegisSelectOption, idx: number) => {
    const selected = isMulti ? props.value.includes(opt.value) : props.value === opt.value;
    const isHighlighted = idx === activeIndex;
    return (
      <button
        key={opt.value}
        type="button"
        role="option"
        aria-selected={selected}
        disabled={opt.disabled}
        onMouseEnter={() => setActiveIndex(idx)}
        onClick={() => handleToggleOption(opt.value, opt.disabled)}
        className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-2 rounded-xl text-left text-[13px] transition-colors disabled:opacity-45 disabled:pointer-events-none ${
          selected
            ? 'bg-violet-500/10 dark:bg-violet-500/20 text-violet-900 dark:text-violet-100 font-medium'
            : isHighlighted
            ? 'bg-slate-100/90 dark:bg-slate-800/80 text-slate-900 dark:text-slate-100'
            : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100/80 dark:hover:bg-slate-800/70'
        }`}
      >
        <div className="min-w-0 flex items-center gap-2.5">
          {isMulti && (
            <span
              className={`w-4 h-4 rounded-[5px] flex items-center justify-center border shrink-0 transition-colors ${
                selected
                  ? 'bg-violet-600 border-violet-600 text-white'
                  : 'border-slate-300 dark:border-slate-600'
              }`}
            >
              {selected && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
            </span>
          )}
          <div className="min-w-0">
            <p className="truncate">{opt.label}</p>
            {opt.hint && (
              <p className="text-[11px] font-mono text-slate-400 dark:text-slate-500 truncate">
                {opt.hint}
              </p>
            )}
          </div>
        </div>
        {!isMulti && selected && (
          <Check className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400 shrink-0" />
        )}
      </button>
    );
  };

  return (
    <div ref={containerRef} className={`relative space-y-1.5 ${className}`}>
      {label && (
        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </span>
      )}

      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-invalid={status === 'error' || undefined}
        aria-describedby={helperText ? helperId : undefined}
        onKeyDown={handleTriggerKeyDown}
        onClick={() => {
          setOpen((v) => {
            const next = !v;
            if (next) updateMenuPosition();
            return next;
          });
          setActiveIndex(-1);
        }}
        className={`w-full min-h-[31px] flex items-center justify-between gap-2 px-3 ${
          props.variant === 'tag-multi' && selectedItems.length > 0 ? 'py-0.5' : 'py-1'
        } rounded-xl border text-left text-[13px] transition-colors focus-visible:outline-none ${triggerStateClass}`}
      >
        {props.variant === 'tag-multi' && selectedItems.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1 min-w-0">
            {selectedItems.slice(0, 2).map((item) => (
              <span
                key={item.value}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-violet-500/10 dark:bg-violet-500/20 border border-violet-500/20 text-[11px] font-medium text-violet-800 dark:text-violet-200 max-w-[120px]"
              >
                <span className="truncate">{item.label}</span>
                <span
                  role="button"
                  tabIndex={0}
                  aria-label={`移除 ${item.label}`}
                  onClick={(e) => {
                    e.stopPropagation();
                    props.onChange(props.value.filter((v) => v !== item.value));
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.stopPropagation();
                      props.onChange(props.value.filter((v) => v !== item.value));
                    }
                  }}
                  className="hover:text-rose-500 shrink-0"
                >
                  <X className="w-2.5 h-2.5" />
                </span>
              </span>
            ))}
            {selectedItems.length > 2 && (
              <span
                title={selectedItems
                  .slice(2)
                  .map((s) => s.label)
                  .join('、')}
                className="px-1.5 py-0.5 rounded-md bg-slate-100 dark:bg-slate-800 font-mono text-[11px] tabular-nums text-slate-600 dark:text-slate-300"
              >
                +{selectedItems.length - 2}
              </span>
            )}
          </div>
        ) : (
          <span
            className={`truncate ${
              active
                ? 'text-violet-700 dark:text-violet-200 font-medium'
                : active === false
                ? 'text-slate-600 dark:text-slate-300 font-normal'
                : triggerDisplay
                ? 'text-slate-900 dark:text-slate-100 font-medium'
                : 'text-slate-400 dark:text-slate-500'
            }`}
          >
            {triggerDisplay || placeholder}
          </span>
        )}

        <span className="inline-flex items-center gap-1.5 shrink-0">
          {hasClearableValue && !disabled && (
            <span
              role="button"
              tabIndex={0}
              aria-label="清空已选项"
              onClick={(e) => {
                e.stopPropagation();
                if (isMulti) {
                  (props as MultiSelectProps).onChange([]);
                } else {
                  (props as SingleSelectProps).onChange('');
                }
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.stopPropagation();
                  if (isMulti) {
                    (props as MultiSelectProps).onChange([]);
                  } else {
                    (props as SingleSelectProps).onChange('');
                  }
                }
              }}
              className="p-0.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="w-3 h-3" />
            </span>
          )}
          {status === 'error' && <AlertCircle className="w-3.5 h-3.5 text-rose-500" />}
          {status === 'success' && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />}
          <ChevronDown
            className={`w-3.5 h-3.5 transition-transform duration-150 ${
              open
                ? 'rotate-180 text-violet-500 dark:text-violet-400'
                : active
                ? 'text-violet-500 dark:text-violet-400'
                : 'text-slate-400'
            }`}
          />
        </span>
      </button>

      {helperText && (
        <p id={helperId} className={`flex items-center gap-1 text-[11px] leading-4 ${helperColor}`}>
          {status === 'error' && <AlertCircle className="w-3 h-3 shrink-0" />}
          {status === 'success' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
          <span>{helperText}</span>
        </p>
      )}

      {typeof document !== 'undefined' &&
        createPortal(
          <AnimatePresence>
            {open && menuPos && (
              <motion.div
                ref={popoverRef}
                initial={
                  prefersReducedMotion
                    ? false
                    : { opacity: 0, y: menuPos.placement === 'top' ? 4 : -4, scale: 0.98 }
                }
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={
                  prefersReducedMotion
                    ? undefined
                    : { opacity: 0, y: menuPos.placement === 'top' ? 4 : -4, scale: 0.98 }
                }
                transition={{ duration: 0.14, ease: [0.16, 1, 0.3, 1] }}
                role="listbox"
                aria-multiselectable={isMulti}
                style={{
                  position: 'fixed',
                  left: menuPos.left,
                  minWidth: menuPos.minWidth,
                  maxWidth: 'calc(100vw - 16px)',
                  ...(menuPos.placement === 'top'
                    ? { bottom: menuPos.bottom }
                    : { top: menuPos.top }),
                }}
                className="z-[1050] rounded-2xl bg-white/96 dark:bg-slate-900/96 backdrop-blur-2xl border border-slate-200/90 dark:border-slate-700/80 shadow-[0_18px_40px_-10px_rgba(15,23,42,0.18)] dark:shadow-[0_22px_48px_-10px_rgba(0,0,0,0.8)] overflow-hidden"
              >
                {variant === 'searchable' && (
                  <div className="p-2 border-b border-slate-100 dark:border-slate-800">
                    <div className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800/80 border border-slate-200/70 dark:border-slate-700/70">
                      <Search className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <input
                        type="text"
                        value={query}
                        onChange={(e) => {
                          setQuery(e.target.value);
                          setActiveIndex(0);
                        }}
                        placeholder="输入关键词筛选..."
                        autoFocus
                        className="w-full bg-transparent text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
                      />
                      {query && (
                        <button
                          type="button"
                          onClick={() => setQuery('')}
                          aria-label="清空搜索关键词"
                          className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                        >
                          <X className="w-3 h-3" />
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {isMulti && (
                  <div className="flex items-center justify-between px-3 py-1.5 border-b border-slate-100 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400">
                    <span className="font-mono tabular-nums">
                      已选 {props.value.length} / {options.length}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        props.onChange(
                          props.value.length === options.filter((o) => !o.disabled).length
                            ? []
                            : options.filter((o) => !o.disabled).map((o) => o.value)
                        )
                      }
                      className="text-violet-600 dark:text-violet-400 hover:underline font-medium"
                    >
                      {props.value.length === options.filter((o) => !o.disabled).length
                        ? '取消全选'
                        : '全选'}
                    </button>
                  </div>
                )}

                <div className="max-h-56 overflow-y-auto workspace-scroll p-1.5 space-y-0.5">
                  {groupedSections
                    ? groupedSections.map(([grpName, grpOpts]) => (
                        <div key={grpName} className="pt-1 first:pt-0">
                          <p className="px-2.5 py-1 text-[11px] font-medium text-slate-400 dark:text-slate-500">
                            {grpName}
                          </p>
                          <div className="space-y-0.5">
                            {grpOpts.map((opt) =>
                              renderOptionButton(
                                opt,
                                filteredOptions.findIndex((f) => f.value === opt.value)
                              )
                            )}
                          </div>
                        </div>
                      ))
                    : filteredOptions.map((opt, idx) => renderOptionButton(opt, idx))}

                  {filteredOptions.length === 0 && (
                    <div className="py-6 text-center text-xs text-slate-400 dark:text-slate-500">
                      无匹配选项
                    </div>
                  )}
                </div>
              </motion.div>
            )}
          </AnimatePresence>,
          document.body
        )}
    </div>
  );
}
