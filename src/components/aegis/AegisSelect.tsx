import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from 'lucide-react';

export interface AegisSelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface AegisSelectProps {
  value: string;
  onChange: (value: string) => void;
  options: AegisSelectOption[];
  groupLabel?: string;
  placeholder?: string;
  size?: 'sm' | 'md';
  className?: string;
  disabled?: boolean;
  'aria-label'?: string;
}

interface PopoverPosition {
  left: number;
  width: number;
  top?: number;
  bottom?: number;
  placement: 'bottom' | 'top';
}

export function AegisSelect({
  value,
  onChange,
  options,
  groupLabel,
  placeholder = '请选择',
  size = 'sm',
  className = '',
  disabled = false,
  'aria-label': ariaLabel,
}: AegisSelectProps) {
  const [open, setOpen] = useState(false);
  const [mounted, setMounted] = useState(false);
  const [visible, setVisible] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState<number>(-1);
  const [pos, setPos] = useState<PopoverPosition | null>(null);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);

  const selectedIndex = options.findIndex((opt) => opt.value === value);
  const selected = selectedIndex >= 0 ? options[selectedIndex] : undefined;

  const updatePosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();

    if (rect.bottom < 0 || rect.top > window.innerHeight) {
      setOpen(false);
      return;
    }

    const estimatedRows = Math.min(options.length, 7);
    const estimatedHeight = estimatedRows * 36 + (groupLabel ? 30 : 0) + 14;
    const spaceBelow = window.innerHeight - rect.bottom;
    const spaceAbove = rect.top;
    const placement: 'bottom' | 'top' =
      spaceBelow < estimatedHeight + 12 && spaceAbove > spaceBelow ? 'top' : 'bottom';

    const maxMenuWidth = Math.max(rect.width, 220);
    const left = Math.max(8, Math.min(rect.left, window.innerWidth - Math.min(maxMenuWidth, window.innerWidth - 16) - 8));

    if (placement === 'bottom') {
      setPos({
        left,
        width: rect.width,
        top: rect.bottom + 6,
        placement: 'bottom',
      });
    } else {
      setPos({
        left,
        width: rect.width,
        bottom: window.innerHeight - rect.top + 6,
        placement: 'top',
      });
    }
  }, [groupLabel, options.length]);

  useEffect(() => {
    if (open) {
      updatePosition();
      const initialIndex =
        selectedIndex >= 0 && !options[selectedIndex]?.disabled
          ? selectedIndex
          : options.findIndex((o) => !o.disabled);
      setHighlightedIndex(initialIndex);
      setMounted(true);

      let raf1 = 0;
      let raf2 = 0;
      raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => setVisible(true));
      });
      return () => {
        cancelAnimationFrame(raf1);
        cancelAnimationFrame(raf2);
      };
    } else {
      setVisible(false);
      const timer = window.setTimeout(() => setMounted(false), 160);
      return () => window.clearTimeout(timer);
    }
  }, [open, options, selectedIndex, updatePosition]);

  useEffect(() => {
    if (!open) return;

    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        rootRef.current?.contains(target) ||
        popoverRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
    };

    const handleScroll = (e: Event) => {
      if (popoverRef.current && popoverRef.current.contains(e.target as Node)) {
        return;
      }
      updatePosition();
    };

    const handleResize = () => updatePosition();

    document.addEventListener('mousedown', handleOutside);
    window.addEventListener('scroll', handleScroll, true);
    window.addEventListener('resize', handleResize);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      window.removeEventListener('scroll', handleScroll, true);
      window.removeEventListener('resize', handleResize);
    };
  }, [open, updatePosition]);

  const moveHighlight = (direction: 1 | -1) => {
    if (options.length === 0) return;
    let next = highlightedIndex;
    for (let i = 0; i < options.length; i++) {
      next = (next + direction + options.length) % options.length;
      if (!options[next].disabled) {
        setHighlightedIndex(next);
        break;
      }
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!open) {
        setOpen(true);
      } else {
        moveHighlight(1);
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) {
        setOpen(true);
      } else {
        moveHighlight(-1);
      }
    } else if (e.key === 'Enter' || e.key === ' ') {
      if (open) {
        e.preventDefault();
        const opt = options[highlightedIndex];
        if (opt && !opt.disabled) {
          onChange(opt.value);
          setOpen(false);
          triggerRef.current?.focus();
        }
      }
    } else if (e.key === 'Escape') {
      if (open) {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    } else if (e.key === 'Tab') {
      setOpen(false);
    }
  };

  const handleSelect = (opt: AegisSelectOption) => {
    if (opt.disabled) return;
    onChange(opt.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const sizeCls =
    size === 'sm'
      ? 'h-8 text-[12.5px] px-3 rounded-[10px]'
      : 'h-9 text-[13px] px-3.5 rounded-[11px]';

  const popover =
    mounted && pos && typeof document !== 'undefined'
      ? createPortal(
          <div
            ref={popoverRef}
            role="listbox"
            style={{
              position: 'fixed',
              left: pos.left,
              top: pos.top,
              bottom: pos.bottom,
              minWidth: pos.width,
              maxWidth: Math.max(264, pos.width),
              transformOrigin: pos.placement === 'bottom' ? 'top center' : 'bottom center',
            }}
            className={[
              'z-[1050] rounded-[14px] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-1.5',
              'shadow-[var(--shadow-lg)]',
              'transition-[opacity,transform] duration-[160ms] ease-[cubic-bezier(0.22,1,0.36,1)]',
              visible
                ? 'opacity-100 scale-100 translate-y-0'
                : pos.placement === 'bottom'
                  ? 'opacity-0 scale-[0.97] -translate-y-1 pointer-events-none'
                  : 'opacity-0 scale-[0.97] translate-y-1 pointer-events-none',
            ].join(' ')}
          >
            {groupLabel && (
              <div className="px-2.5 pt-1.5 pb-1 text-[11.5px] font-medium text-[var(--c-text-muted)] select-none tracking-[0.01em]">
                {groupLabel}
              </div>
            )}
            <div className="max-h-[248px] overflow-y-auto space-y-0.5">
              {options.map((opt, idx) => {
                const isSelected = opt.value === value;
                const isHighlighted = idx === highlightedIndex;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    disabled={opt.disabled}
                    onMouseEnter={() => {
                      if (!opt.disabled) setHighlightedIndex(idx);
                    }}
                    onClick={() => handleSelect(opt)}
                    className={[
                      'w-full h-[34px] flex items-center justify-between gap-4 px-2.5 rounded-[9px] text-[13px] text-left',
                      'transition-colors duration-100 cursor-pointer whitespace-nowrap select-none',
                      isHighlighted
                        ? 'bg-[var(--surface)] text-[var(--c-text)]'
                        : 'bg-transparent text-[var(--c-text)]/90',
                      isSelected ? 'font-medium text-[var(--c-text)]' : 'font-normal',
                      'disabled:opacity-40 disabled:pointer-events-none',
                    ].join(' ')}
                  >
                    <span className="truncate">{opt.label}</span>
                    {isSelected && (
                      <Check
                        className="w-3.5 h-3.5 text-[var(--c-text)] shrink-0"
                        strokeWidth={2}
                      />
                    )}
                  </button>
                );
              })}
            </div>
          </div>,
          document.body
        )
      : null;

  return (
    <div ref={rootRef} className={`relative inline-block ${className}`}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        onKeyDown={handleKeyDown}
        onClick={() => setOpen((prev) => !prev)}
        className={[
          'w-full inline-flex items-center justify-between gap-2.5',
          'bg-[var(--c-bg-card)] border text-[var(--c-text)] shadow-[var(--shadow-sm)]',
          'transition-[border-color,background-color,transform] duration-150 cursor-pointer whitespace-nowrap',
          'active:scale-[0.99] focus:outline-none focus:border-[var(--c-primary)]',
          open
            ? 'border-[var(--c-primary)]'
            : 'border-[var(--c-border)] hover:border-[var(--c-border-strong)]',
          'disabled:opacity-45 disabled:pointer-events-none',
          sizeCls,
        ].join(' ')}
      >
        <span className={selected ? 'truncate' : 'truncate text-[var(--c-text-muted)]'}>
          {selected ? selected.label : placeholder}
        </span>
        <ChevronDown
          strokeWidth={1.75}
          className={`w-3.5 h-3.5 text-[var(--c-text-muted)] shrink-0 transition-transform duration-200 ease-[cubic-bezier(0.22,1,0.36,1)] ${
            open ? 'rotate-180 text-[var(--c-text-secondary)]' : ''
          }`}
        />
      </button>

      {popover}
    </div>
  );
}
