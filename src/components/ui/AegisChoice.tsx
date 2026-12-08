import React, { useId } from 'react';
import { AlertCircle, Check, CheckCircle2, Minus } from 'lucide-react';
import type { AegisInputStatus } from './AegisInput';

export interface AegisChoiceOption<T extends string = string> {
  value: T;
  label: string;
  description?: string;
  disabled?: boolean;
}

export type AegisRadioOption<T extends string = string> = AegisChoiceOption<T>;

interface AegisCheckboxProps {
  checked: boolean;
  indeterminate?: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  description?: string;
  required?: boolean;
  status?: AegisInputStatus;
  helperText?: string;
  disabled?: boolean;
}

export function AegisCheckbox({
  checked,
  indeterminate = false,
  onChange,
  label,
  description,
  required = false,
  status = 'default',
  helperText,
  disabled = false,
}: AegisCheckboxProps) {
  const helperId = useId();
  const isError = status === 'error';

  const boxClass =
    checked || indeterminate
      ? isError
        ? 'bg-rose-600 border-rose-600 text-white shadow-[0_2px_6px_-1px_rgba(225,29,72,0.45)]'
        : 'bg-gradient-to-b from-violet-500 to-violet-700 border-violet-600 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_2px_6px_-1px_rgba(124,58,237,0.45)]'
      : isError
      ? 'bg-rose-50/70 dark:bg-rose-950/30 border-rose-500 dark:border-rose-400 group-hover:border-rose-600'
      : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-600 group-hover:border-violet-400 dark:group-hover:border-violet-500';

  const helperColor = isError
    ? 'text-rose-600 dark:text-rose-400'
    : status === 'success'
    ? 'text-emerald-600 dark:text-emerald-400'
    : 'text-slate-500 dark:text-slate-400';

  return (
    <div className="space-y-1">
      <label
        className={`group flex items-start gap-2.5 select-none ${
          disabled ? 'opacity-45 pointer-events-none' : 'cursor-pointer'
        }`}
      >
        <button
          type="button"
          role="checkbox"
          aria-checked={indeterminate ? 'mixed' : checked}
          aria-invalid={isError || undefined}
          aria-describedby={helperText ? helperId : undefined}
          disabled={disabled}
          onClick={() => onChange(!checked)}
          className={`mt-0.5 w-4 h-4 rounded-[5px] flex items-center justify-center border transition-all shrink-0 focus-visible:outline-none focus-visible:ring-2 ${
            isError ? 'focus-visible:ring-rose-500/35' : 'focus-visible:ring-violet-500/40'
          } ${boxClass}`}
        >
          {indeterminate ? (
            <Minus className="w-2.5 h-2.5 stroke-[2.5]" />
          ) : checked ? (
            <Check className="w-2.5 h-2.5 stroke-[2.5]" />
          ) : null}
        </button>
        <span className="min-w-0">
          <span
            className={`block text-[13px] font-medium leading-5 ${
              isError && !checked
                ? 'text-rose-700 dark:text-rose-300'
                : 'text-slate-800 dark:text-slate-100'
            }`}
          >
            {label}
            {required && <span className="text-rose-500 ml-0.5">*</span>}
          </span>
          {description && (
            <span className="block text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
              {description}
            </span>
          )}
        </span>
      </label>
      {helperText && (
        <p
          id={helperId}
          className={`pl-6.5 flex items-center gap-1 text-[11px] leading-4 ${helperColor}`}
        >
          {isError && <AlertCircle className="w-3 h-3 shrink-0" />}
          {status === 'success' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
          <span>{helperText}</span>
        </p>
      )}
    </div>
  );
}

interface AegisRadioGroupProps<T extends string = string> {
  options: AegisChoiceOption<T>[];
  value: T;
  onChange: (val: T) => void;
  layout?: 'vertical' | 'horizontal' | 'card';
  label?: string;
  required?: boolean;
  status?: AegisInputStatus;
  helperText?: string;
  ariaLabel?: string;
}

export function AegisRadioGroup<T extends string = string>({
  options,
  value,
  onChange,
  layout = 'vertical',
  label,
  required = false,
  status = 'default',
  helperText,
  ariaLabel = '单选选项组',
}: AegisRadioGroupProps<T>) {
  const helperId = useId();
  const isError = status === 'error';

  const helperColor = isError
    ? 'text-rose-600 dark:text-rose-400'
    : status === 'success'
    ? 'text-emerald-600 dark:text-emerald-400'
    : 'text-slate-500 dark:text-slate-400';

  const groupContent =
    layout === 'card' ? (
      <div
        role="radiogroup"
        aria-label={label || ariaLabel}
        aria-invalid={isError || undefined}
        aria-describedby={helperText ? helperId : undefined}
        className="grid grid-cols-1 sm:grid-cols-3 gap-3"
      >
        {options.map((opt) => {
          const selected = opt.value === value;
          return (
            <button
              key={opt.value}
              type="button"
              role="radio"
              aria-checked={selected}
              disabled={opt.disabled}
              onClick={() => onChange(opt.value)}
              className={`relative text-left p-3.5 rounded-xl border transition-all focus-visible:outline-none focus-visible:ring-2 ${
                isError ? 'focus-visible:ring-rose-500/35' : 'focus-visible:ring-violet-500/40'
              } disabled:opacity-45 disabled:pointer-events-none ${
                selected
                  ? 'bg-violet-500/[0.08] dark:bg-violet-500/15 border-violet-500/60 dark:border-violet-400/50 shadow-[0_6px_18px_-8px_rgba(124,58,237,0.35)]'
                  : isError
                  ? 'bg-rose-50/40 dark:bg-rose-950/15 border-rose-400/85 dark:border-rose-500/70 hover:border-rose-500'
                  : 'bg-white/75 dark:bg-slate-900/65 border-slate-200/80 dark:border-white/10 hover:border-slate-300 dark:hover:border-white/20'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                  {opt.label}
                </span>
                <span
                  className={`w-4 h-4 rounded-full flex items-center justify-center border transition-colors shrink-0 ${
                    selected
                      ? 'border-violet-600 dark:border-violet-400 bg-violet-600 dark:bg-violet-500'
                      : isError
                      ? 'border-rose-500 dark:border-rose-400 bg-rose-50/60 dark:bg-rose-950/30'
                      : 'border-slate-300 dark:border-slate-600'
                  }`}
                >
                  {selected && <span className="w-1.5 h-1.5 rounded-full bg-white" />}
                </span>
              </div>
              {opt.description && (
                <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                  {opt.description}
                </p>
              )}
            </button>
          );
        })}
      </div>
    ) : (
      <div
        role="radiogroup"
        aria-label={label || ariaLabel}
        aria-invalid={isError || undefined}
        aria-describedby={helperText ? helperId : undefined}
        className={layout === 'horizontal' ? 'flex flex-wrap items-center gap-5' : 'space-y-2.5'}
      >
        {options.map((opt) => {
          const selected = opt.value === value;
          return (
            <button
              key={opt.value}
              type="button"
              role="radio"
              aria-checked={selected}
              disabled={opt.disabled}
              onClick={() => onChange(opt.value)}
              className="flex items-start gap-2.5 text-left group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 rounded-lg disabled:opacity-45 disabled:pointer-events-none"
            >
              <span
                className={`mt-0.5 w-4 h-4 rounded-full flex items-center justify-center border transition-all shrink-0 ${
                  selected
                    ? 'border-violet-600 dark:border-violet-400 bg-violet-600 dark:bg-violet-500 shadow-[0_2px_8px_-2px_rgba(124,58,237,0.5)]'
                    : isError
                    ? 'border-rose-500 dark:border-rose-400 bg-rose-50/60 dark:bg-rose-950/30 group-hover:border-rose-600'
                    : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-900 group-hover:border-violet-400'
                }`}
              >
                {selected && <span className="w-1.5 h-1.5 rounded-full bg-white" />}
              </span>
              <span className="min-w-0">
                <span className="block text-[13px] font-medium text-slate-800 dark:text-slate-100 leading-5">
                  {opt.label}
                </span>
                {opt.description && (
                  <span className="block text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
                    {opt.description}
                  </span>
                )}
              </span>
            </button>
          );
        })}
      </div>
    );

  if (!label && !helperText) return groupContent;

  return (
    <div className="space-y-1.5">
      {label && (
        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </span>
      )}
      {groupContent}
      {helperText && (
        <p id={helperId} className={`flex items-center gap-1 text-[11px] leading-4 ${helperColor}`}>
          {isError && <AlertCircle className="w-3 h-3 shrink-0" />}
          {status === 'success' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
          <span>{helperText}</span>
        </p>
      )}
    </div>
  );
}

interface AegisCheckboxGroupProps<T extends string = string> {
  options: AegisChoiceOption<T>[];
  values: T[];
  onChange: (next: T[]) => void;
  layout?: 'vertical' | 'horizontal' | 'card';
  label?: string;
  required?: boolean;
  status?: AegisInputStatus;
  helperText?: string;
  ariaLabel?: string;
}

export function AegisCheckboxGroup<T extends string = string>({
  options,
  values,
  onChange,
  layout = 'vertical',
  label,
  required = false,
  status = 'default',
  helperText,
  ariaLabel = '多选选项组',
}: AegisCheckboxGroupProps<T>) {
  const helperId = useId();
  const isError = status === 'error';

  const toggle = (val: T) => {
    onChange(values.includes(val) ? values.filter((v) => v !== val) : [...values, val]);
  };

  const helperColor = isError
    ? 'text-rose-600 dark:text-rose-400'
    : status === 'success'
    ? 'text-emerald-600 dark:text-emerald-400'
    : 'text-slate-500 dark:text-slate-400';

  const groupContent =
    layout === 'card' ? (
      <div
        role="group"
        aria-label={label || ariaLabel}
        aria-invalid={isError || undefined}
        aria-describedby={helperText ? helperId : undefined}
        className="grid grid-cols-1 sm:grid-cols-3 gap-3"
      >
        {options.map((opt) => {
          const selected = values.includes(opt.value);
          return (
            <button
              key={opt.value}
              type="button"
              role="checkbox"
              aria-checked={selected}
              disabled={opt.disabled}
              onClick={() => toggle(opt.value)}
              className={`text-left p-3.5 rounded-xl border transition-all focus-visible:outline-none focus-visible:ring-2 ${
                isError ? 'focus-visible:ring-rose-500/35' : 'focus-visible:ring-violet-500/40'
              } disabled:opacity-45 disabled:pointer-events-none ${
                selected
                  ? 'bg-violet-500/[0.08] dark:bg-violet-500/15 border-violet-500/60 dark:border-violet-400/50 shadow-[0_6px_18px_-8px_rgba(124,58,237,0.35)]'
                  : isError
                  ? 'bg-rose-50/40 dark:bg-rose-950/15 border-rose-400/85 dark:border-rose-500/70 hover:border-rose-500'
                  : 'bg-white/75 dark:bg-slate-900/65 border-slate-200/80 dark:border-white/10 hover:border-slate-300 dark:hover:border-white/20'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                  {opt.label}
                </span>
                <span
                  className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-colors shrink-0 ${
                    selected
                      ? 'bg-violet-600 border-violet-600 text-white'
                      : isError
                      ? 'border-rose-500 dark:border-rose-400 bg-rose-50/60 dark:bg-rose-950/30'
                      : 'border-slate-300 dark:border-slate-600'
                  }`}
                >
                  {selected && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                </span>
              </div>
              {opt.description && (
                <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                  {opt.description}
                </p>
              )}
            </button>
          );
        })}
      </div>
    ) : (
      <div
        role="group"
        aria-label={label || ariaLabel}
        aria-invalid={isError || undefined}
        aria-describedby={helperText ? helperId : undefined}
        className={layout === 'horizontal' ? 'flex flex-wrap items-center gap-5' : 'space-y-2.5'}
      >
        {options.map((opt) => (
          <AegisCheckbox
            key={opt.value}
            checked={values.includes(opt.value)}
            status={status}
            disabled={opt.disabled}
            onChange={() => toggle(opt.value)}
            label={opt.label}
            description={opt.description}
          />
        ))}
      </div>
    );

  if (!label && !helperText) return groupContent;

  return (
    <div className="space-y-1.5">
      {label && (
        <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </span>
      )}
      {groupContent}
      {helperText && (
        <p id={helperId} className={`flex items-center gap-1 text-[11px] leading-4 ${helperColor}`}>
          {isError && <AlertCircle className="w-3 h-3 shrink-0" />}
          {status === 'success' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
          <span>{helperText}</span>
        </p>
      )}
    </div>
  );
}

export function AegisCardCheckboxGroup({
  options,
  values,
  onChange,
}: {
  options: AegisChoiceOption[];
  values: string[];
  onChange: (next: string[]) => void;
}) {
  return <AegisCheckboxGroup options={options} values={values} onChange={onChange} layout="card" />;
}

interface AegisSwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  required?: boolean;
  status?: AegisInputStatus;
  helperText?: string;
  size?: 'sm' | 'md' | 'labeled';
  disabled?: boolean;
}

export function AegisSwitch({
  checked,
  onChange,
  label,
  description,
  required = false,
  status = 'default',
  helperText,
  size = 'md',
  disabled = false,
}: AegisSwitchProps) {
  const isLabeled = size === 'labeled';
  const isError = status === 'error';
  const trackClass = isLabeled
    ? 'w-[60px] h-6'
    : size === 'sm'
    ? 'w-8 h-[18px]'
    : 'w-10 h-[22px]';
  const thumbClass = isLabeled
    ? 'w-4 h-4'
    : size === 'sm'
    ? 'w-3.5 h-3.5'
    : 'w-4 h-4';
  const translateClass = isLabeled
    ? checked
      ? 'translate-x-[38px]'
      : 'translate-x-[4px]'
    : size === 'sm'
    ? checked
      ? 'translate-x-[15px]'
      : 'translate-x-[2px]'
    : checked
    ? 'translate-x-[20px]'
    : 'translate-x-[3px]';

  const helperColor = isError
    ? 'text-rose-600 dark:text-rose-400'
    : status === 'success'
    ? 'text-emerald-600 dark:text-emerald-400'
    : 'text-slate-500 dark:text-slate-400';

  return (
    <div className="space-y-1">
      <div
        className={`flex items-center justify-between gap-4 ${
          disabled ? 'opacity-45 pointer-events-none' : ''
        }`}
      >
        {(label || description) && (
          <div className="min-w-0">
            {label && (
              <p className="text-[13px] font-medium text-slate-800 dark:text-slate-100">
                {label}
                {required && <span className="text-rose-500 ml-0.5">*</span>}
              </p>
            )}
            {description && (
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">{description}</p>
            )}
          </div>
        )}

        <button
          type="button"
          role="switch"
          aria-checked={checked}
          aria-invalid={isError || undefined}
          aria-label={label || '切换开关'}
          disabled={disabled}
          onClick={() => onChange(!checked)}
          className={`relative inline-flex items-center rounded-full shrink-0 transition-colors duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/45 ${trackClass} ${
            checked
              ? 'bg-gradient-to-r from-violet-600 to-purple-600 shadow-[inset_0_1px_1px_rgba(255,255,255,0.2),0_4px_10px_-2px_rgba(124,58,237,0.45)]'
              : isError
              ? 'bg-rose-200 dark:bg-rose-900/60 ring-2 ring-rose-500/35'
              : 'bg-slate-300 dark:bg-slate-700'
          }`}
        >
          {isLabeled && (
            <span
              className={`absolute text-[11px] font-mono font-semibold select-none ${
                checked ? 'left-2 text-white' : 'right-2 text-slate-600 dark:text-slate-300'
              }`}
            >
              {checked ? 'ON' : 'OFF'}
            </span>
          )}
          <span
            className={`inline-block rounded-full bg-white shadow-xs transform transition-transform duration-200 ${thumbClass} ${translateClass}`}
          />
        </button>
      </div>
      {helperText && (
        <p className={`flex items-center gap-1 text-[11px] leading-4 ${helperColor}`}>
          {isError && <AlertCircle className="w-3 h-3 shrink-0" />}
          {status === 'success' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
          <span>{helperText}</span>
        </p>
      )}
    </div>
  );
}
