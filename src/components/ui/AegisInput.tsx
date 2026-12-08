import React, { useId, useState } from 'react';
import { AlertCircle, CheckCircle2, Eye, EyeOff, X } from 'lucide-react';

export const AEGIS_FORM_SPEC = {
  controlMinHeightPx: 31,
  labelGapPx: 6, // space-y-1.5
  fieldGridGapPx: 16, // gap-4 / gap-5
  radii: {
    control: 'rounded-xl (12px)',
    dropdown: 'rounded-2xl (16px)',
    dropdownOption: 'rounded-xl (12px)',
    checkbox: 'rounded-[5px] (5px)',
    radio: 'rounded-full (9999px)',
    chip: 'rounded-md (6px)',
  },
  typography: {
    label: '12px (--fs-sm) · font-medium',
    value: '13px (--fs-base)',
    helper: '11px (--fs-xs)',
  },
  statuses: ['default', 'error', 'success'] as const,
} as const;

export type AegisInputStatus = 'default' | 'error' | 'success';

interface AegisInputProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'size' | 'prefix'> {
  status?: AegisInputStatus;
  label?: string;
  required?: boolean;
  helperText?: string;
  prefixIcon?: React.ReactNode;
  suffixText?: string;
  clearable?: boolean;
  onClear?: () => void;
  containerClassName?: string;
}

export function AegisInput({
  status = 'default',
  label,
  required = false,
  helperText,
  prefixIcon,
  suffixText,
  clearable = true,
  onClear,
  type = 'text',
  value,
  onChange,
  placeholder,
  disabled = false,
  readOnly = false,
  containerClassName = '',
  className = '',
  ...rest
}: AegisInputProps) {
  const inputId = useId();
  const helperId = useId();
  const [showPassword, setShowPassword] = useState(false);

  const hasValue = typeof value === 'string' ? value.length > 0 : Boolean(value);
  const isPassword = type === 'password';
  const effectiveType = isPassword ? (showPassword ? 'text' : 'password') : type;

  const handleClear = () => {
    if (onClear) {
      onClear();
    } else if (onChange) {
      const syntheticEvent = {
        target: { value: '' },
        currentTarget: { value: '' },
      } as React.ChangeEvent<HTMLInputElement>;
      onChange(syntheticEvent);
    }
  };

  const containerStateClass = disabled
    ? 'bg-slate-100/80 dark:bg-slate-800/45 border-slate-200/80 dark:border-slate-700/60 opacity-65 cursor-not-allowed'
    : readOnly
    ? 'bg-slate-50/90 dark:bg-slate-800/35 border-slate-200/85 dark:border-slate-700/75'
    : status === 'error'
    ? 'bg-rose-50/45 dark:bg-rose-950/20 border-rose-400 dark:border-rose-500/80 focus-within:border-rose-500 dark:focus-within:border-rose-400'
    : status === 'success'
    ? 'bg-emerald-50/35 dark:bg-emerald-950/15 border-emerald-400 dark:border-emerald-500/75 focus-within:border-emerald-500'
    : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 hover:border-slate-300 dark:hover:border-slate-600 focus-within:border-violet-500 dark:focus-within:border-violet-400';

  const helperColor =
    status === 'error'
      ? 'text-rose-600 dark:text-rose-400'
      : status === 'success'
      ? 'text-emerald-600 dark:text-emerald-400'
      : 'text-slate-500 dark:text-slate-400';

  return (
    <div className={`space-y-1.5 ${containerClassName}`}>
      {label && (
        <label
          htmlFor={inputId}
          className="block text-xs font-medium text-slate-700 dark:text-slate-300"
        >
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </label>
      )}
      <div
        className={`h-[31px] flex items-center gap-2 px-3 rounded-xl border transition-colors ${containerStateClass}`}
      >
        {prefixIcon && (
          <span
            className={`shrink-0 ${
              status === 'error'
                ? 'text-rose-500 dark:text-rose-400'
                : 'text-slate-400 dark:text-slate-500'
            }`}
          >
            {prefixIcon}
          </span>
        )}
        <input
          id={inputId}
          type={effectiveType}
          value={value}
          onChange={onChange}
          disabled={disabled}
          readOnly={readOnly}
          placeholder={placeholder}
          aria-invalid={status === 'error' || undefined}
          aria-describedby={helperText ? helperId : undefined}
          className={`w-full min-w-0 bg-transparent text-[13px] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none disabled:cursor-not-allowed ${className}`}
          {...rest}
        />
        {suffixText && (
          <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 shrink-0">
            {suffixText}
          </span>
        )}
        {clearable && hasValue && !disabled && !readOnly && (
          <button
            type="button"
            onClick={handleClear}
            aria-label="清空输入"
            className="p-0.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
        {isPassword && !disabled && (
          <button
            type="button"
            onClick={() => setShowPassword((prev) => !prev)}
            aria-label={showPassword ? '隐藏密钥' : '显示密钥'}
            className="p-0.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          >
            {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
          </button>
        )}
        {status === 'error' && <AlertCircle className="w-3.5 h-3.5 text-rose-500 shrink-0" />}
        {status === 'success' && (
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
        )}
      </div>
      {helperText && (
        <p id={helperId} className={`flex items-center gap-1 text-[11px] leading-4 ${helperColor}`}>
          {status === 'error' && <AlertCircle className="w-3 h-3 shrink-0" />}
          {status === 'success' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
          <span>{helperText}</span>
        </p>
      )}
    </div>
  );
}

interface AegisTextareaProps extends React.TextareaHTMLAttributes<HTMLTextAreaElement> {
  label?: string;
  required?: boolean;
  helperText?: string;
  status?: AegisInputStatus;
  maxLength?: number;
}

export function AegisTextarea({
  label,
  required = false,
  helperText,
  status = 'default',
  maxLength = 500,
  value = '',
  onChange,
  rows = 3,
  disabled = false,
  readOnly = false,
  className = '',
  ...rest
}: AegisTextareaProps) {
  const id = useId();
  const helperId = useId();
  const len = String(value).length;

  const containerStateClass = disabled
    ? 'bg-slate-100/80 dark:bg-slate-800/45 border-slate-200/80 dark:border-slate-700/60 opacity-65 cursor-not-allowed'
    : readOnly
    ? 'bg-slate-50/90 dark:bg-slate-800/35 border-slate-200/85 dark:border-slate-700/75'
    : status === 'error'
    ? 'bg-rose-50/45 dark:bg-rose-950/20 border-rose-400 dark:border-rose-500/80 focus-within:border-rose-500 dark:focus-within:border-rose-400'
    : status === 'success'
    ? 'bg-emerald-50/35 dark:bg-emerald-950/15 border-emerald-400 dark:border-emerald-500/75 focus-within:border-emerald-500'
    : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 hover:border-slate-300 dark:hover:border-slate-600 focus-within:border-violet-500 dark:focus-within:border-violet-400';

  const helperColor =
    status === 'error'
      ? 'text-rose-600 dark:text-rose-400'
      : status === 'success'
      ? 'text-emerald-600 dark:text-emerald-400'
      : 'text-slate-500 dark:text-slate-400';

  const counterColor =
    status === 'error' || len >= maxLength
      ? 'text-rose-500 dark:text-rose-400 font-medium'
      : 'text-slate-400 dark:text-slate-500';

  return (
    <div className="space-y-1.5">
      {label && (
        <label htmlFor={id} className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </label>
      )}
      <div
        className={`relative rounded-xl border transition-colors ${containerStateClass}`}
      >
        <textarea
          id={id}
          rows={rows}
          maxLength={maxLength}
          value={value}
          onChange={onChange}
          disabled={disabled}
          readOnly={readOnly}
          aria-invalid={status === 'error' || undefined}
          aria-describedby={helperText ? helperId : undefined}
          className={`w-full min-h-[88px] bg-transparent px-3.5 py-2.5 pb-7 text-[13px] leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none resize-y disabled:cursor-not-allowed ${className}`}
          {...rest}
        />
        <div className="absolute right-3 bottom-2 flex items-center gap-2 pointer-events-none">
          {status === 'error' && <AlertCircle className="w-3.5 h-3.5 text-rose-500" />}
          {status === 'success' && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500" />}
          <span className={`font-mono text-[11px] tabular-nums ${counterColor}`}>
            {len} / {maxLength}
          </span>
        </div>
      </div>
      {helperText && (
        <p id={helperId} className={`flex items-center gap-1 text-[11px] leading-4 ${helperColor}`}>
          {status === 'error' && <AlertCircle className="w-3 h-3 shrink-0" />}
          {status === 'success' && <CheckCircle2 className="w-3 h-3 shrink-0" />}
          <span>{helperText}</span>
        </p>
      )}
    </div>
  );
}
