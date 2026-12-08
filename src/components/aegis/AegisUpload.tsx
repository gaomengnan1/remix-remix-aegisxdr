import React, { useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  CloudUpload,
  Download,
  FileArchive,
  FileCode2,
  FileSpreadsheet,
  FileText,
  HelpCircle,
  RefreshCw,
  X,
} from 'lucide-react';

export interface AegisUploadFile {
  id: string;
  name: string;
  size: number;
  sizeLabel: string;
  extension: string;
  raw?: File;
  meta?: string;
  status?: 'ready' | 'uploading' | 'success' | 'error';
  progress?: number;
  errorMessage?: string;
}

export interface AegisUploadTemplateAction {
  label: string;
  onClick: () => void;
}

export interface AegisUploadSampleAction {
  hint?: string;
  label: string;
  onClick: () => void;
}

export interface AegisUploadProps {
  files: AegisUploadFile[];
  onChange: (files: AegisUploadFile[]) => void;
  accept?: string;
  acceptLabel?: string;
  multiple?: boolean;
  maxCount?: number;
  maxSizeMB?: number;
  title?: string;
  description?: string;
  templateAction?: AegisUploadTemplateAction;
  sampleAction?: AegisUploadSampleAction;
  dropTitle?: string;
  dropActionText?: string;
  size?: 'sm' | 'md';
  disabled?: boolean;
  onError?: (message: string) => void;
  footer?: React.ReactNode;
  className?: string;
}

export function formatUploadFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function extractFileExtension(filename: string): string {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.tar.gz')) return '.tar.gz';
  const idx = lower.lastIndexOf('.');
  return idx >= 0 ? lower.slice(idx) : '';
}

export function createUploadFileFromNative(file: File, meta?: string): AegisUploadFile {
  return {
    id: `uf-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    name: file.name,
    size: file.size,
    sizeLabel: formatUploadFileSize(file.size),
    extension: extractFileExtension(file.name),
    raw: file,
    meta,
    status: 'ready',
    progress: 100,
  };
}

function getFileVisual(ext: string): {
  icon: React.ReactNode;
  badgeStyle: string;
} {
  if (['.xlsx', '.xls', '.csv'].includes(ext)) {
    return {
      icon: <FileSpreadsheet className="w-4 h-4" />,
      badgeStyle: 'bg-[var(--c-success-bg)] text-[var(--c-success)] border-[var(--c-success)]/25',
    };
  }
  if (['.zip', '.tar.gz', '.gz', '.rar', '.7z'].includes(ext)) {
    return {
      icon: <FileArchive className="w-4 h-4" />,
      badgeStyle: 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] border-[var(--c-primary)]/25',
    };
  }
  if (['.json', '.xml', '.yaml', '.yml'].includes(ext)) {
    return {
      icon: <FileCode2 className="w-4 h-4" />,
      badgeStyle: 'bg-[var(--c-info-bg)] text-[var(--c-info)] border-[var(--c-info)]/25',
    };
  }
  return {
    icon: <FileText className="w-4 h-4" />,
    badgeStyle: 'bg-[var(--surface)] text-[var(--c-text-secondary)] border-[var(--c-border)]',
  };
}

function parseAcceptedExtensions(accept?: string): string[] {
  if (!accept) return [];
  return accept
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export function AegisUpload({
  files,
  onChange,
  accept,
  acceptLabel,
  multiple = false,
  maxCount,
  maxSizeMB = 20,
  title,
  description,
  templateAction,
  sampleAction,
  dropTitle = '将文件拖到此处，或',
  dropActionText = '点击选择',
  size = 'md',
  disabled = false,
  onError,
  footer,
  className = '',
}: AegisUploadProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);
  const [inlineError, setInlineError] = useState<string | null>(null);

  const effectiveMaxCount = maxCount ?? (multiple ? 5 : 1);
  const acceptedExts = parseAcceptedExtensions(accept);

  const reportError = (msg: string) => {
    setInlineError(msg);
    onError?.(msg);
  };

  const validateAndAddFiles = (incomingList: FileList | File[]) => {
    if (disabled) return;
    const incoming = Array.from(incomingList);
    if (incoming.length === 0) return;

    setInlineError(null);

    const validFiles: AegisUploadFile[] = [];
    for (const raw of incoming) {
      const ext = extractFileExtension(raw.name);
      if (acceptedExts.length > 0) {
        const matches = acceptedExts.some((rule) => {
          if (rule.startsWith('.')) return raw.name.toLowerCase().endsWith(rule);
          if (rule.endsWith('/*')) return raw.type.startsWith(rule.slice(0, -1));
          return raw.type === rule;
        });
        if (!matches) {
          reportError(`不支持的文件格式「${ext || raw.name}」，请上传 ${acceptedExts.join(' / ')} 文件`);
          return;
        }
      }

      if (maxSizeMB > 0 && raw.size > maxSizeMB * 1024 * 1024) {
        reportError(`文件「${raw.name}」超出大小限制（最大 ${maxSizeMB} MB）`);
        return;
      }

      validFiles.push(createUploadFileFromNative(raw));
    }

    if (!multiple) {
      onChange([validFiles[0]]);
      return;
    }

    const combined = [...files, ...validFiles];
    if (combined.length > effectiveMaxCount) {
      reportError(`单次最多上传 ${effectiveMaxCount} 个文件`);
      onChange(combined.slice(0, effectiveMaxCount));
      return;
    }
    onChange(combined);
  };

  const handleOpenPicker = () => {
    if (disabled) return;
    if (inputRef.current) {
      inputRef.current.value = '';
      inputRef.current.click();
    }
  };

  const handleRemove = (id: string) => {
    setInlineError(null);
    onChange(files.filter((f) => f.id !== id));
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    if (!disabled) setIsDragOver(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    if (!e.currentTarget.contains(e.relatedTarget as Node)) {
      setIsDragOver(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragOver(false);
    if (disabled) return;
    validateAndAddFiles(e.dataTransfer.files);
  };

  const defaultAcceptLabel =
    acceptLabel ??
    [
      acceptedExts.length > 0 ? `支持 ${acceptedExts.join(' / ')} 格式` : '支持常见文档与数据包格式',
      multiple ? `最多 ${effectiveMaxCount} 个文件` : '单次上传一个文件',
      maxSizeMB > 0 ? `单文件 ≤ ${maxSizeMB} MB` : '',
    ]
      .filter(Boolean)
      .join('，');

  const hasSingleFileSelected = !multiple && files.length === 1;
  const paddingCls = size === 'sm' ? 'px-4 py-5' : 'px-6 py-8';

  return (
    <div className={`space-y-3 ${className}`}>
      {(title || description || templateAction) && (
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            {title && (
              <div className="text-[14px] font-semibold text-[var(--c-text)] leading-snug">
                {title}
              </div>
            )}
            {description && (
              <p className="mt-0.5 text-[12px] text-[var(--c-text-muted)] leading-relaxed">
                {description}
              </p>
            )}
          </div>
          {templateAction && (
            <button
              type="button"
              onClick={templateAction.onClick}
              disabled={disabled}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 -mr-1.5 rounded-[8px] text-[12.5px] font-medium text-[var(--c-primary-light)] hover:text-[var(--c-primary)] hover:bg-[var(--c-primary-bg)] transition-colors cursor-pointer shrink-0 disabled:opacity-45 disabled:pointer-events-none"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{templateAction.label}</span>
            </button>
          )}
        </div>
      )}

      <input
        ref={inputRef}
        type="file"
        accept={accept}
        multiple={multiple}
        disabled={disabled}
        className="hidden"
        onChange={(e) => {
          if (e.target.files) validateAndAddFiles(e.target.files);
        }}
      />

      {!hasSingleFileSelected ? (
        <div
          role="button"
          tabIndex={disabled ? -1 : 0}
          aria-disabled={disabled}
          onClick={handleOpenPicker}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              handleOpenPicker();
            }
          }}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={[
            'group relative rounded-[14px] border-[1.5px] border-dashed text-center select-none',
            'transition-[border-color,background-color,box-shadow,transform] duration-200 ease-[cubic-bezier(0.22,1,0.36,1)]',
            'focus:outline-none focus:border-[var(--c-primary)]',
            disabled
              ? 'opacity-50 pointer-events-none border-[var(--c-border)] bg-[var(--c-bg-hover)]/35'
              : isDragOver
                ? 'border-[var(--c-primary)] bg-[var(--c-primary-bg)]/55 shadow-[0_0_0_3px_var(--c-primary-bg)] cursor-copy'
                : 'border-[var(--c-border-strong)]/80 bg-[var(--c-bg-hover)]/40 hover:border-[var(--c-primary)]/75 hover:bg-[var(--c-primary-bg)]/25 cursor-pointer',
            paddingCls,
          ].join(' ')}
        >
          <div
            className={[
              'mx-auto flex items-center justify-center rounded-[12px] border transition-all duration-200 ease-[cubic-bezier(0.22,1,0.36,1)]',
              size === 'sm' ? 'w-10 h-10' : 'w-12 h-12',
              isDragOver
                ? '-translate-y-1 scale-105 bg-[var(--c-primary)] border-[var(--c-primary)] text-white shadow-[var(--shadow-md)]'
                : 'bg-[var(--c-bg-card)] border-[var(--c-border)] text-[var(--c-primary-light)] shadow-[var(--shadow-sm)] group-hover:-translate-y-0.5 group-hover:border-[var(--c-primary)]/40 group-hover:bg-[var(--c-primary-bg)]',
            ].join(' ')}
          >
            <CloudUpload className={size === 'sm' ? 'w-4.5 h-4.5' : 'w-5 h-5'} strokeWidth={1.85} />
          </div>

          <div className={`font-medium text-[var(--c-text)] ${size === 'sm' ? 'mt-2.5 text-[13px]' : 'mt-3.5 text-[13.5px]'}`}>
            {isDragOver ? (
              <span className="text-[var(--c-primary-light)] font-semibold">松开鼠标即可导入文件</span>
            ) : (
              <>
                <span>{dropTitle}</span>
                <span className="text-[var(--c-primary-light)] font-semibold group-hover:underline underline-offset-4 ml-0.5">
                  {dropActionText}
                </span>
              </>
            )}
          </div>

          <p className="mt-1.5 text-[12px] text-[var(--c-text-muted)] leading-relaxed">
            {defaultAcceptLabel}
          </p>

          {acceptedExts.length > 0 && acceptedExts.length <= 5 && (
            <div className="mt-3 flex flex-wrap items-center justify-center gap-1.5">
              {acceptedExts.map((ext) => (
                <span
                  key={ext}
                  className="inline-flex items-center px-2 py-0.5 rounded-[6px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)]/85 font-mono text-[10.5px] text-[var(--c-text-muted)] uppercase"
                >
                  {ext.replace(/^\./, '')}
                </span>
              ))}
              {maxSizeMB > 0 && (
                <span className="inline-flex items-center px-2 py-0.5 rounded-[6px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)]/85 font-mono text-[10.5px] text-[var(--c-text-muted)] tabular-nums">
                  ≤ {maxSizeMB}MB
                </span>
              )}
            </div>
          )}
        </div>
      ) : null}

      {files.length > 0 && (
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className="space-y-2"
        >
          {files.map((file) => {
            const visual = getFileVisual(file.extension);
            const isUploading = file.status === 'uploading';
            const isError = file.status === 'error';
            const progress = Math.max(0, Math.min(100, file.progress ?? 100));

            return (
              <div
                key={file.id}
                className={[
                  'rounded-[12px] border px-3.5 py-3 transition-all duration-150',
                  isDragOver && hasSingleFileSelected
                    ? 'border-[var(--c-primary)] border-dashed bg-[var(--c-primary-bg)]/40'
                    : isError
                      ? 'border-[var(--c-danger)]/40 bg-[var(--c-danger-bg)]/40'
                      : 'border-[var(--c-border)] bg-[var(--c-bg-card)] shadow-[var(--shadow-sm)]',
                ].join(' ')}
              >
                <div className="flex items-center gap-3">
                  <div
                    className={`w-9 h-9 rounded-[10px] border flex items-center justify-center shrink-0 ${visual.badgeStyle}`}
                  >
                    {visual.icon}
                  </div>

                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[13px] font-medium text-[var(--c-text)] truncate">
                        {file.name}
                      </span>
                      {file.status === 'success' || file.status === 'ready' ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-[var(--c-success)] shrink-0" />
                      ) : isError ? (
                        <AlertCircle className="w-3.5 h-3.5 text-[var(--c-danger)] shrink-0" />
                      ) : null}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-[var(--c-text-muted)] tabular-nums">
                      <span>{file.sizeLabel}</span>
                      {file.meta && (
                        <>
                          <span className="opacity-50">·</span>
                          <span className="truncate max-w-[240px]">{file.meta}</span>
                        </>
                      )}
                      {isUploading && (
                        <>
                          <span className="opacity-50">·</span>
                          <span className="text-[var(--c-primary-light)]">上传校验中 {progress}%</span>
                        </>
                      )}
                      {isError && file.errorMessage && (
                        <span className="text-[var(--c-danger)] font-sans">{file.errorMessage}</span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1 shrink-0">
                    {hasSingleFileSelected && !disabled && (
                      <button
                        type="button"
                        onClick={handleOpenPicker}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded-[8px] text-[12px] font-medium text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--surface)] transition-colors cursor-pointer"
                      >
                        <RefreshCw className="w-3 h-3" />
                        <span>更换</span>
                      </button>
                    )}
                    {!disabled && (
                      <button
                        type="button"
                        onClick={() => handleRemove(file.id)}
                        aria-label={`移除文件 ${file.name}`}
                        className="w-7 h-7 rounded-[8px] inline-flex items-center justify-center text-[var(--c-text-muted)] hover:text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)] transition-colors cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>

                {isUploading && (
                  <div className="mt-2.5 h-1.5 w-full rounded-full bg-[var(--c-bg-hover)] overflow-hidden">
                    <div
                      className="h-full rounded-full bg-[var(--c-primary)] transition-[width] duration-200"
                      style={{ width: `${progress}%` }}
                    />
                  </div>
                )}
              </div>
            );
          })}

          {hasSingleFileSelected && (
            <p className="text-[11.5px] text-[var(--c-text-muted)] px-0.5">
              也可直接拖拽新文件至上方卡片进行替换
            </p>
          )}
        </div>
      )}

      {files.length === 0 && sampleAction && (
        <div className="flex items-center justify-between text-[12px] px-0.5">
          <span className="text-[var(--c-text-muted)]">
            {sampleAction.hint ?? '暂无本地文件？可快速载入示例'}
          </span>
          <button
            type="button"
            onClick={sampleAction.onClick}
            disabled={disabled}
            className="font-medium text-[var(--c-primary-light)] hover:underline underline-offset-4 cursor-pointer disabled:opacity-45"
          >
            {sampleAction.label}
          </button>
        </div>
      )}

      {inlineError && (
        <div
          role="alert"
          className="flex items-center justify-between gap-2.5 px-3 py-2 rounded-[10px] border border-[var(--c-danger)]/30 bg-[var(--c-danger-bg)] text-[12px] text-[var(--c-danger)]"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">{inlineError}</span>
          </div>
          <button
            type="button"
            onClick={() => setInlineError(null)}
            aria-label="关闭错误提示"
            className="opacity-75 hover:opacity-100 cursor-pointer shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {footer && <div>{footer}</div>}
    </div>
  );
}

export interface AegisUploadOptionCardProps {
  title: string;
  tooltip?: string;
  descriptionOn: string;
  descriptionOff: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  className?: string;
}

export function AegisUploadOptionCard({
  title,
  tooltip,
  descriptionOn,
  descriptionOff,
  checked,
  onChange,
  disabled = false,
  className = '',
}: AegisUploadOptionCardProps) {
  const [showTip, setShowTip] = useState(false);

  return (
    <div
      className={[
        'rounded-[12px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/65 px-4 py-3.5',
        'flex items-center justify-between gap-4 transition-colors',
        disabled ? 'opacity-50 pointer-events-none' : '',
        className,
      ].join(' ')}
    >
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5">
          <span className="text-[13px] font-medium text-[var(--c-text)]">{title}</span>
          {tooltip && (
            <div
              className="relative inline-flex"
              onMouseEnter={() => setShowTip(true)}
              onMouseLeave={() => setShowTip(false)}
            >
              <button
                type="button"
                aria-label={tooltip}
                onFocus={() => setShowTip(true)}
                onBlur={() => setShowTip(false)}
                className="text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)] transition-colors cursor-help"
              >
                <HelpCircle className="w-3.5 h-3.5" />
              </button>
              {showTip && (
                <div
                  role="tooltip"
                  className="absolute bottom-full left-1/2 -translate-x-1/2 mb-2 w-[230px] px-2.5 py-2 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] shadow-[var(--shadow-lg)] text-[11.5px] text-[var(--c-text-secondary)] leading-relaxed z-[1060] pointer-events-none"
                >
                  {tooltip}
                </div>
              )}
            </div>
          )}
        </div>
        <p className="mt-1 text-[12px] text-[var(--c-text-muted)] leading-relaxed">
          {checked ? descriptionOn : descriptionOff}
        </p>
      </div>

      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={title}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={[
          'relative inline-flex h-[22px] w-10 shrink-0 items-center rounded-full p-0.5 transition-colors duration-200 cursor-pointer',
          'focus:outline-none focus:ring-1 focus:ring-[var(--c-primary)]',
          checked
            ? 'bg-[var(--c-primary)]'
            : 'bg-[var(--c-border-strong)]/70 hover:bg-[var(--c-border-strong)]',
        ].join(' ')}
      >
        <span
          className={[
            'inline-block h-[18px] w-[18px] rounded-full bg-white shadow-[var(--shadow-sm)]',
            'transition-transform duration-200 ease-[cubic-bezier(0.22,1,0.36,1)]',
            checked ? 'translate-x-[18px]' : 'translate-x-0',
          ].join(' ')}
        />
      </button>
    </div>
  );
}
