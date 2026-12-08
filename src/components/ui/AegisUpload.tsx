import React, { useRef, useState } from 'react';
import {
  AlertCircle,
  Camera,
  CheckCircle2,
  FileCode2,
  FileText,
  Plus,
  RefreshCw,
  Trash2,
  Upload,
  UploadCloud,
} from 'lucide-react';

export interface AegisUploadFileItem {
  id: string;
  name: string;
  size: string;
  progress: number;
  status: 'uploading' | 'done' | 'error';
  errorText?: string;
}

export type AegisUploadVariant = 'dropzone' | 'compact' | 'queue' | 'thumbnail-grid' | 'avatar';

interface AegisUploadProps {
  variant?: AegisUploadVariant;
  accept?: string;
  hint?: string;
  files: AegisUploadFileItem[];
  avatarLabel?: string;
  onAddFiles: (files: FileList | null) => void;
  onRemoveFile: (id: string) => void;
  onRetryFile?: (id: string) => void;
  className?: string;
}

export function AegisUpload({
  variant = 'dropzone',
  accept = '.pem,.crt,.json,.csv,.yaml,.yar',
  hint = '支持 PEM / CRT 证书、YARA 规则或 CSV 资产台账，单文件上限 20 MB',
  files,
  avatarLabel = '林致远',
  onAddFiles,
  onRemoveFile,
  onRetryFile,
  className = '',
}: AegisUploadProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    onAddFiles(e.dataTransfer.files);
  };

  if (variant === 'avatar') {
    const latest = files[0];
    return (
      <div className={`flex items-center gap-4 ${className}`}>
        <input
          ref={inputRef}
          type="file"
          accept="image/*,.svg,.png,.jpg"
          className="hidden"
          onChange={(e) => {
            onAddFiles(e.target.files);
            e.target.value = '';
          }}
        />
        <button
          type="button"
          onClick={() => inputRef.current?.click()}
          aria-label="更换头像或组织徽标"
          className="group relative w-16 h-16 rounded-2xl bg-gradient-to-br from-violet-600 to-purple-900 text-white font-display font-semibold text-lg flex items-center justify-center shadow-lg overflow-hidden focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/50"
        >
          <span>{avatarLabel.slice(0, 1)}</span>
          <span className="absolute inset-0 bg-slate-950/60 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center">
            <Camera className="w-5 h-5 text-white" />
          </span>
        </button>
        <div className="space-y-1">
          <p className="text-[13px] font-semibold text-slate-900 dark:text-white">
            安全团队头像 / 租户徽标
          </p>
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            {latest ? `已选：${latest.name}` : '建议 256×256 PNG 或 SVG，小于 2 MB'}
          </p>
          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            className="text-xs font-medium text-violet-600 dark:text-violet-400 hover:underline"
          >
            上传新徽标
          </button>
        </div>
      </div>
    );
  }

  if (variant === 'thumbnail-grid') {
    return (
      <div className={`space-y-2.5 ${className}`}>
        <input
          ref={inputRef}
          type="file"
          multiple
          accept={accept}
          className="hidden"
          onChange={(e) => {
            onAddFiles(e.target.files);
            e.target.value = '';
          }}
        />
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {files.slice(0, 3).map((item) => (
            <div
              key={item.id}
              className="group relative rounded-xl bg-white/80 dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/10 p-3 flex flex-col justify-between h-24 overflow-hidden"
            >
              <div className="flex items-start justify-between gap-2">
                <span className="w-7 h-7 rounded-lg bg-violet-500/12 border border-violet-500/20 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                  <FileCode2 className="w-3.5 h-3.5" />
                </span>
                <button
                  type="button"
                  onClick={() => onRemoveFile(item.id)}
                  aria-label={`移除 ${item.name}`}
                  className="opacity-0 group-hover:opacity-100 p-1 rounded-md text-slate-400 hover:text-rose-500 hover:bg-rose-500/10 transition-all"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
              <div>
                <p className="font-mono text-xs font-medium text-slate-800 dark:text-slate-100 truncate">
                  {item.name}
                </p>
                <p className="font-mono text-[11px] text-slate-400 tabular-nums">{item.size}</p>
              </div>
            </div>
          ))}

          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            className="h-24 rounded-xl border border-dashed border-slate-300 dark:border-slate-700 hover:border-violet-500 dark:hover:border-violet-400 bg-slate-50/60 dark:bg-[#0B111E]/60 hover:bg-violet-500/[0.05] flex flex-col items-center justify-center gap-1.5 text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-all"
          >
            <Plus className="w-4 h-4" />
            <span className="text-xs font-medium">添加附件</span>
          </button>
        </div>
      </div>
    );
  }

  if (variant === 'compact') {
    const latestFile = files[0];
    return (
      <div className={`space-y-1.5 ${className}`}>
        <input
          ref={inputRef}
          type="file"
          accept={accept}
          className="hidden"
          onChange={(e) => {
            onAddFiles(e.target.files);
            e.target.value = '';
          }}
        />
        <div className="flex items-center justify-between gap-2 p-1.5 pl-3 rounded-xl bg-white dark:bg-slate-900/90 border border-slate-200/90 dark:border-slate-700/80">
          <div className="flex items-center gap-2 min-w-0">
            <FileText className="w-3.5 h-3.5 text-violet-500 shrink-0" />
            {latestFile ? (
              <span className="text-[13px] font-mono text-slate-800 dark:text-slate-100 truncate">
                {latestFile.name}{' '}
                <span className="text-slate-400 dark:text-slate-500">({latestFile.size})</span>
              </span>
            ) : (
              <span className="text-[13px] text-slate-400 dark:text-slate-500 truncate">
                未选择任何文件...
              </span>
            )}
          </div>
          <div className="flex items-center gap-1 shrink-0">
            {latestFile && (
              <button
                type="button"
                onClick={() => onRemoveFile(latestFile.id)}
                aria-label="移除文件"
                className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            )}
            <button
              type="button"
              onClick={() => inputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-xs font-medium transition-colors"
            >
              <Upload className="w-3 h-3" />
              <span>{latestFile ? '替换文件' : '浏览选择'}</span>
            </button>
          </div>
        </div>
        <p className="text-[11px] text-slate-500 dark:text-slate-400">{hint}</p>
      </div>
    );
  }

  if (variant === 'queue') {
    return (
      <div
        className={`rounded-2xl bg-white/80 dark:bg-slate-900/70 backdrop-blur-xl border border-slate-200/80 dark:border-white/10 overflow-hidden ${className}`}
      >
        <input
          ref={inputRef}
          type="file"
          multiple
          accept={accept}
          className="hidden"
          onChange={(e) => {
            onAddFiles(e.target.files);
            e.target.value = '';
          }}
        />
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-200/75 dark:border-white/[0.07] bg-slate-50/75 dark:bg-white/[0.02]">
          <div>
            <p className="text-[13px] font-semibold text-slate-900 dark:text-white">
              离线策略与规则包上传队列
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">{hint}</p>
          </div>
          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-xs font-medium transition-colors shrink-0"
          >
            <UploadCloud className="w-3.5 h-3.5" />
            <span>添加文件</span>
          </button>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-white/[0.06]">
          {files.map((item) => (
            <div key={item.id} className="px-4 py-3 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 min-w-0 flex-1">
                <div className="w-8 h-8 rounded-xl bg-violet-500/10 dark:bg-violet-500/15 border border-violet-500/20 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                  <FileCode2 className="w-4 h-4" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                      {item.name}
                    </p>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums shrink-0">
                      {item.size}
                    </span>
                  </div>
                  {item.status === 'uploading' && (
                    <div className="mt-1.5 h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-violet-500 to-purple-500 transition-all duration-300"
                        style={{ width: `${item.progress}%` }}
                      />
                    </div>
                  )}
                  {item.status === 'error' && (
                    <p className="mt-1 text-[11px] text-rose-600 dark:text-rose-400 flex items-center gap-1">
                      <AlertCircle className="w-3 h-3 shrink-0" />
                      <span>{item.errorText || '签名校验失败'}</span>
                    </p>
                  )}
                  {item.status === 'done' && (
                    <p className="mt-0.5 text-[11px] text-emerald-600 dark:text-emerald-400 flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3 shrink-0" />
                      <span>校验通过 · 已就绪</span>
                    </p>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-1 shrink-0">
                {item.status === 'error' && onRetryFile && (
                  <button
                    type="button"
                    onClick={() => onRetryFile(item.id)}
                    aria-label="重新上传"
                    className="p-1.5 rounded-lg text-slate-500 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-slate-100 dark:hover:bg-white/10 transition-colors"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => onRemoveFile(item.id)}
                  aria-label="删除文件"
                  className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15 transition-colors"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))}

          {files.length === 0 && (
            <div className="py-8 text-center text-[13px] text-slate-400 dark:text-slate-500">
              当前队列为空，请点击右上角「添加文件」
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className={`space-y-3 ${className}`}>
      <input
        ref={inputRef}
        type="file"
        multiple
        accept={accept}
        className="hidden"
        onChange={(e) => {
          onAddFiles(e.target.files);
          e.target.value = '';
        }}
      />
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={handleDrop}
        onClick={() => inputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        className={`rounded-2xl border border-dashed p-6 text-center cursor-pointer transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/45 ${
          dragging
            ? 'border-violet-500 bg-violet-500/[0.08] dark:bg-violet-500/15'
            : 'border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-[#0B111E]/70 hover:border-violet-400 dark:hover:border-violet-500/60 hover:bg-violet-500/[0.03]'
        }`}
      >
        <div className="mx-auto w-10 h-10 rounded-xl bg-violet-500/10 dark:bg-violet-500/20 border border-violet-500/25 flex items-center justify-center text-violet-600 dark:text-violet-300">
          <UploadCloud className="w-5 h-5" />
        </div>
        <p className="mt-3 text-[13px] font-medium text-slate-800 dark:text-slate-100">
          将文件拖拽到此处，或 <span className="text-violet-600 dark:text-violet-400 underline">点击浏览本地文件</span>
        </p>
        <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{hint}</p>
      </div>

      {files.length > 0 && (
        <div className="space-y-1.5">
          {files.map((f) => (
            <div
              key={f.id}
              className="flex items-center justify-between gap-3 px-3 py-2 rounded-xl bg-white/80 dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/10 text-[13px]"
            >
              <div className="flex items-center gap-2 min-w-0">
                <FileText className="w-3.5 h-3.5 text-violet-500 shrink-0" />
                <span className="font-mono text-slate-800 dark:text-slate-200 truncate">
                  {f.name}
                </span>
                <span className="font-mono text-[11px] text-slate-400 shrink-0">{f.size}</span>
              </div>
              <button
                type="button"
                onClick={() => onRemoveFile(f.id)}
                aria-label="删除已选文件"
                className="p-1 rounded-md text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
              >
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
