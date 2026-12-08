import React from 'react';
import {
  Inbox,
  SearchX,
  CheckCircle2,
  AlertTriangle,
  Lock,
} from 'lucide-react';

export type AegisEmptyVariant =
  | 'no-data'
  | 'no-results'
  | 'success'
  | 'error'
  | 'no-permission';

export type AegisEmptySize = 'sm' | 'md' | 'lg';
export type AegisEmptySurface = 'plain' | 'card' | 'dashed';

export interface AegisEmptyStateProps {
  variant?: AegisEmptyVariant;
  size?: AegisEmptySize;
  surface?: AegisEmptySurface;
  icon?: React.ReactNode;
  title?: string;
  description?: string;
  action?: React.ReactNode;
  className?: string;
}

const PRESET_META: Record<
  AegisEmptyVariant,
  {
    icon: React.ComponentType<{ className?: string }>;
    defaultTitle: string;
    defaultDescription: string;
    iconBoxStyle: React.CSSProperties;
  }
> = {
  'no-data': {
    icon: Inbox,
    defaultTitle: '暂无数据',
    defaultDescription: '当前列表尚未添加任何记录，可点击下方按钮新建数据或刷新同步。',
    iconBoxStyle: {
      backgroundColor: 'var(--c-bg-hover)',
      borderColor: 'var(--c-border)',
      color: 'var(--c-text-muted)',
    },
  },
  'no-results': {
    icon: SearchX,
    defaultTitle: '未找到匹配数据',
    defaultDescription: '当前搜索关键词或筛选条件暂无命中记录，请调整条件或一键重置。',
    iconBoxStyle: {
      backgroundColor: 'var(--c-bg-hover)',
      borderColor: 'var(--c-border)',
      color: 'var(--c-text-muted)',
    },
  },
  success: {
    icon: CheckCircle2,
    defaultTitle: '已全部处理完成',
    defaultDescription: '当前范围内暂无待处理或异常记录，各项指标状态正常。',
    iconBoxStyle: {
      backgroundColor: 'var(--c-success-bg)',
      borderColor: 'color-mix(in srgb, var(--c-success) 32%, transparent)',
      color: 'var(--c-success)',
    },
  },
  error: {
    icon: AlertTriangle,
    defaultTitle: '数据加载失败',
    defaultDescription: '服务响应超时或网络连接异常，请稍后重试加载。',
    iconBoxStyle: {
      backgroundColor: 'var(--c-danger-bg)',
      borderColor: 'color-mix(in srgb, var(--c-danger) 32%, transparent)',
      color: 'var(--c-danger)',
    },
  },
  'no-permission': {
    icon: Lock,
    defaultTitle: '暂无访问权限',
    defaultDescription: '当前账号暂未被授权查看该模块内容，请联系管理员开通对应权限。',
    iconBoxStyle: {
      backgroundColor: 'var(--c-warn-bg)',
      borderColor: 'color-mix(in srgb, var(--c-warn) 32%, transparent)',
      color: 'var(--c-warn)',
    },
  },
};

const SIZE_CLASSES: Record<
  AegisEmptySize,
  { wrap: string; box: string; icon: string; title: string; desc: string }
> = {
  sm: {
    wrap: 'py-9 px-4',
    box: 'w-10 h-10 rounded-[var(--r-lg)] mb-3',
    icon: 'w-4 h-4',
    title: 'text-[13px]',
    desc: 'text-[12px] max-w-[260px]',
  },
  md: {
    wrap: 'py-14 px-6',
    box: 'w-11 h-11 rounded-[var(--r-lg)] mb-3.5',
    icon: 'w-5 h-5',
    title: 'text-[14px]',
    desc: 'text-[12px] max-w-[360px]',
  },
  lg: {
    wrap: 'py-20 px-8',
    box: 'w-12 h-12 rounded-[var(--r-xl)] mb-4',
    icon: 'w-5 h-5',
    title: 'text-[15px]',
    desc: 'text-[13px] max-w-[420px]',
  },
};

const SURFACE_CLASSES: Record<AegisEmptySurface, string> = {
  plain: '',
  card: 'rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] shadow-[var(--shadow-sm)]',
  dashed:
    'rounded-[var(--r-lg)] border border-dashed border-[var(--c-border-strong)] bg-[var(--c-bg-card)]/60',
};

export function AegisEmptyState({
  variant = 'no-data',
  size = 'md',
  surface = 'plain',
  icon,
  title,
  description,
  action,
  className = '',
}: AegisEmptyStateProps) {
  const meta = PRESET_META[variant];
  const sz = SIZE_CLASSES[size];
  const DefaultIcon = meta.icon;

  return (
    <div
      className={`w-full flex flex-col items-center justify-center text-center ${sz.wrap} ${SURFACE_CLASSES[surface]} ${className}`}
    >
      <div
        className={`inline-flex items-center justify-center border shrink-0 ${sz.box}`}
        style={meta.iconBoxStyle}
      >
        {icon ?? <DefaultIcon className={sz.icon} />}
      </div>
      <h3 className={`font-semibold text-[var(--c-text)] leading-snug ${sz.title}`}>
        {title ?? meta.defaultTitle}
      </h3>
      <p className={`mt-1.5 text-[var(--c-text-muted)] leading-relaxed ${sz.desc}`}>
        {description ?? meta.defaultDescription}
      </p>
      {action && (
        <div className="mt-4 flex flex-wrap items-center justify-center gap-2">{action}</div>
      )}
    </div>
  );
}
