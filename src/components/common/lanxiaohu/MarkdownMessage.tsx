import React, { useState } from 'react';
import { Check, Copy, Terminal } from 'lucide-react';

interface MarkdownMessageProps {
  content: string;
  isDark: boolean;
  compact?: boolean;
  isStreaming?: boolean;
}

type BlockNode =
  | { type: 'heading'; level: number; text: string }
  | { type: 'code'; lang: string; code: string }
  | { type: 'table'; headers: string[]; rows: string[][] }
  | { type: 'quote'; text: string }
  | { type: 'ul'; items: string[] }
  | { type: 'ol'; items: string[] }
  | { type: 'paragraph'; text: string };

function parseMarkdownBlocks(raw: string): BlockNode[] {
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const blocks: BlockNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith('```')) {
      const lang = trimmed.slice(3).trim() || 'shell';
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      blocks.push({ type: 'code', lang, code: codeLines.join('\n') });
      i += 1;
      continue;
    }

    // Markdown table
    if (
      line.includes('|') &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
    ) {
      const parseRow = (row: string) =>
        row
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((cell) => cell.trim());

      const headers = parseRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') {
        rows.push(parseRow(lines[i]));
        i += 1;
      }
      blocks.push({ type: 'table', headers, rows });
      continue;
    }

    // Heading
    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      blocks.push({
        type: 'heading',
        level: headingMatch[1].length,
        text: headingMatch[2],
      });
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push({ type: 'quote', text: quoteLines.join('\n') });
      continue;
    }

    // Unordered list
    if (/^[-*•]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*•]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*•]\s+/, ''));
        i += 1;
      }
      blocks.push({ type: 'ul', items });
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ''));
        i += 1;
      }
      blocks.push({ type: 'ol', items });
      continue;
    }

    // Paragraph (coalesce consecutive plain lines)
    const paraLines: string[] = [trimmed];
    i += 1;
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !lines[i].trim().startsWith('```') &&
      !lines[i].trim().startsWith('#') &&
      !lines[i].trim().startsWith('>') &&
      !/^[-*•]\s+/.test(lines[i].trim()) &&
      !/^\d+\.\s+/.test(lines[i].trim()) &&
      !(
        lines[i].includes('|') &&
        i + 1 < lines.length &&
        /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
      )
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    blocks.push({ type: 'paragraph', text: paraLines.join('\n') });
  }

  return blocks;
}

function renderInline(text: string, isDark: boolean): React.ReactNode[] {
  const tokenRegex = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  const parts = text.split(tokenRegex);

  return parts.map((part, idx) => {
    if (part.startsWith('`') && part.endsWith('`') && part.length >= 2) {
      return (
        <code
          key={idx}
          className={`mx-0.5 rounded-md px-1.5 py-0.5 font-mono text-[0.88em] ${
            isDark
              ? 'bg-violet-500/15 text-violet-200 border border-violet-400/20'
              : 'bg-violet-50 text-violet-700 border border-violet-200/70'
          }`}
        >
          {part.slice(1, -1)}
        </code>
      );
    }

    if (part.startsWith('**') && part.endsWith('**') && part.length >= 4) {
      return (
        <strong
          key={idx}
          className={`font-semibold ${isDark ? 'text-white' : 'text-slate-900'}`}
        >
          {part.slice(2, -2)}
        </strong>
      );
    }

    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

function CodeBlock({
  lang,
  code,
  isDark,
}: {
  lang: string;
  code: string;
  isDark: boolean;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div
      className={`my-2.5 overflow-hidden rounded-xl border ${
        isDark
          ? 'border-white/10 bg-[#0b101d]'
          : 'border-slate-800/15 bg-[#0f172a]'
      }`}
    >
      <div className="flex items-center justify-between border-b border-white/10 bg-white/[0.04] px-3 py-1.5">
        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-slate-400">
          <Terminal className="w-3 h-3 text-violet-400" />
          {lang}
        </span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] text-slate-300 transition-colors hover:bg-white/10 hover:text-white cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="w-3 h-3 text-emerald-400" />
              已复制命令
            </>
          ) : (
            <>
              <Copy className="w-3 h-3" />
              复制命令
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto p-3 font-mono text-[12px] leading-relaxed text-slate-100">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function MarkdownMessage({
  content,
  isDark,
  compact = false,
  isStreaming = false,
}: MarkdownMessageProps) {
  const blocks = parseMarkdownBlocks(content);
  const baseText = compact ? 'text-[12.5px] leading-relaxed' : 'text-[13.5px] leading-[1.7]';

  return (
    <div className={`space-y-2.5 break-words ${baseText}`}>
      {blocks.map((block, index) => {
        if (block.type === 'heading') {
          const sizeClass =
            block.level <= 2
              ? compact
                ? 'text-[14px] font-bold'
                : 'text-[15.5px] font-bold'
              : compact
                ? 'text-[13px] font-semibold'
                : 'text-[14px] font-semibold';
          return (
            <div
              key={index}
              className={`${sizeClass} pt-1 first:pt-0 tracking-tight ${
                isDark ? 'text-white' : 'text-slate-900'
              }`}
            >
              {renderInline(block.text, isDark)}
            </div>
          );
        }

        if (block.type === 'code') {
          return (
            <CodeBlock
              key={index}
              lang={block.lang}
              code={block.code}
              isDark={isDark}
            />
          );
        }

        if (block.type === 'table') {
          return (
            <div
              key={index}
              className={`my-2 overflow-x-auto rounded-xl border ${
                isDark ? 'border-white/10 bg-[#0f1629]/70' : 'border-slate-200/90 bg-white'
              }`}
            >
              <table className="w-full border-collapse text-left text-[12px] tabular-nums">
                <thead>
                  <tr
                    className={
                      isDark
                        ? 'border-b border-white/10 bg-white/[0.04] text-slate-200'
                        : 'border-b border-slate-200 bg-slate-50/90 text-slate-700'
                    }
                  >
                    {block.headers.map((header, hIdx) => (
                      <th
                        key={hIdx}
                        className="whitespace-nowrap px-3 py-2 font-semibold"
                      >
                        {renderInline(header, isDark)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {block.rows.map((row, rIdx) => (
                    <tr
                      key={rIdx}
                      className={`border-b last:border-b-0 ${
                        isDark
                          ? 'border-white/[0.06] text-slate-300 hover:bg-white/[0.02]'
                          : 'border-slate-100 text-slate-700 hover:bg-slate-50/60'
                      }`}
                    >
                      {row.map((cell, cIdx) => (
                        <td key={cIdx} className="px-3 py-2 align-top">
                          {renderInline(cell, isDark)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          );
        }

        if (block.type === 'quote') {
          return (
            <div
              key={index}
              className={`rounded-xl border px-3.5 py-2.5 text-[12.5px] leading-relaxed ${
                isDark
                  ? 'border-violet-400/20 bg-violet-500/10 text-violet-100/90'
                  : 'border-violet-200/80 bg-violet-50/60 text-slate-700'
              }`}
            >
              {renderInline(block.text, isDark)}
            </div>
          );
        }

        if (block.type === 'ul') {
          return (
            <ul key={index} className="space-y-1.5 pl-4 list-disc marker:text-violet-500">
              {block.items.map((item, idx) => (
                <li key={idx} className={isDark ? 'text-slate-200' : 'text-slate-700'}>
                  {renderInline(item, isDark)}
                </li>
              ))}
            </ul>
          );
        }

        if (block.type === 'ol') {
          return (
            <ol key={index} className="space-y-2 list-none pl-0">
              {block.items.map((item, idx) => (
                <li
                  key={idx}
                  className={`flex items-start gap-2.5 ${
                    isDark ? 'text-slate-200' : 'text-slate-700'
                  }`}
                >
                  <span
                    className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-md font-mono text-[11px] font-semibold tabular-nums ${
                      isDark
                        ? 'bg-violet-500/20 text-violet-300'
                        : 'bg-violet-100/90 text-violet-700'
                    }`}
                  >
                    {idx + 1}
                  </span>
                  <span className="min-w-0 flex-1">{renderInline(item, isDark)}</span>
                </li>
              ))}
            </ol>
          );
        }

        return (
          <p
            key={index}
            className={`whitespace-pre-wrap ${isDark ? 'text-slate-200' : 'text-slate-700'}`}
          >
            {renderInline(block.text, isDark)}
          </p>
        );
      })}

      {isStreaming && (
        <span
          aria-hidden="true"
          className="inline-block h-4 w-[2px] align-middle bg-violet-500 animate-pulse rounded-full"
        />
      )}
    </div>
  );
}
