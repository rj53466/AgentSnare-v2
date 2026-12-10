import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { copyText } from '../../lib/copy';

export interface CodeBlockProps {
  code: string;
  language?: string;
  filename?: string;
  className?: string;
  id?: string;
}

export function CodeBlock({
  code,
  language = 'bash',
  filename,
  className = '',
  id,
}: CodeBlockProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!(await copyText(code))) return;
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div
      id={id}
      className={`rounded-xl border border-slate-800 bg-[#0c121e] text-slate-200 overflow-hidden font-mono text-xs leading-relaxed shadow-lg ${className}`}
    >
      <div className="flex items-center justify-between px-4 py-2.5 bg-slate-900/90 border-b border-slate-800/80 select-none">
        <div className="flex items-center gap-2 text-slate-400">
          <div className="flex items-center gap-1.5 mr-2">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500/80" />
            <span className="w-2.5 h-2.5 rounded-full bg-amber-500/80" />
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80" />
          </div>
          {filename ? (
            <span className="text-slate-300 font-medium">{filename}</span>
          ) : (
            <span className="uppercase text-[11px] tracking-wider text-slate-400 font-medium">
              {language}
            </span>
          )}
        </div>

        <button
          onClick={handleCopy}
          type="button"
          aria-label={copied ? 'Code copied' : 'Copy code to clipboard'}
          className="inline-flex items-center gap-1.5 px-2 py-1 rounded text-[11px] font-sans font-medium text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition-colors focus-visible:outline-slate-500 cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-400" />
              <span className="text-emerald-400">Copied!</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>

      <div className="p-4 overflow-x-auto">
        <pre className="text-slate-200 whitespace-pre">
          <code>{code}</code>
        </pre>
      </div>
    </div>
  );
}
