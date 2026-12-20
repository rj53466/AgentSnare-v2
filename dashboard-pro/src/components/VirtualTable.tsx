import { useRef, useState } from 'react';

export interface Col<T> { header: string; width: string; cell: (r: T) => React.ReactNode }

// Windowed table: only the visible rows (+ overscan) are in the DOM, so 10k+ rows scroll smoothly.
// Fixed row height keeps the maths trivial. Rows are keyboard-focusable; Enter/Space activates.
export default function VirtualTable<T>({ rows, cols, rowKey, onRow, label, height = 520, rowH = 44 }: {
  rows: T[]; cols: Col<T>[]; rowKey: (r: T) => string; onRow?: (r: T) => void; label: string; height?: number; rowH?: number;
}) {
  const [top, setTop] = useState(0);
  const ref = useRef<HTMLDivElement>(null);
  const grid = { display: 'grid', gridTemplateColumns: cols.map((c) => c.width).join(' ') } as const;
  const over = 8;
  const first = Math.max(0, Math.floor(top / rowH) - over);
  const last = Math.min(rows.length, Math.ceil((top + height) / rowH) + over);
  return (
    <div role="table" aria-label={label} aria-rowcount={rows.length + 1} className="text-xs">
      <div role="rowgroup"><div role="row" style={grid} className="border-b border-[#D9E0E8] dark:border-[#1E3350] font-semibold uppercase text-muted">
        {cols.map((c) => <div role="columnheader" key={c.header} className="px-3 py-3">{c.header}</div>)}
      </div></div>
      <div ref={ref} role="presentation" style={{ height, overflowY: 'auto' }} onScroll={(e) => setTop(e.currentTarget.scrollTop)}>
        {rows.length === 0 && <p className="p-6 text-center text-muted">Nothing to show yet.</p>}
        <div role="rowgroup" style={{ height: rows.length * rowH, position: 'relative' }}>
          {rows.slice(first, last).map((r, i) => (
            <div
              role="row" key={rowKey(r)} aria-rowindex={first + i + 2} tabIndex={onRow ? 0 : undefined}
              onClick={() => onRow?.(r)}
              onKeyDown={(e) => { if (onRow && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); onRow(r); } }}
              style={{ ...grid, position: 'absolute', top: (first + i) * rowH, height: rowH, left: 0, right: 0 }}
              className="items-center border-b border-[#D9E0E8] dark:border-[#1E3350] hover:bg-[#EAF0F5] dark:hover:bg-[#162A46] cursor-pointer"
            >
              {cols.map((c) => <div role="cell" key={c.header} className="truncate px-3">{c.cell(r)}</div>)}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
