export default function Card({ title, sub, children, right }: { title: string; sub?: string; children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <section className="rounded-xl border border-[#D9E0E8] bg-white p-6 shadow-sm dark:border-[#1E3350] dark:bg-[#0F1B30]">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 border-b border-[#D9E0E8] pb-4 dark:border-[#1E3350]">
        <div>
          <h2 className="text-lg font-bold text-[#0B1426] dark:text-white">{title}</h2>
          {sub && <p className="text-xs text-muted">{sub}</p>}
        </div>
        {right}
      </div>
      {children}
    </section>
  );
}
