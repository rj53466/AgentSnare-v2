// One plain-language sentence at the top of every page. Verdict first; jargon lives in detail panels.
export default function Headline({ children }: { children: React.ReactNode }) {
  return (
    <p
      role="status"
      className="mb-5 min-h-[84px] sm:min-h-[48px] rounded-xl px-4 py-3 text-sm font-medium text-white shadow-sm"
      style={{ background: 'linear-gradient(90deg,#0B1426 0%,#0E7490 100%)' }}
    >
      {children}
    </p>
  );
}
