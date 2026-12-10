import React from 'react';

export interface TabItem {
  id: string;
  label: string;
  icon?: React.ReactNode;
  badge?: string;
}

export interface TabsProps {
  tabs: TabItem[];
  activeTab: string;
  onChange: (tabId: string) => void;
  className?: string;
  // segmented: inset pill group. bar: row over a bottom rule. sidebar: vertical nav.
  variant?: 'segmented' | 'bar' | 'sidebar';
}

const wrapper = {
  segmented:
    'flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80 max-w-full overflow-x-auto',
  bar: 'flex items-center gap-2 border-b border-slate-200 dark:border-slate-800 pb-2 overflow-x-auto',
  sidebar: 'flex flex-col gap-1 w-full',
};

const tabBase =
  'flex items-center gap-2 font-semibold transition-all cursor-pointer whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-500';

const tabStyles = {
  segmented: {
    base: 'px-3 py-1.5 rounded-md text-xs',
    active: 'bg-white text-slate-900 shadow-sm dark:bg-slate-900 dark:text-slate-100',
    idle: 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200',
  },
  bar: {
    base: 'px-4 py-2.5 rounded-lg text-xs uppercase tracking-wider',
    active: 'bg-slate-900 dark:bg-white text-white dark:text-slate-900 shadow-xs',
    idle:
      'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800/60',
  },
  sidebar: {
    base: 'w-full justify-start px-3 py-2 rounded-lg text-xs',
    active: 'bg-slate-900 dark:bg-white text-white dark:text-slate-900',
    idle:
      'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800/60',
  },
};

export function Tabs({
  tabs,
  activeTab,
  onChange,
  className = '',
  variant = 'segmented',
}: TabsProps) {
  const style = tabStyles[variant];

  return (
    <div role="tablist" className={`${wrapper[variant]} ${className}`}>
      {tabs.map((tab) => {
        const isActive = tab.id === activeTab;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(tab.id)}
            className={`${tabBase} ${style.base} ${isActive ? style.active : style.idle}`}
          >
            {tab.icon}
            <span>{tab.label}</span>
            {tab.badge && (
              <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-slate-200 dark:bg-slate-700 text-slate-700 dark:text-slate-300">
                {tab.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
