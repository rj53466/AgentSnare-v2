import React from 'react';

export interface CardProps extends React.HTMLAttributes<HTMLDivElement> {
  children: React.ReactNode;
}

export function Card({ children, className = '', id, ...props }: CardProps) {
  return (
    <div
      id={id}
      className={`rounded-xl border transition-all duration-200 text-slate-900 dark:text-slate-100 bg-white border-slate-200/90 shadow-[0_1px_3px_rgba(0,0,0,0.05)] dark:bg-slate-900/90 dark:border-slate-800 ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}
