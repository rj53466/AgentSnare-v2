import {
  Building2,
  Cpu,
  GitFork,
  HeartHandshake,
  LineChart,
  Lock,
  Network,
  Radio,
  ShieldCheck,
  Terminal,
} from 'lucide-react';

// Every icon a data file can name, with its fixed brand tone.
const icons = {
  Cpu: [Cpu, 'text-blue-600 dark:text-blue-400'],
  GitFork: [GitFork, 'text-indigo-600 dark:text-indigo-400'],
  Radio: [Radio, 'text-emerald-700 dark:text-emerald-400'],
  LineChart: [LineChart, 'text-amber-600 dark:text-amber-400'],
  Building2: [Building2, 'text-blue-600 dark:text-blue-400'],
  Terminal: [Terminal, 'text-indigo-600 dark:text-indigo-400'],
  Network: [Network, 'text-emerald-700 dark:text-emerald-400'],
  ShieldCheck: [ShieldCheck, 'text-emerald-700 dark:text-emerald-400'],
  Lock: [Lock, 'text-indigo-600 dark:text-indigo-400'],
  HeartHandshake: [HeartHandshake, 'text-amber-600 dark:text-amber-400'],
} as const;

export function DataIcon({ name, className = 'w-6 h-6' }: { name: string; className?: string }) {
  const [Icon, tone] = icons[name as keyof typeof icons] ?? icons.Cpu;
  return <Icon className={`${className} ${tone}`} />;
}
