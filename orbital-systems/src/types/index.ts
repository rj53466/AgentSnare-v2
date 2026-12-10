export interface ProductInfo {
  id: string;
  name: string;
  tagline: string;
  shortDescription: string;
  fullDescription: string;
  category: string;
  status: 'GA' | 'Beta' | 'Preview';
  icon: string;
  metrics: { label: string; value: string; detail: string }[];
  capabilities: {
    title: string;
    description: string;
    icon: string;
  }[];
  specifications: {
    label: string;
    value: string;
  }[];
  architecturePoints: string[];
  codeExample: {
    language: string;
    code: string;
  };
  faq: {
    question: string;
    answer: string;
  }[];
}

export interface SolutionItem {
  id: string;
  title: string;
  badge: string;
  summary: string;
  problem: string;
  approach: string;
  outcome: string;
  icon: string;
  keyMetrics: { label: string; value: string }[];
  features: string[];
  sampleArchitecture: string;
}

export interface DocArticle {
  id: string;
  category: string;
  title: string;
  summary: string;
  readTime: string;
  lastUpdated: string;
  content: string;
  codeSnippets?: {
    title: string;
    language: string;
    code: string;
  }[];
}

export interface ApiEndpoint {
  id: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  summary: string;
  description: string;
  tag: string;
  parameters: {
    name: string;
    type: string;
    in: 'query' | 'path' | 'header' | 'body';
    required: boolean;
    description: string;
  }[];
  requestBodyExample?: string;
  response200Example: string;
  responseErrorExample: string;
}

export interface ChangelogRelease {
  version: string;
  date: string;
  badge: 'Major' | 'Minor' | 'Patch' | 'Security';
  summary: string;
  highlights: string[];
  breakingChanges?: string[];
  fixes: string[];
}

export interface StatusComponent {
  name: string;
  group: 'Core Infrastructure' | 'Edge & Network' | 'Control Plane';
  status: 'operational' | 'degraded' | 'outage';
  uptime90d: number;
  latencyMs: number;
}

export interface IncidentRecord {
  id: string;
  date: string;
  title: string;
  status: 'Resolved' | 'Completed' | 'Monitoring';
  impact: 'None' | 'Minor' | 'Maintenance';
  summary: string;
  updates: { time: string; text: string }[];
}

export interface PricingPlan {
  id: string;
  name: string;
  badge?: string;
  tagline: string;
  monthlyPrice: number | null;
  annualPrice: number | null;
  ctaText: string;
  popular?: boolean;
  features: string[];
  quotas: {
    clusters: string;
    throughput: string;
    retention: string;
    support: string;
  };
}

export interface CareerRole {
  id: string;
  title: string;
  department: 'Distributed Systems' | 'Platform Runtime' | 'Edge & Network' | 'Developer Experience' | 'Operations';
  location: string;
  type: string;
  experience: string;
  description: string;
  responsibilities: string[];
  requirements: string[];
}
