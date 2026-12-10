import { useState } from 'react';
import { ArrowRight, CheckCircle2, ChevronDown } from 'lucide-react';
import { DataIcon } from '../components/ui/DataIcon';
import { Link } from '../context/RouterContext';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { CodeBlock } from '../components/ui/CodeBlock';
import { Breadcrumbs } from '../components/common/Breadcrumbs';
import { PageContainer } from '../components/layout/PageContainer';
import { productsData } from '../data/products';

export function ProductDetail({ productId }: { productId: string }) {
  const product = productsData[productId] || productsData.core;
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  return (
    <PageContainer className="space-y-16">
      {/* Breadcrumbs */}
      <Breadcrumbs
        items={[
          { label: 'Products', to: '/products' },
          { label: product.name },
        ]}
      />

      {/* Hero Section */}
      <div className="space-y-6 max-w-4xl text-left">
        <div className="flex items-center gap-3">
          <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
            <DataIcon name={product.icon} className="w-8 h-8" />
          </div>
          <Badge variant="brand" size="md">{product.status} Release</Badge>
          <span className="text-xs font-mono text-slate-600 dark:text-slate-400 uppercase tracking-wider">{product.category}</span>
        </div>

        <h1 className="text-3xl sm:text-4xl lg:text-5xl font-extrabold text-slate-900 dark:text-white tracking-tight">
          {product.name}
        </h1>

        <p className="text-lg text-slate-600 dark:text-slate-300 leading-relaxed">
          {product.fullDescription}
        </p>

        <div className="flex flex-wrap items-center gap-3 pt-2">
          <Link to="/contact">
            <Button size="md" rightIcon={<ArrowRight className="w-4 h-4" />}>
              Request Architecture Briefing
            </Button>
          </Link>
          <Link to="/docs">
            <Button size="md" variant="outline">
              Read API Documentation
            </Button>
          </Link>
        </div>
      </div>

      {/* Key Metric Facts Strip */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {product.metrics.map((metric, i) => (
          <div
            key={i}
            className="p-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-sm"
          >
            <div className="text-xs text-slate-600 dark:text-slate-400 font-medium">{metric.label}</div>
            <div className="text-2xl sm:text-3xl font-extrabold font-mono text-slate-900 dark:text-white mt-1">
              {metric.value}
            </div>
            <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-1">{metric.detail}</div>
          </div>
        ))}
      </div>

      {/* Capability Grid */}
      <div className="space-y-8 text-left">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
            Architectural Capabilities
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Engineered from first principles with zero runtime compromises.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {product.capabilities.map((cap, i) => (
            <Card key={i} className="p-6 space-y-3">
              <div className="w-9 h-9 rounded-lg bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400 flex items-center justify-center">
                <CheckCircle2 className="w-5 h-5" />
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                {cap.title}
              </h3>
              <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                {cap.description}
              </p>
            </Card>
          ))}
        </div>
      </div>

      {/* Architecture Topology & Spec Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 text-left">
        {/* Architecture Points */}
        <div className="lg:col-span-7 rounded-2xl bg-slate-900 text-white p-8 border border-slate-800 space-y-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <span className="text-xs font-mono font-semibold text-blue-400 uppercase tracking-wider">
              Topology & Execution Model
            </span>
            <span className="text-xs text-slate-400 font-mono">v2.8 Target</span>
          </div>

          <div className="space-y-4">
            {product.architecturePoints.map((point, i) => (
              <div key={i} className="flex items-start gap-3 text-xs sm:text-sm text-slate-300">
                <span className="w-5 h-5 rounded-full bg-blue-500/20 text-blue-400 font-mono text-xs flex items-center justify-center flex-shrink-0 mt-0.5">
                  {i + 1}
                </span>
                <span className="leading-relaxed">{point}</span>
              </div>
            ))}
          </div>

          <div className="p-4 rounded-xl bg-slate-800/80 border border-slate-700/80 text-xs font-mono text-slate-300 space-y-1">
            <div className="text-emerald-400 font-semibold">// Continuous Verification Loop</div>
            <div>assert(QuorumVotes &gt;= (TotalVoters/2) + 1);</div>
            <div>commit_offset_monotonically_increasing();</div>
            <div>fsync_wal_synchronous();</div>
          </div>
        </div>

        {/* Technical Specification Matrix */}
        <div className="lg:col-span-5 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
          <h3 className="text-sm font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800 pb-3">
            Hardware & Protocol Specifications
          </h3>

          <div className="space-y-3">
            {product.specifications.map((spec, i) => (
              <div key={i} className="flex flex-col border-b border-slate-100 dark:border-slate-800 pb-2">
                <span className="text-[11px] text-slate-600 dark:text-slate-400 uppercase">{spec.label}</span>
                <span className="text-xs font-mono font-semibold text-slate-800 dark:text-slate-200 mt-0.5">
                  {spec.value}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Code Integration Example */}
      <div className="space-y-4 text-left max-w-4xl mx-auto">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-3 flex items-center justify-between">
          <div>
            <h2 className="text-xl font-bold text-slate-900 dark:text-white">
              Integration Snippet
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">Syntactically valid code sample ready for testing</p>
          </div>
          <Badge variant="neutral" size="sm">{product.codeExample.language.toUpperCase()}</Badge>
        </div>

        <CodeBlock
          code={product.codeExample.code}
          language={product.codeExample.language}
          filename={`${product.id}-integration.${product.codeExample.language === 'go' ? 'go' : product.codeExample.language === 'typescript' ? 'ts' : product.codeExample.language === 'python' ? 'py' : 'yaml'}`}
        />
      </div>

      {/* Frequently Asked Questions */}
      <div className="space-y-6 text-left max-w-3xl mx-auto">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
            Frequently Asked Technical Questions
          </h2>
        </div>

        <div className="space-y-3">
          {product.faq.map((item, index) => {
            const isOpen = openFaq === index;
            return (
              <div
                key={index}
                className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-white dark:bg-slate-900"
              >
                <button
                  type="button"
                  onClick={() => setOpenFaq(isOpen ? null : index)}
                  className="w-full p-4 text-left flex items-center justify-between font-semibold text-sm text-slate-900 dark:text-white cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <span>{item.question}</span>
                  <ChevronDown
                    className={`w-4 h-4 text-slate-600 dark:text-slate-400 transition-transform ${
                      isOpen ? 'rotate-180 text-slate-900 dark:text-white' : ''
                    }`}
                  />
                </button>
                {isOpen && (
                  <div className="px-4 pb-4 pt-1 text-xs sm:text-sm text-slate-600 dark:text-slate-300 border-t border-slate-100 dark:border-slate-800 leading-relaxed">
                    {item.answer}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Bottom CTA */}
      <div className="rounded-2xl bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-8 text-center space-y-4">
        <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
          Deploy {product.name} on your infrastructure.
        </h3>
        <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400 max-w-md mx-auto">
          Standalone binary artifact with zero external dependencies. Download and run on Linux or macOS.
        </p>
        <div className="flex items-center justify-center gap-3 pt-2">
          <Link to="/contact">
            <Button size="md">Contact Engineering</Button>
          </Link>
          <Link to="/docs">
            <Button size="md" variant="outline">Browse Quickstart</Button>
          </Link>
        </div>
      </div>
    </PageContainer>
  );
}
