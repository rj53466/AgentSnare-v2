import { ArrowRight, Check } from 'lucide-react';
import { DataIcon } from '../components/ui/DataIcon';
import { Link } from '../context/RouterContext';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';
import { productsData } from '../data/products';

export function Products() {

  return (
    <PageContainer className="space-y-16">
      <SectionHeading
        level={1}
        badge="Product Architecture"
        title="Intelligent infrastructure primitives."
        description="A cohesive family of distributed software components designed to run independently or together as a unified operational fabric."
      />

      <div className="space-y-12">
        {Object.values(productsData).map((product) => {
          return (
            <Card
              key={product.id}
              id={`product-card-${product.id}`}
              className="p-8 md:p-10 transition-all hover:border-slate-300 dark:hover:border-slate-700"
            >
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
                <div className="lg:col-span-7 space-y-6 text-left">
                  <div className="flex items-center gap-3">
                    <div className="w-12 h-12 rounded-xl bg-slate-100 dark:bg-slate-800 flex items-center justify-center">
                      <DataIcon name={product.icon} className="w-8 h-8" />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
                          {product.name}
                        </h3>
                        <Badge variant="brand" size="sm">{product.status}</Badge>
                      </div>
                      <p className="text-xs font-mono text-slate-600 dark:text-slate-400">
                        {product.tagline}
                      </p>
                    </div>
                  </div>

                  <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    {product.fullDescription}
                  </p>

                  <div className="space-y-2">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                      Core Capabilities
                    </h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                      {product.capabilities.map((cap, i) => (
                        <div key={i} className="flex items-start gap-2 text-slate-700 dark:text-slate-300">
                          <Check className="w-4 h-4 text-emerald-700 dark:text-emerald-400 mt-0.5 flex-shrink-0" />
                          <span>{cap.title}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="pt-2 flex flex-wrap items-center gap-3">
                    <Link to={`/products/${product.id}`}>
                      <Button size="md" rightIcon={<ArrowRight className="w-4 h-4" />}>
                        View {product.name} Deep Dive
                      </Button>
                    </Link>
                    <Link to="/docs">
                      <Button size="md" variant="outline">
                        Read Docs
                      </Button>
                    </Link>
                  </div>
                </div>

                {/* Technical Specifications Panel */}
                <div className="lg:col-span-5 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 p-6 space-y-4">
                  <div className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400 border-b border-slate-200 dark:border-slate-700 pb-2">
                    Technical Specifications
                  </div>

                  <div className="grid grid-cols-2 gap-3">
                    {product.metrics.map((metric, i) => (
                      <div key={i} className="p-3 rounded-lg bg-white dark:bg-slate-900 border border-slate-200/80 dark:border-slate-800">
                        <div className="text-[10px] uppercase font-semibold text-slate-600 dark:text-slate-400">{metric.label}</div>
                        <div className="text-base font-extrabold font-mono text-slate-900 dark:text-white mt-0.5">{metric.value}</div>
                        <div className="text-[10px] text-slate-600 dark:text-slate-400 truncate mt-0.5">{metric.detail}</div>
                      </div>
                    ))}
                  </div>

                  <div className="space-y-2 pt-2 text-xs">
                    {product.specifications.slice(0, 3).map((spec, i) => (
                      <div key={i} className="flex justify-between border-b border-slate-200/60 dark:border-slate-700/60 pb-1.5">
                        <span className="text-slate-600 dark:text-slate-400">{spec.label}</span>
                        <span className="font-mono text-slate-800 dark:text-slate-200 text-right truncate max-w-[180px]">{spec.value}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </Card>
          );
        })}
      </div>
    </PageContainer>
  );
}
