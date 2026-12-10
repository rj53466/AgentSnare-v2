import { Fragment, useState } from 'react';
import { Check, ChevronDown, Calculator } from 'lucide-react';
import { Link } from '../context/RouterContext';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';
import { pricingPlansData, featureComparisonMatrix, pricingFaq } from '../data/pricing';

export function Pricing() {
  const [billingCycle, setBillingCycle] = useState<'annual' | 'monthly'>('annual');
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  // Cluster Estimator state
  const [estNodes, setEstNodes] = useState<number>(3);
  const [estRegions, setEstRegions] = useState<number>(1);

  const recommendedPlan =
    estNodes > 25 || estRegions > 3 ? 'Enterprise' : estNodes > 3 || estRegions > 1 ? 'Growth' : 'Developer';

  return (
    <PageContainer className="space-y-16">
      {/* Fictional Demonstration Notice */}
      <div className="p-3.5 rounded-xl bg-blue-50 dark:bg-blue-950/40 border border-blue-200 dark:border-blue-900 text-xs text-blue-800 dark:text-blue-300 text-center select-none">
        <span className="font-semibold">Demonstration Notice:</span> Orbital Systems is a fictional enterprise platform. All pricing tiers, SLAs, and capacity quotas are simulated specifications. No commercial transactions are processed.
      </div>

      <SectionHeading
        level={1}
        badge="Plans & Sizing"
        title="Predictable infrastructure sizing."
        description="Transparent software tiers designed for single-node evaluation through global multi-region deployments."
      />

      {/* Billing Cycle Toggle */}
      <div className="flex items-center justify-center gap-3 select-none">
        <span
          className={`text-xs font-semibold cursor-pointer ${
            billingCycle === 'monthly' ? 'text-slate-900 dark:text-white' : 'text-slate-600 dark:text-slate-400'
          }`}
          onClick={() => setBillingCycle('monthly')}
        >
          Monthly Billing
        </span>
        <button
          type="button"
          role="switch"
          aria-checked={billingCycle === 'annual'}
          onClick={() => setBillingCycle(billingCycle === 'annual' ? 'monthly' : 'annual')}
          className="relative inline-flex h-6 w-11 items-center rounded-full bg-slate-200 dark:bg-slate-700 transition-colors cursor-pointer"
        >
          <span
            className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
              billingCycle === 'annual' ? 'translate-x-6 bg-blue-600' : 'translate-x-1'
            }`}
          />
        </button>
        <span
          className={`text-xs font-semibold cursor-pointer flex items-center gap-1.5 ${
            billingCycle === 'annual' ? 'text-slate-900 dark:text-white' : 'text-slate-600 dark:text-slate-400'
          }`}
          onClick={() => setBillingCycle('annual')}
        >
          <span>Annual Pre-commit</span>
          <Badge variant="success" size="sm">Save 20%</Badge>
        </span>
      </div>

      {/* Pricing Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-8 items-stretch">
        {pricingPlansData.map((plan) => {
          const price = billingCycle === 'annual' ? plan.annualPrice : plan.monthlyPrice;
          return (
            <Card
              key={plan.id}
              id={`plan-${plan.id}`}
              className={`p-8 flex flex-col justify-between text-left relative ${
                plan.popular
                  ? 'border-blue-500 dark:border-blue-500 ring-2 ring-blue-500/20 shadow-xl'
                  : ''
              }`}
            >
              {plan.badge && (
                <div className="absolute -top-3 left-1/2 -translate-x-1/2">
                  <Badge variant="brand" size="sm">{plan.badge}</Badge>
                </div>
              )}

              <div className="space-y-6">
                <div>
                  <h3 className="text-xl font-bold text-slate-900 dark:text-white">
                    {plan.name}
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                    {plan.tagline}
                  </p>
                </div>

                <div className="border-y border-slate-100 dark:border-slate-800 py-4">
                  {price === null ? (
                    <div className="text-3xl font-extrabold text-slate-900 dark:text-white">
                      Custom
                    </div>
                  ) : price === 0 ? (
                    <div className="text-3xl font-extrabold text-slate-900 dark:text-white">
                      $0 <span className="text-xs font-normal text-slate-600 dark:text-slate-400">/ forever</span>
                    </div>
                  ) : (
                    <div className="text-3xl font-extrabold text-slate-900 dark:text-white">
                      ${price}
                      <span className="text-xs font-normal text-slate-600 dark:text-slate-400"> / node / mo</span>
                    </div>
                  )}
                  <div className="text-[11px] text-slate-600 dark:text-slate-400 mt-1">
                    Quotas: {plan.quotas.clusters}
                  </div>
                </div>

                <div className="space-y-3 text-xs">
                  <span className="font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 text-[10px]">
                    Included Capabilities
                  </span>
                  <ul className="space-y-2 text-slate-600 dark:text-slate-300">
                    {plan.features.map((feat, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <Check className="w-4 h-4 text-emerald-700 dark:text-emerald-400 mt-0.5 flex-shrink-0" />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="pt-8">
                <Link to={plan.id === 'developer' ? '/docs' : '/contact'} className="w-full">
                  <Button
                    variant={plan.popular ? 'primary' : 'outline'}
                    size="md"
                    className="w-full"
                  >
                    {plan.ctaText}
                  </Button>
                </Link>
              </div>
            </Card>
          );
        })}
      </div>

      {/* Interactive Cluster Estimator Widget */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-left space-y-6 shadow-sm">
        <div className="flex items-center gap-2 border-b border-slate-200 dark:border-slate-800 pb-4">
          <Calculator className="w-5 h-5 text-blue-600 dark:text-blue-400" />
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            Interactive Topology Size Estimator
          </h3>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
          <div className="space-y-6">
            <div>
              <div className="flex justify-between text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                <span>Active Cluster Nodes</span>
                <span className="font-mono text-blue-600 dark:text-blue-400 font-bold text-sm">{estNodes} Nodes</span>
              </div>
              <input
                type="range"
                aria-label="Active cluster nodes"
                min="1"
                max="50"
                value={estNodes}
                onChange={(e) => setEstNodes(Number(e.target.value))}
                className="w-full h-2 bg-slate-200 dark:bg-slate-700 rounded-lg appearance-none cursor-pointer"
              />
              <div className="flex justify-between text-[10px] text-slate-600 dark:text-slate-400 mt-1">
                <span>1 node (Dev)</span>
                <span>25 nodes (Growth)</span>
                <span>50+ nodes (Enterprise)</span>
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                <span>Geographic Quorum Regions</span>
                <span className="font-mono text-blue-600 dark:text-blue-400 font-bold text-sm">{estRegions} Region{estRegions > 1 ? 's' : ''}</span>
              </div>
              <input
                type="range"
                aria-label="Geographic quorum regions"
                min="1"
                max="5"
                value={estRegions}
                onChange={(e) => setEstRegions(Number(e.target.value))}
                className="w-full h-2 bg-slate-200 dark:bg-slate-700 rounded-lg appearance-none cursor-pointer"
              />
              <div className="flex justify-between text-[10px] text-slate-600 dark:text-slate-400 mt-1">
                <span>1 (Single DC)</span>
                <span>3 (Geo Quorum)</span>
                <span>5 (Global Ring)</span>
              </div>
            </div>
          </div>

          <div className="p-6 rounded-xl bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 flex flex-col justify-between space-y-4">
            <div>
              <div className="text-[11px] uppercase font-semibold text-slate-600 dark:text-slate-400">Recommended Plan</div>
              <div className="text-2xl font-extrabold text-slate-900 dark:text-white mt-1">
                Orbital {recommendedPlan}
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                Based on {estNodes} nodes across {estRegions} region(s), {recommendedPlan} provides the required quorum replication and support boundary.
              </p>
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-slate-700 flex items-center justify-between">
              <span className="text-xs text-slate-600 dark:text-slate-400">Quorum Latency Target: &lt; 1.2ms</span>
              <Link to="/contact">
                <Button size="sm">Request Architecture Review</Button>
              </Link>
            </div>
          </div>
        </div>
      </div>

      {/* Feature Comparison Matrix */}
      <div className="space-y-6 text-left">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
            Feature & Protocol Comparison Matrix
          </h3>
          <p className="text-sm text-slate-600 dark:text-slate-400">Detailed capability breakdown across tiers</p>
        </div>

        <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-700 dark:text-slate-300 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="p-4 font-semibold w-2/5">Platform Feature</th>
                <th className="p-4 font-semibold text-center w-1/5">Developer</th>
                <th className="p-4 font-semibold text-center w-1/5 text-blue-600 dark:text-blue-400">Growth</th>
                <th className="p-4 font-semibold text-center w-1/5">Enterprise</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {featureComparisonMatrix.map((cat, catIdx) => (
                <Fragment key={catIdx}>
                  <tr className="bg-slate-100/60 dark:bg-slate-800/40">
                    <td colSpan={4} className="px-4 py-2 font-bold uppercase tracking-wider text-[10px] text-slate-600 dark:text-slate-400">
                      {cat.category}
                    </td>
                  </tr>
                  {cat.items.map((item, itemIdx) => (
                    <tr key={itemIdx} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                      <td className="p-4 text-slate-900 dark:text-white font-medium">
                        {item.name}
                      </td>
                      <td className="p-4 text-center font-mono text-slate-600 dark:text-slate-400">
                        {item.dev}
                      </td>
                      <td className="p-4 text-center font-mono font-semibold text-blue-600 dark:text-blue-400">
                        {item.growth}
                      </td>
                      <td className="p-4 text-center font-mono text-slate-800 dark:text-slate-200">
                        {item.ent}
                      </td>
                    </tr>
                  ))}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Pricing FAQ */}
      <div className="space-y-6 text-left max-w-3xl mx-auto">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
            Pricing & Sizing FAQ
          </h3>
        </div>

        <div className="space-y-3">
          {pricingFaq.map((faq, i) => {
            const isOpen = openFaq === i;
            return (
              <div
                key={i}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden"
              >
                <button
                  type="button"
                  onClick={() => setOpenFaq(isOpen ? null : i)}
                  className="w-full p-4 text-left flex items-center justify-between font-semibold text-sm text-slate-900 dark:text-white cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50"
                >
                  <span>{faq.question}</span>
                  <ChevronDown
                    className={`w-4 h-4 text-slate-600 dark:text-slate-400 transition-transform ${
                      isOpen ? 'rotate-180 text-slate-900 dark:text-white' : ''
                    }`}
                  />
                </button>
                {isOpen && (
                  <div className="px-4 pb-4 pt-1 text-xs text-slate-600 dark:text-slate-300 border-t border-slate-100 dark:border-slate-800 leading-relaxed">
                    {faq.answer}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </PageContainer>
  );
}
