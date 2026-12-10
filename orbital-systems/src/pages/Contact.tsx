import { useState } from 'react';
import { Mail, Headphones, Handshake, CheckCircle2, Clock } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Tabs } from '../components/ui/Tabs';

import { Input, TextArea } from '../components/ui/Input';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';

export function Contact() {
  const [activeTab, setActiveTab] = useState<'sales' | 'support' | 'partnerships'>('sales');
  const [submitted, setSubmitted] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState('');

  // Form states
  const [formState, setFormState] = useState({
    name: '',
    workEmail: '',
    company: '',
    clusterScale: '1-10 nodes',
    topic: 'Architecture Briefing',
    message: '',
  });

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError('');
    setIsSubmitting(true);
    try {
      const res = await fetch('/api/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...formState, topic: activeTab }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setSubmitError(data.error || 'Could not submit your request.');
        return;
      }
      setSubmitted(true);
    } catch {
      setSubmitError('Could not reach the server.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <PageContainer className="space-y-16">
      <SectionHeading
        level={1}
        badge="Connect with Orbital"
        title="Speak with our platform engineering team."
        description="Whether you are evaluating sub-millisecond dispatch or modernizing multi-region edge ingress, our team is ready to discuss architecture."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 text-left items-start">
        {/* Contact Form Column */}
        <div className="lg:col-span-8 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 shadow-sm">
          {/* Segmented Selector */}
          <Tabs
            className="mb-8"
            activeTab={activeTab}
            onChange={(id) => {
              setActiveTab(id as typeof activeTab);
              setSubmitted(false);
            }}
            tabs={[
              { id: 'sales', label: 'Enterprise Sales' },
              { id: 'support', label: 'Technical Support' },
              { id: 'partnerships', label: 'Ecosystem & Alliances' },
            ]}
          />

          {submitted ? (
            <div className="py-12 text-center space-y-4">
              <CheckCircle2 className="w-12 h-12 text-emerald-700 dark:text-emerald-400 mx-auto" />
              <h3 className="text-xl font-bold text-slate-900 dark:text-white">
                Inquiry Received
              </h3>
              <p className="text-sm text-slate-600 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                Thank you, {formState.name || 'there'}. Your {activeTab} inquiry has been logged. Our systems team responds within 4 business hours.
              </p>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setSubmitted(false);
                  setFormState({
                    name: '',
                    workEmail: '',
                    company: '',
                    clusterScale: '1-10 nodes',
                    topic: 'Architecture Briefing',
                    message: '',
                  });
                }}
              >
                Send Another Note
              </Button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              {submitError && (
                <div className="text-xs font-semibold text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg px-3 py-2">
                  {submitError}
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Input
                  label="Full Name"
                  id="contact-name"
                  required
                  value={formState.name}
                  onChange={(e) => setFormState({ ...formState, name: e.target.value })}
                  placeholder="e.g. Morgan Bailey"
                />

                <Input
                  label="Work Email"
                  id="contact-email"
                  type="email"
                  required
                  value={formState.workEmail}
                  onChange={(e) => setFormState({ ...formState, workEmail: e.target.value })}
                  placeholder="morgan@company.com"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Input
                  label="Company / Organization"
                  id="contact-org"
                  required
                  value={formState.company}
                  onChange={(e) => setFormState({ ...formState, company: e.target.value })}
                  placeholder="e.g. Acme Corp"
                />

                <div className="flex flex-col gap-1.5 text-left">
                  <label htmlFor="contact-scale" className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    Target Topology Scale
                  </label>
                  <select
                    id="contact-scale"
                    value={formState.clusterScale}
                    onChange={(e) => setFormState({ ...formState, clusterScale: e.target.value })}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-white focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400 focus:outline-none"
                  >
                    <option value="1-10 nodes">1 - 10 nodes (Evaluation)</option>
                    <option value="10-50 nodes">10 - 50 nodes (Production)</option>
                    <option value="50-250 nodes">50 - 250 nodes (Multi-Region)</option>
                    <option value="250+ nodes">250+ nodes (Global Enterprise Mesh)</option>
                  </select>
                </div>
              </div>

              <TextArea
                label="Message or Architecture Requirements"
                id="contact-message"
                required
                rows={4}
                value={formState.message}
                onChange={(e) => setFormState({ ...formState, message: e.target.value })}
                placeholder="Describe your current throughput needs, target latency boundaries, or multi-cloud topologies..."
              />

              <div className="pt-2">
                <Button type="submit" size="md" isLoading={isSubmitting}>
                  {activeTab === 'sales'
                    ? 'Submit Sales Request'
                    : activeTab === 'support'
                    ? 'Submit Support Ticket'
                    : 'Submit Alliance Proposal'}
                </Button>
              </div>
            </form>
          )}
        </div>

        {/* Corporate Details & Response Boundaries */}
        <div className="lg:col-span-4 space-y-6">
          <Card className="p-6 space-y-4">
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              Direct Inquiries
            </h3>
            <div className="space-y-3 text-xs text-slate-600 dark:text-slate-300">
              <div className="flex items-start gap-2.5">
                <Mail className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5" />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-white">Architecture & Sales:</div>
                  <div className="font-mono text-slate-600 dark:text-slate-400">solutions@orbital.systems</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <Headphones className="w-4 h-4 text-emerald-700 dark:text-emerald-400 mt-0.5" />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-white">Customer Operations:</div>
                  <div className="font-mono text-slate-600 dark:text-slate-400">support@orbital.systems</div>
                </div>
              </div>

              <div className="flex items-start gap-2.5">
                <Handshake className="w-4 h-4 text-amber-500 mt-0.5" />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-white">Security Disclosures:</div>
                  <div className="font-mono text-slate-600 dark:text-slate-400">security@orbital.systems</div>
                </div>
              </div>
            </div>
          </Card>

          <Card className="p-6 space-y-3">
            <h3 className="text-base font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <Clock className="w-4 h-4 text-blue-600 dark:text-blue-400" />
              SLA Commitments
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Enterprise subscribers receive 24/7/365 pager response with a guaranteed 15-minute escalation window for critical quorum disruptions.
            </p>
            <div className="text-[11px] text-slate-600 dark:text-slate-400 border-t border-slate-100 dark:border-slate-800 pt-2 font-mono">
              Regular inquiries answered &lt; 4 business hours.
            </div>
          </Card>
        </div>
      </div>
    </PageContainer>
  );
}
