import { useState } from 'react';
import { ShieldCheck, Lock, Key, CheckCircle2 } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { Input, TextArea } from '../components/ui/Input';
import { CodeBlock } from '../components/ui/CodeBlock';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';

export function Security() {
  const [reportSubmitted, setReportSubmitted] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState('');
  const [vulnerabilityForm, setVulnerabilityForm] = useState({
    name: '',
    email: '',
    component: 'Orbital Core',
    severity: 'Medium',
    details: '',
  });

  const securityTxtContent = `# /.well-known/security.txt
Contact: mailto:security@orbital.systems
Expires: 2027-12-31T23:59:59.000Z
Encryption: https://orbital.systems/security/pgp-key.asc
Preferred-Languages: en
Policy: https://orbital.systems/security
Hiring: https://orbital.systems/careers
Canonical: https://orbital.systems/.well-known/security.txt`;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError('');
    setIsSubmitting(true);
    try {
      const res = await fetch('/api/security-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(vulnerabilityForm),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setSubmitError(data.error || 'Could not submit your report.');
        return;
      }
      setReportSubmitted(true);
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
        badge="Trust & Security"
        title="Security engineered from first principles."
        description="Our public security commitment, secure development lifecycle, encryption standards, and responsible disclosure policy."
      />

      {/* Security Philosophy */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 text-left">
        <Card className="p-6 space-y-3">
          <div className="w-10 h-10 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400 flex items-center justify-center">
            <Lock className="w-5 h-5" />
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            Mutual TLS 1.3 by Default
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            All intra-cluster control traffic, node gossip, and edge transit enforce TLS 1.3 with modern AEAD cipher suites. Unauthenticated traffic is dropped at the socket layer.
          </p>
        </Card>

        <Card className="p-6 space-y-3">
          <div className="w-10 h-10 rounded-lg bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400 flex items-center justify-center">
            <Key className="w-5 h-5" />
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            Short-Lived Workload Identities
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            Eliminates static passwords and persistent service tokens on disk. Workloads receive dynamically rotated X.509 certificates with 1-hour time-to-live.
          </p>
        </Card>

        <Card className="p-6 space-y-3">
          <div className="w-10 h-10 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            Tamper-Evident State Ledger
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            Every administrative mutation, topology shift, and routing update is committed to a cryptographically verified, append-only log with SHA-256 Merkle proofs.
          </p>
        </Card>
      </div>

      {/* Secure Development Lifecycle (SDLC) */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-left space-y-6 shadow-sm">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-4">
          <h3 className="text-xl font-bold text-slate-900 dark:text-white">
            Secure Development Lifecycle (SDLC)
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">Defensive engineering practices applied to every pull request</p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/80 space-y-1.5">
            <div className="font-bold text-slate-900 dark:text-white">1. Memory Safety</div>
            <p className="text-slate-600 dark:text-slate-300">
              Core proxy components are written in Rust to guarantee spatial and temporal memory safety without garbage collection pauses.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/80 space-y-1.5">
            <div className="font-bold text-slate-900 dark:text-white">2. Static Analysis & SBOM</div>
            <p className="text-slate-600 dark:text-slate-300">
              Automated fuzzing, static analysis, and cryptographic Software Bill of Materials (SBOM) generation on every release tag.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/80 space-y-1.5">
            <div className="font-bold text-slate-900 dark:text-white">3. Reproducible Builds</div>
            <p className="text-slate-600 dark:text-slate-300">
              Bit-for-bit deterministic binary builds allow independent third-party verification that compiled releases match public source.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 border border-slate-200/80 dark:border-slate-700/80 space-y-1.5">
            <div className="font-bold text-slate-900 dark:text-white">4. Dependency Pinning</div>
            <p className="text-slate-600 dark:text-slate-300">
              Strict cryptographic hash pinning on all build dependencies; no unvetted dynamic libraries injected at runtime.
            </p>
          </div>
        </div>
      </div>

      {/* Encryption Statement & Compliance Discussion */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 text-left">
        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            Cryptographic Encryption Standards
          </h3>
          <div className="space-y-3 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
              <span className="font-semibold text-slate-900 dark:text-white block">In Transit:</span>
              TLS 1.3 enforced with TLS_AES_256_GCM_SHA384 and CHACHA20_POLY1305_SHA256. Older protocols (SSLv3, TLS 1.0, TLS 1.1) are permanently disabled.
            </div>
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700">
              <span className="font-semibold text-slate-900 dark:text-white block">At Rest:</span>
              State journals and LSM snapshots can be encrypted with AES-256-GCM envelope encryption using customer-provided KMS or hardware HSM keys.
            </div>
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-4">
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            Compliance & Architectural Alignment
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            Orbital is engineered to facilitate customer compliance with standards such as SOC 2 Type II, ISO 27001, and HIPAA by providing:
          </p>
          <ul className="space-y-2 text-xs text-slate-600 dark:text-slate-300">
            <li className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 flex-shrink-0" />
              <span>Immutable cryptographic audit trails for all control plane calls</span>
            </li>
            <li className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 flex-shrink-0" />
              <span>Granular tenant namespace isolation with strict CPU/memory quotas</span>
            </li>
            <li className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 flex-shrink-0" />
              <span>Zero telemetry leaks: metrics sanitization filters strip PII at the edge</span>
            </li>
          </ul>
          <p className="text-[11px] text-slate-600 dark:text-slate-400 italic">
            Note: Orbital is software infrastructure. Customers remain responsible for overall environment compliance.
          </p>
        </div>
      </div>

      {/* RFC 9116 security.txt Preview */}
      <div className="space-y-4 text-left max-w-3xl mx-auto">
        <div className="flex items-center justify-between border-b border-slate-200 dark:border-slate-800 pb-3">
          <div>
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">
              Vulnerability Disclosure (RFC 9116)
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">Public security.txt configuration</p>
          </div>
          <Badge variant="neutral" size="sm">security.txt</Badge>
        </div>

        <CodeBlock
          code={securityTxtContent}
          language="text"
          filename="/.well-known/security.txt"
        />
      </div>

      {/* Vulnerability Reporting Form */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 max-w-3xl mx-auto text-left space-y-6 shadow-sm">
        <div>
          <h3 className="text-xl font-bold text-slate-900 dark:text-white">
            Report a Security Finding
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
            We review security disclosures with urgency. We acknowledge all reports within 24 business hours.
          </p>
        </div>

        {reportSubmitted ? (
          <div className="p-6 rounded-xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 text-center space-y-3">
            <CheckCircle2 className="w-8 h-8 text-emerald-700 dark:text-emerald-400 mx-auto" />
            <h4 className="text-base font-bold text-slate-900 dark:text-white">
              Disclosure Report Received
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-300 max-w-md mx-auto">
              Thank you for supporting secure systems. Your report has been logged and routed to security@orbital.systems.
            </p>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setReportSubmitted(false)}
            >
              Submit Another Report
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
                label="Researcher Name / Handle"
                id="sec-name"
                required
                value={vulnerabilityForm.name}
                onChange={(e) => setVulnerabilityForm({ ...vulnerabilityForm, name: e.target.value })}
                placeholder="e.g. Alex Rivera"
              />
              <Input
                label="Contact Email"
                id="sec-email"
                type="email"
                required
                value={vulnerabilityForm.email}
                onChange={(e) => setVulnerabilityForm({ ...vulnerabilityForm, email: e.target.value })}
                placeholder="researcher@example.org"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="flex flex-col gap-1.5 text-left">
                <label htmlFor="sec-component" className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Affected Subsystem
                </label>
                <select
                  id="sec-component"
                  value={vulnerabilityForm.component}
                  onChange={(e) => setVulnerabilityForm({ ...vulnerabilityForm, component: e.target.value })}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-white focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400 focus:outline-none"
                >
                  <option value="Orbital Core">Orbital Core (Raft & Consensus)</option>
                  <option value="Orbital Edge">Orbital Edge (TLS & Ingress)</option>
                  <option value="Orbital Flow">Orbital Flow (Event Engine)</option>
                  <option value="Orbital Insight">Orbital Insight (Telemetry)</option>
                  <option value="CLI & SDK">CLI & Client Libraries</option>
                </select>
              </div>

              <div className="flex flex-col gap-1.5 text-left">
                <label htmlFor="sec-severity" className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Assessed Severity
                </label>
                <select
                  id="sec-severity"
                  value={vulnerabilityForm.severity}
                  onChange={(e) => setVulnerabilityForm({ ...vulnerabilityForm, severity: e.target.value })}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-white focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400 focus:outline-none"
                >
                  <option value="Low">Low (Informational, minor hardening)</option>
                  <option value="Medium">Medium (Restricted scope)</option>
                  <option value="High">High (Potential integrity or denial of service)</option>
                  <option value="Critical">Critical (RCE, bypass of quorum auth)</option>
                </select>
              </div>
            </div>

            <TextArea
              label="Technical Details & Reproduction Steps"
              id="sec-details"
              required
              rows={4}
              value={vulnerabilityForm.details}
              onChange={(e) => setVulnerabilityForm({ ...vulnerabilityForm, details: e.target.value })}
              placeholder="Provide version tested, packet payloads, or reproduction steps..."
              helperText="Do not include live credentials or sensitive keys."
            />

            <Button type="submit" size="md" isLoading={isSubmitting}>
              Submit Responsible Disclosure
            </Button>
          </form>
        )}
      </div>
    </PageContainer>
  );
}
