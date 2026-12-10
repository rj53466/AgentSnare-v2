import { useState } from 'react';
import {
  Briefcase,
  MapPin,
  Clock,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Shield,
  Coffee,
} from 'lucide-react';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Badge } from '../components/ui/Badge';
import { Modal } from '../components/ui/Modal';
import { Input, TextArea } from '../components/ui/Input';
import { SectionHeading, PageContainer } from '../components/layout/PageContainer';
import { careerRolesData } from '../data/company';
import { CareerRole } from '../types';

export function Careers() {
  const [selectedDept, setSelectedDept] = useState<string>('All');
  const [activeRoleForApply, setActiveRoleForApply] = useState<CareerRole | null>(null);
  const [appliedSuccess, setAppliedSuccess] = useState(false);

  // Form state
  const [applyForm, setApplyForm] = useState({
    fullName: '',
    email: '',
    githubOrLinkedin: '',
    note: '',
  });

  const departments = ['All', 'Distributed Systems', 'Edge & Network', 'Operations', 'Developer Experience'];

  const filteredRoles =
    selectedDept === 'All'
      ? careerRolesData
      : careerRolesData.filter((r) => r.department === selectedDept);

  const handleApplySubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setAppliedSuccess(true);
  };

  const handleCloseModal = () => {
    setActiveRoleForApply(null);
    setAppliedSuccess(false);
    setApplyForm({ fullName: '', email: '', githubOrLinkedin: '', note: '' });
  };

  return (
    <PageContainer className="space-y-16">
      {/* Hero */}
      <SectionHeading
        level={1}
        badge="Careers at Orbital"
        title="Engineering for systems that cannot fail."
        description="Join a team of systems programmers, protocol researchers, and reliability architects building next-generation deterministic infrastructure."
      />

      {/* Engineering Culture / Benefits */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 text-left">
        <Card className="p-6 space-y-3">
          <div className="w-10 h-10 rounded-lg bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400 flex items-center justify-center">
            <Cpu className="w-5 h-5" />
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            Deep Systems Focus
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            We solve hard problems at the kernel, compiler, and distributed algorithm boundaries. Zero busywork or vanity features.
          </p>
        </Card>

        <Card className="p-6 space-y-3">
          <div className="w-10 h-10 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400 flex items-center justify-center">
            <Clock className="w-5 h-5" />
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            Asynchronous & Distributed
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            We default to long-form technical proposals, clear documentation, and autonomous work schedules across time zones.
          </p>
        </Card>

        <Card className="p-6 space-y-3">
          <div className="w-10 h-10 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400 flex items-center justify-center">
            <Shield className="w-5 h-5" />
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            Competitive Total Rewards
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            Tier-1 compensation, equity participation, comprehensive health coverage, and flexible home office equipment budgets.
          </p>
        </Card>

        <Card className="p-6 space-y-3">
          <div className="w-10 h-10 rounded-lg bg-amber-50 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400 flex items-center justify-center">
            <Coffee className="w-5 h-5" />
          </div>
          <h3 className="text-base font-bold text-slate-900 dark:text-white">
            Sabbaticals & Learning
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            Annual learning stipends for research papers, books, conference talks, and funded open-source contribution time.
          </p>
        </Card>
      </div>

      {/* Transparent 4-Stage Hiring Process */}
      <div className="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-left space-y-6 shadow-sm">
        <div className="border-b border-slate-200 dark:border-slate-800 pb-3">
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">
            Our Transparent Hiring Process
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400">Respecting your time: no generic LeetCode brainteasers</p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 text-xs">
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 space-y-1">
            <div className="font-bold text-blue-600 dark:text-blue-400 font-mono">Stage 1</div>
            <div className="font-bold text-slate-900 dark:text-white">Initial Conversation</div>
            <p className="text-slate-600 dark:text-slate-400 text-[11px]">30-minute chat with an engineering lead on mutual alignment.</p>
          </div>
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 space-y-1">
            <div className="font-bold text-blue-600 dark:text-blue-400 font-mono">Stage 2</div>
            <div className="font-bold text-slate-900 dark:text-white">Practical Code Deep Dive</div>
            <p className="text-slate-600 dark:text-slate-400 text-[11px]">Reviewing real-world asynchronous code or state machine design.</p>
          </div>
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 space-y-1">
            <div className="font-bold text-blue-600 dark:text-blue-400 font-mono">Stage 3</div>
            <div className="font-bold text-slate-900 dark:text-white">Systems Architecture</div>
            <p className="text-slate-600 dark:text-slate-400 text-[11px]">Collaborative session designing a fault-tolerant subsystem.</p>
          </div>
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-800/50 space-y-1">
            <div className="font-bold text-blue-600 dark:text-blue-400 font-mono">Stage 4</div>
            <div className="font-bold text-slate-900 dark:text-white">Offer & Mutual Decision</div>
            <p className="text-slate-600 dark:text-slate-400 text-[11px]">Transparent offer details, team meeting, and compensation review.</p>
          </div>
        </div>
      </div>

      {/* Open Roles Section */}
      <div className="space-y-6 text-left">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div>
            <h3 className="text-2xl font-bold text-slate-900 dark:text-white">
              Open Positions ({filteredRoles.length})
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">All roles welcome remote engineers globally</p>
          </div>

          {/* Department Filter */}
          <div className="flex flex-wrap gap-1.5 p-1 rounded-lg bg-slate-100 dark:bg-slate-800 text-xs">
            {departments.map((dept) => (
              <button
                key={dept}
                onClick={() => setSelectedDept(dept)}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                  selectedDept === dept
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-sm font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900'
                }`}
              >
                {dept}
              </button>
            ))}
          </div>
        </div>

        {/* Roles List */}
        <div className="space-y-4">
          {filteredRoles.map((role) => (
            <Card
              key={role.id}
              className="p-6 transition-all hover:border-slate-300 dark:hover:border-slate-700"
            >
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div className="space-y-1.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h4 className="text-lg font-bold text-slate-900 dark:text-white">
                      {role.title}
                    </h4>
                    <Badge variant="brand" size="sm">{role.department}</Badge>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300 max-w-2xl leading-relaxed">
                    {role.description}
                  </p>
                  <div className="flex items-center gap-4 text-xs text-slate-600 dark:text-slate-400 pt-1">
                    <span className="flex items-center gap-1">
                      <MapPin className="w-3.5 h-3.5" />
                      {role.location}
                    </span>
                    <span className="flex items-center gap-1">
                      <Briefcase className="w-3.5 h-3.5" />
                      {role.type} ({role.experience})
                    </span>
                  </div>
                </div>

                <div className="flex-shrink-0">
                  <Button
                    size="sm"
                    onClick={() => setActiveRoleForApply(role)}
                    rightIcon={<ArrowRight className="w-3.5 h-3.5" />}
                  >
                    Apply for Role
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      </div>

      {/* Interactive Application Modal */}
      <Modal
        isOpen={activeRoleForApply !== null}
        onClose={handleCloseModal}
        title={activeRoleForApply ? `Apply for ${activeRoleForApply.title}` : 'Job Application'}
        description={activeRoleForApply ? `${activeRoleForApply.department} • ${activeRoleForApply.location}` : ''}
      >
        {appliedSuccess ? (
          <div className="py-6 text-center space-y-3">
            <CheckCircle2 className="w-10 h-10 text-emerald-700 dark:text-emerald-400 mx-auto" />
            <h4 className="text-base font-bold text-slate-900 dark:text-white">
              Application Received (Simulation)
            </h4>
            <p className="text-xs text-slate-600 dark:text-slate-400 max-w-sm mx-auto">
              Your profile for {activeRoleForApply?.title} has been logged in this demonstration frontend. In production, our recruiting team contacts applicants within 3 days.
            </p>
            <Button size="sm" onClick={handleCloseModal}>
              Close Window
            </Button>
          </div>
        ) : (
          <form onSubmit={handleApplySubmit} className="space-y-4 text-left">
            <Input
              label="Full Name"
              id="apply-name"
              required
              value={applyForm.fullName}
              onChange={(e) => setApplyForm({ ...applyForm, fullName: e.target.value })}
              placeholder="e.g. Jordan Lee"
            />

            <Input
              label="Email Address"
              id="apply-email"
              type="email"
              required
              value={applyForm.email}
              onChange={(e) => setApplyForm({ ...applyForm, email: e.target.value })}
              placeholder="jordan@example.com"
            />

            <Input
              label="GitHub or Portfolio URL"
              id="apply-github"
              value={applyForm.githubOrLinkedin}
              onChange={(e) => setApplyForm({ ...applyForm, githubOrLinkedin: e.target.value })}
              placeholder="https://github.com/username"
            />

            <TextArea
              label="What distributed systems problems excite you?"
              id="apply-note"
              rows={3}
              value={applyForm.note}
              onChange={(e) => setApplyForm({ ...applyForm, note: e.target.value })}
              placeholder="Briefly tell us about your experience with systems programming, consensus, or edge networking..."
            />

            <div className="pt-2 flex justify-end gap-2">
              <Button variant="ghost" size="sm" type="button" onClick={handleCloseModal}>
                Cancel
              </Button>
              <Button variant="primary" size="sm" type="submit">
                Submit Application
              </Button>
            </div>
          </form>
        )}
      </Modal>
    </PageContainer>
  );
}
