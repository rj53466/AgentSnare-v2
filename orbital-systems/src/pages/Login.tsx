import { useState } from 'react';
import { Check, Lock, ShieldCheck } from 'lucide-react';
import { Link, useRouter } from '../context/RouterContext';
import { Button } from '../components/ui/Button';
import { Card } from '../components/ui/Card';
import { Input } from '../components/ui/Input';
import { Badge } from '../components/ui/Badge';

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function Login() {
  const { navigate } = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [remember, setRemember] = useState(true);
  const [errors, setErrors] = useState<{ email?: string; password?: string }>({});
  const [formError, setFormError] = useState('');
  const [isSigningIn, setIsSigningIn] = useState(false);
  const [signedIn, setSignedIn] = useState(false);

  const signIn = async (loginEmail: string, loginPassword: string) => {
    setFormError('');
    setIsSigningIn(true);
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: loginEmail, password: loginPassword }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        setFormError(data.error || 'Sign in failed.');
        return;
      }
      setEmail(loginEmail);
      setSignedIn(true);
    } catch {
      setFormError('Could not reach the authentication service.');
    } finally {
      setIsSigningIn(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();

    const nextErrors: { email?: string; password?: string } = {};
    if (!emailPattern.test(email)) {
      nextErrors.email = 'Enter a valid work email address.';
    }
    if (password.length < 8) {
      nextErrors.password = 'Password must be at least 8 characters.';
    }
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    signIn(email, password);
  };

  return (
    <div className="max-w-md mx-auto px-4 py-16 sm:py-24 space-y-6 text-left">
      <div className="text-center space-y-3">
        <div className="w-11 h-11 rounded-xl bg-slate-900 dark:bg-white text-white dark:text-slate-900 flex items-center justify-center mx-auto">
          <Lock className="w-5 h-5" />
        </div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Sign in to Orbital Console
        </h1>
        <p className="text-xs text-slate-600 dark:text-slate-400">
          Sign in with your Orbital Systems work account.
        </p>
      </div>

      <Card className="p-6 sm:p-8 space-y-6">
        {signedIn ? (
          <div className="space-y-5 text-center">
            <Check className="w-11 h-11 text-emerald-700 dark:text-emerald-400 mx-auto" />
            <div className="space-y-2">
              <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                Session Established (Demonstration)
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Signed in as <span className="font-mono text-slate-700 dark:text-slate-300">{email}</span>
                {remember ? ' with a persistent session.' : ' for this browser session only.'} In a
                production deployment this step would mint a short-lived mTLS-bound token.
              </p>
            </div>
            <div className="flex flex-col sm:flex-row gap-2 justify-center">
              <Button size="sm" onClick={() => navigate('/admin')}>
                Open Admin Console
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setSignedIn(false);
                  setPassword('');
                }}
              >
                Sign Out
              </Button>
            </div>
          </div>
        ) : (
          <>
            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              {formError && (
                <div className="text-xs font-semibold text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900 rounded-lg px-3 py-2">
                  {formError}
                </div>
              )}
              <Input
                label="Work Email"
                type="email"
                name="email"
                autoComplete="username"
                required
                placeholder="you@company.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                error={errors.email}
              />

              <div className="space-y-1.5">
                <Input
                  label="Password"
                  type="password"
                  name="password"
                  autoComplete="current-password"
                  required
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  error={errors.password}
                  helperText="Minimum 8 characters."
                />
                <div className="flex items-center justify-between pt-1">
                  <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={remember}
                      onChange={(e) => setRemember(e.target.checked)}
                      className="w-3.5 h-3.5 rounded border-slate-300 dark:border-slate-700 accent-slate-900 dark:accent-white cursor-pointer"
                    />
                    <span>Remember this device</span>
                  </label>
                  <Link
                    to="/contact"
                    className="text-xs font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                  >
                    Forgot password?
                  </Link>
                </div>
              </div>

              <Button type="submit" className="w-full" isLoading={isSigningIn}>
                {isSigningIn ? 'Verifying' : 'Sign In'}
              </Button>
            </form>
          </>
        )}
      </Card>

      <div className="flex items-center justify-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
        <ShieldCheck className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
        <span>TLS 1.3 enforced for all sessions</span>
        <Badge variant="neutral" size="sm">Demo</Badge>
      </div>

      <p className="text-center text-xs text-slate-600 dark:text-slate-400">
        No account?{' '}
        <Link to="/contact" className="font-semibold text-blue-600 dark:text-blue-400 hover:underline">
          Talk to our team
        </Link>
      </p>
    </div>
  );
}
