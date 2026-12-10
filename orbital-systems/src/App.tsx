import { lazy, Suspense, useEffect, type ComponentType } from 'react';
import { Link, RouterProvider, useRouter } from './context/RouterContext';
import { AnnouncementBar } from './components/layout/AnnouncementBar';
import { Header } from './components/layout/Header';
import { Footer } from './components/layout/Footer';
import { Button } from './components/ui/Button';

import { Home } from './pages/Home';
import { Products } from './pages/Products';
import { ProductDetail } from './pages/ProductDetail';
import { Solutions } from './pages/Solutions';
import { Platform } from './pages/Platform';
import { Pricing } from './pages/Pricing';
import { Docs } from './pages/Docs';
import { ApiReference } from './pages/ApiReference';
import { Developers } from './pages/Developers';
import { Security } from './pages/Security';
import { Changelog } from './pages/Changelog';
import { Status } from './pages/Status';
import { About } from './pages/About';
import { Careers } from './pages/Careers';
import { Contact } from './pages/Contact';
import { Login } from './pages/Login';

// Admin pulls in the charting library, so it loads on demand instead of up front.
const Admin = lazy(() => import('./pages/Admin').then((m) => ({ default: m.Admin })));
import { productsData } from './data/products';

const routes: Record<string, ComponentType> = {
  '': Home,
  '/': Home,
  '/products': Products,
  '/solutions': Solutions,
  '/platform': Platform,
  '/pricing': Pricing,
  '/developers': Developers,
  '/dev': Developers,
  '/api-reference': ApiReference,
  '/security': Security,
  '/changelog': Changelog,
  '/status': Status,
  '/about': About,
  '/careers': Careers,
  '/contact': Contact,
  '/login': Login,
  '/admin': Admin,
};

function NotFound({ path }: { path: string }) {
  return (
    <div className="py-24 max-w-lg mx-auto text-center space-y-4 px-4">
      <div className="font-mono text-4xl font-extrabold text-blue-600 dark:text-blue-400">
        404
      </div>
      <h1 className="text-2xl font-bold text-slate-900 dark:text-white">
        Subsystem Route Not Found
      </h1>
      <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
        The requested URL path <code className="font-mono text-slate-700 dark:text-slate-300">{path}</code> is not mapped to any active Orbital route or documentation section.
      </p>
      <div className="pt-4 flex justify-center gap-3">
        <Link to="/">
          <Button size="sm">Return to Overview</Button>
        </Link>
        <Link to="/docs">
          <Button size="sm" variant="outline">Browse Docs</Button>
        </Link>
      </div>
    </div>
  );
}

function PageRouter() {
  const { path } = useRouter();

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'instant' });
  }, [path]);

  const productId = path.startsWith('/products/') ? path.split('/')[2] : null;
  if (productId && productsData[productId]) {
    return <ProductDetail productId={productId} />;
  }
  if (path.startsWith('/docs')) {
    return <Docs activeArticleSlug={path.split('/')[2]} />;
  }

  const Page = routes[path];
  return Page ? <Page /> : <NotFound path={path} />;
}

export default function App() {
  return (
    <RouterProvider>
      <div className="min-h-screen flex flex-col bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 antialiased font-sans transition-colors selection:bg-blue-500 selection:text-white">
        <AnnouncementBar />
        <Header />
        <main className="flex-1 w-full">
          <Suspense
            fallback={
              <div className="py-24 text-center text-xs font-mono text-slate-600 dark:text-slate-400">
                Loading console…
              </div>
            }
          >
            <PageRouter />
          </Suspense>
        </main>
        <Footer />
      </div>
    </RouterProvider>
  );
}
