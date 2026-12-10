// ponytail: one runnable check for the whole site — server-renders every route and
// fails on any exception or suspiciously empty output. Run with `npm run smoke`.
import assert from 'node:assert';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import { createServer } from 'vite';

const routes = [
  '/',
  '/products',
  '/products/core',
  '/products/flow',
  '/products/edge',
  '/products/insight',
  '/products/nope-404',
  '/solutions',
  '/platform',
  '/pricing',
  '/developers',
  '/docs',
  '/docs/authentication',
  '/api-reference',
  '/security',
  '/changelog',
  '/status',
  '/about',
  '/careers',
  '/contact',
  '/login',
  '/nope-404',
];

function stubBrowser(pathname) {
  const listeners = {};
  globalThis.window = {
    location: { pathname, hash: '', search: '', href: `http://localhost${pathname}` },
    history: { pushState() {} },
    addEventListener(type, fn) {
      (listeners[type] ??= []).push(fn);
    },
    removeEventListener() {},
    scrollTo() {},
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
  };
  globalThis.document = {
    body: { style: {}, appendChild() {}, removeChild() {} },
    getElementById: () => null,
    createElement: () => ({ style: {}, setAttribute() {}, click() {}, select() {} }),
    addEventListener() {},
    removeEventListener() {},
  };
  globalThis.navigator ??= { clipboard: { writeText: async () => {} } };
}

const server = await createServer({ server: { middlewareMode: true }, appType: 'custom', logLevel: 'error' });
let failures = 0;

try {
  for (const route of routes) {
    stubBrowser(route);
    try {
      // Fresh module graph per route so the router reads the new location.
      server.moduleGraph.invalidateAll();
      const { default: App } = await server.ssrLoadModule('/src/App.tsx');
      const html = renderToString(createElement(App));
      assert.ok(html.length > 800, `rendered only ${html.length} chars`);
      const is404 = html.includes('Subsystem Route Not Found');
      assert.equal(is404, route.includes('404'), `404 state wrong for ${route}`);
      console.log(`  ok   ${route.padEnd(22)} ${html.length} chars${is404 ? ' (404 page)' : ''}`);
    } catch (err) {
      failures++;
      console.error(`  FAIL ${route.padEnd(22)} ${err.message}`);
    }
  }

  // Admin is lazy-loaded, so render it straight from its module.
  stubBrowser('/admin');
  try {
    server.moduleGraph.invalidateAll();
    const { RouterProvider } = await server.ssrLoadModule('/src/context/RouterContext.tsx');
    const { Admin } = await server.ssrLoadModule('/src/pages/Admin.tsx');
    const html = renderToString(createElement(RouterProvider, null, createElement(Admin)));
    // Admin gates on a real /api/session check that only runs client-side
    // (useEffect doesn't fire during SSR), so a server render with no
    // backend reachable correctly shows the loading gate, not the console.
    assert.ok(html.includes('Checking session'), 'admin session gate missing');
    console.log(`  ok   ${'/admin'.padEnd(22)} ${html.length} chars (session gate)`);
  } catch (err) {
    failures++;
    console.error(`  FAIL /admin ${err.message}`);
  }
} finally {
  await server.close();
}

console.log(failures ? `\n${failures} route(s) failed` : `\nall ${routes.length + 1} routes rendered clean`);
process.exit(failures ? 1 : 0);
