import React, { createContext, useContext, useEffect, useState } from 'react';

interface RouterContextType {
  path: string;
  navigate: (newPath: string) => void;
}

const RouterContext = createContext<RouterContextType>({
  path: '/',
  navigate: () => {},
});

// Reads the hash first (#/pricing or #pricing) so the app also works on static hosting.
function readPath(): string {
  const hash = window.location.hash;
  if (hash.startsWith('#')) {
    const clean = hash.slice(1);
    return clean.startsWith('/') ? clean : `/${clean}`;
  }
  return window.location.pathname || '/';
}

export function RouterProvider({ children }: { children: React.ReactNode }) {
  const [path, setPath] = useState<string>(readPath);

  useEffect(() => {
    const sync = () => setPath(readPath());
    window.addEventListener('popstate', sync);
    window.addEventListener('hashchange', sync);
    return () => {
      window.removeEventListener('popstate', sync);
      window.removeEventListener('hashchange', sync);
    };
  }, []);

  const navigate = (newPath: string) => {
    const normalized = newPath.startsWith('/') ? newPath : `/${newPath}`;
    window.history.pushState({}, '', normalized);
    setPath(normalized);
    window.scrollTo({ top: 0, behavior: 'instant' });
  };

  return (
    <RouterContext.Provider value={{ path, navigate }}>{children}</RouterContext.Provider>
  );
}

export function useRouter() {
  return useContext(RouterContext);
}

export function Link({
  to,
  children,
  className = '',
  id,
  target,
  onClick,
}: {
  to: string;
  children: React.ReactNode;
  className?: string;
  id?: string;
  target?: string;
  onClick?: () => void;
}) {
  const { navigate } = useRouter();

  const handleClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (target === '_blank') return;
    e.preventDefault();
    onClick?.();
    navigate(to);
  };

  return (
    <a
      id={id}
      href={to}
      target={target}
      onClick={handleClick}
      className={className}
    >
      {children}
    </a>
  );
}
