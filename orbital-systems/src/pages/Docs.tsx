import { useState, useMemo } from 'react';
import { Search, ChevronRight, ArrowRight, Clock, Calendar } from 'lucide-react';
import { Link } from '../context/RouterContext';
import { Badge } from '../components/ui/Badge';
import { CodeBlock } from '../components/ui/CodeBlock';
import { Breadcrumbs } from '../components/common/Breadcrumbs';
import { PageContainer } from '../components/layout/PageContainer';
import { docsCategories, docsArticles } from '../data/docs';
import { DocArticle } from '../types';

export function Docs({ activeArticleSlug }: { activeArticleSlug?: string }) {
  const [selectedId, setSelectedId] = useState<string>(activeArticleSlug || docsArticles[0]?.id || 'getting-started');
  const [searchQuery, setSearchQuery] = useState('');

  const currentArticle: DocArticle =
    docsArticles.find((a) => a.id === selectedId) || docsArticles[0];

  // Group articles by category
  const categoriesWithArticles = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();

    return docsCategories
      .map((catName) => {
        const articles = docsArticles.filter(
          (a) =>
            a.category === catName &&
            (!query ||
              a.title.toLowerCase().includes(query) ||
              a.summary.toLowerCase().includes(query) ||
              a.content.toLowerCase().includes(query))
        );
        return {
          name: catName,
          articles,
        };
      })
      .filter((cat) => cat.articles.length > 0);
  }, [searchQuery]);

  return (
    <PageContainer className="space-y-8">
      {/* Top Header & Search Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-6 text-left">
        <div>
          <Breadcrumbs
            items={[
              { label: 'Documentation', to: '/docs' },
              { label: currentArticle.category },
              { label: currentArticle.title },
            ]}
          />
          <h1 className="text-2xl sm:text-3xl font-bold text-slate-900 dark:text-white mt-2">
            Developer & Systems Documentation
          </h1>
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-4 h-4 text-slate-600 dark:text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search documentation..."
            className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-900 dark:focus:ring-slate-400"
          />
        </div>
      </div>

      {/* 2-Column Documentation Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start text-left">
        {/* Sidebar Nav */}
        <aside className="lg:col-span-3 space-y-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-4 sticky top-20">
          <div className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-400 pb-2 border-b border-slate-100 dark:border-slate-800">
            Documentation Index
          </div>

          <div className="space-y-5 text-xs max-h-[70vh] overflow-y-auto pr-1">
            {categoriesWithArticles.map((cat) => (
              <div key={cat.name} className="space-y-1.5">
                <div className="font-semibold text-slate-600 dark:text-slate-400 text-[11px] uppercase tracking-wider">
                  {cat.name}
                </div>
                <ul className="space-y-0.5">
                  {cat.articles.map((item: DocArticle) => {
                    const isSelected = selectedId === item.id;
                    return (
                      <li key={item.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedId(item.id)}
                          className={`w-full text-left px-2.5 py-1.5 rounded-md transition-colors flex items-center justify-between cursor-pointer ${
                            isSelected
                              ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-300 font-semibold'
                              : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white'
                          }`}
                        >
                          <span className="truncate">{item.title}</span>
                          {isSelected && <ChevronRight className="w-3.5 h-3.5 flex-shrink-0" />}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </div>

          <div className="pt-3 border-t border-slate-100 dark:border-slate-800">
            <Link to="/api-reference">
              <div className="flex items-center justify-between text-xs text-blue-600 dark:text-blue-400 font-semibold hover:underline">
                <span>Raw API Reference</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </div>
            </Link>
          </div>
        </aside>

        {/* Main Article Content */}
        <main className="lg:col-span-9 space-y-8 rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 sm:p-10 shadow-sm">
          {/* Article Header */}
          <div className="space-y-3 border-b border-slate-100 dark:border-slate-800 pb-6">
            <div className="flex items-center gap-3 flex-wrap">
              <Badge variant="brand" size="sm">{currentArticle.category}</Badge>
              <span className="text-xs text-slate-600 dark:text-slate-400 flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" />
                {currentArticle.readTime}
              </span>
              <span className="text-xs text-slate-600 dark:text-slate-400 flex items-center gap-1">
                <Calendar className="w-3.5 h-3.5" />
                Updated {currentArticle.lastUpdated}
              </span>
            </div>

            <h2 className="text-3xl font-extrabold text-slate-900 dark:text-white">
              {currentArticle.title}
            </h2>

            <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              {currentArticle.summary}
            </p>
          </div>

          {/* Article Body Content (split by markdown headings/paragraphs) */}
          <div className="space-y-6 text-xs sm:text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            {currentArticle.content.split('\n\n').map((block, idx) => {
              if (block.startsWith('### ')) {
                return (
                  <h3 key={idx} className="text-lg font-bold text-slate-900 dark:text-white pt-3">
                    {block.replace('### ', '')}
                  </h3>
                );
              }
              if (block.startsWith('## ')) {
                return (
                  <h2 key={idx} className="text-xl font-bold text-slate-900 dark:text-white pt-4">
                    {block.replace('## ', '')}
                  </h2>
                );
              }
              if (block.startsWith('- ')) {
                const items = block.split('\n- ').map((s) => s.replace(/^- /, ''));
                return (
                  <ul key={idx} className="list-disc pl-5 space-y-1.5">
                    {items.map((it, iIdx) => (
                      <li key={iIdx}>{it}</li>
                    ))}
                  </ul>
                );
              }
              return <p key={idx}>{block}</p>;
            })}
          </div>

          {/* Code Snippets if any */}
          {currentArticle.codeSnippets && currentArticle.codeSnippets.length > 0 && (
            <div className="space-y-4 pt-4 border-t border-slate-100 dark:border-slate-800">
              <h4 className="text-sm font-bold text-slate-900 dark:text-white uppercase tracking-wider">
                Code & Configuration Examples
              </h4>
              <div className="space-y-4">
                {currentArticle.codeSnippets.map((snippet, sIdx) => (
                  <div key={sIdx} className="space-y-1.5">
                    <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                      {snippet.title}
                    </span>
                    <CodeBlock
                      code={snippet.code}
                      language={snippet.language}
                      filename={`${currentArticle.id}-${sIdx + 1}.${snippet.language === 'bash' ? 'sh' : snippet.language === 'yaml' ? 'yaml' : snippet.language}`}
                    />
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Next / Previous Article Footer */}
          <div className="pt-8 border-t border-slate-100 dark:border-slate-800 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs">
            <div className="text-slate-600 dark:text-slate-400">
              Need technical clarification? Open a thread with our systems engineering team.
            </div>
            <Link to="/contact">
              <Badge variant="neutral" size="sm" className="cursor-pointer hover:bg-slate-200">
                Contact Architecture Lead
              </Badge>
            </Link>
          </div>
        </main>
      </div>
    </PageContainer>
  );
}
