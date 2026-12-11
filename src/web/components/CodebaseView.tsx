import { useState } from 'react';
import { Check, Copy, Download, FileCode2 } from 'lucide-react';
import { buildScaffoldScript, REPO_FILES } from '../repoBundle';

const DEPLOY_COMMANDS = [
  'mkdir -p logs data',
  'docker compose up -d --build',
  'docker compose exec sentinelpot_core python main.py mock',
  'docker compose exec sentinelpot_core python main.py test',
  'docker compose exec sentinelpot_core python main.py ml',
];

export function CodebaseView() {
  const [selectedPath, setSelectedPath] = useState(REPO_FILES[2].path);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  const activeFile =
    REPO_FILES.find((file) => file.path === selectedPath) ?? REPO_FILES[0];

  const categories = Array.from(new Set(REPO_FILES.map((f) => f.category)));

  const handleCopy = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedPath(key);
      setTimeout(() => setCopiedPath(null), 1800);
    } catch {
      // Clipboard blocked in sandbox fallback
    }
  };

  const handleDownloadBundle = () => {
    const script = buildScaffoldScript();
    const blob = new Blob([script], { type: 'text/x-shellscript' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'install_sentinelpot.sh';
    link.click();
    URL.revokeObjectURL(url);
  };

  const lines = activeFile.content.split('\n');

  return (
    <div className="space-y-6">
      {/* Quick Verification Commands Bar */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Complete SentinelPot Repository ({REPO_FILES.length} files)
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Production Python 3.11+ source files synced directly from the workspace repository
            </p>
          </div>
          <button
            type="button"
            onClick={handleDownloadBundle}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-sky-500 text-slate-950 rounded-md hover:bg-sky-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Download Setup Script (.sh)
          </button>
        </div>

        <div className="bg-[#080D16] border border-slate-800 rounded-md p-3.5 flex items-start justify-between gap-4">
          <pre className="font-mono text-xs text-slate-200 leading-relaxed overflow-x-auto">
            {DEPLOY_COMMANDS.join('\n')}
          </pre>
          <button
            type="button"
            onClick={() => handleCopy(DEPLOY_COMMANDS.join('\n'), '__cmds__')}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs bg-slate-800 text-slate-200 rounded hover:bg-slate-700 transition-colors shrink-0 cursor-pointer"
          >
            {copiedPath === '__cmds__' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                Copy Commands
              </>
            )}
          </button>
        </div>
      </div>

      {/* File Tree + Code Viewer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <aside className="lg:col-span-4 xl:col-span-3 bg-[#111827] border border-slate-800 rounded-lg p-3 space-y-4">
          {categories.map((category) => (
            <div key={category}>
              <div className="px-2 pb-1.5 text-xs font-medium text-slate-400">
                {category}
              </div>
              <div className="space-y-0.5">
                {REPO_FILES.filter((f) => f.category === category).map((file) => {
                  const isActive = file.path === activeFile.path;
                  return (
                    <button
                      key={file.path}
                      type="button"
                      onClick={() => setSelectedPath(file.path)}
                      className={`w-full text-left flex items-center gap-2 px-2.5 py-2 rounded-md text-xs font-mono transition-colors cursor-pointer ${
                        isActive
                          ? 'bg-slate-800 text-sky-300 font-medium'
                          : 'text-slate-300 hover:bg-slate-800/50 hover:text-slate-100'
                      }`}
                    >
                      <FileCode2 className="w-3.5 h-3.5 shrink-0 text-slate-500" />
                      <span className="truncate">{file.path}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </aside>

        <div className="lg:col-span-8 xl:col-span-9 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="font-mono text-xs font-semibold text-slate-100">
                {activeFile.path}
              </div>
              <div className="text-xs text-slate-400 mt-0.5">
                {activeFile.summary} ·{' '}
                <span className="font-mono tabular-nums">{lines.length} lines</span>
              </div>
            </div>
            <button
              type="button"
              onClick={() => handleCopy(activeFile.content, activeFile.path)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs bg-slate-800 text-slate-200 rounded-md hover:bg-slate-700 transition-colors shrink-0 cursor-pointer"
            >
              {copiedPath === activeFile.path ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy File
                </>
              )}
            </button>
          </div>

          <div className="max-h-[620px] overflow-auto bg-[#080D16] p-4">
            <table className="w-full border-collapse font-mono text-xs leading-relaxed">
              <tbody>
                {lines.map((line, index) => (
                  <tr key={index} className="hover:bg-slate-800/30">
                    <td className="select-none pr-4 text-right text-slate-600 tabular-nums align-top w-10">
                      {index + 1}
                    </td>
                    <td className="text-slate-200 whitespace-pre">{line}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
