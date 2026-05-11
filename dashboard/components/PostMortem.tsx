"use client";

import { useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import rehypeSanitize from "rehype-sanitize";

interface PostMortemProps {
  markdown: string;
}

export function PostMortem({ markdown }: PostMortemProps) {
  const [raw, setRaw] = useState(false);

  return (
    <section
      aria-labelledby="postmortem-title"
      className="rounded-xl border border-slate-800 bg-slate-900/50 p-5"
    >
      <div className="flex items-center justify-between">
        <h3
          id="postmortem-title"
          className="text-sm font-semibold text-slate-400 uppercase tracking-wider"
        >
          Post-mortem
        </h3>
        <button
          type="button"
          onClick={() => setRaw((v) => !v)}
          aria-pressed={raw}
          className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-700"
        >
          {raw ? "View rendered" : "View raw"}
        </button>
      </div>

      <div className="mt-4">
        {raw ? (
          <pre className="max-h-[60vh] overflow-auto rounded border border-slate-800 bg-slate-950 p-4 text-xs text-slate-200">
            <code>{markdown}</code>
          </pre>
        ) : (
          <article className="prose-sentinel">
            <ReactMarkdown
              remarkPlugins={[remarkGfm]}
              rehypePlugins={[rehypeSanitize]}
            >
              {markdown}
            </ReactMarkdown>
          </article>
        )}
      </div>
    </section>
  );
}
