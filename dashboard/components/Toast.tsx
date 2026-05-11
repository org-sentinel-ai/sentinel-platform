"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

export type ToastKind = "success" | "error" | "info";

interface Toast {
  id: string;
  kind: ToastKind;
  message: string;
  href?: string;
  hrefLabel?: string;
}

interface ToastContextValue {
  show: (opts: Omit<Toast, "id">) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const counter = useRef(0);

  const show = useCallback((opts: Omit<Toast, "id">) => {
    counter.current += 1;
    const id = `t-${counter.current}`;
    setToasts((prev) => [...prev, { id, ...opts }]);
    // Auto-dismiss.
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const value = useMemo(() => ({ show }), [show]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div
        aria-live="polite"
        aria-atomic="true"
        className="fixed bottom-4 right-4 z-50 flex flex-col gap-2"
      >
        {toasts.map((t) => (
          <ToastCard key={t.id} toast={t} onDismiss={() => dismiss(t.id)} />
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error("useToast must be used within ToastProvider");
  return ctx;
}

function ToastCard({ toast, onDismiss }: { toast: Toast; onDismiss: () => void }) {
  const cls = useMemo(() => {
    switch (toast.kind) {
      case "success":
        return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
      case "error":
        return "border-rose-500/30 bg-rose-500/10 text-rose-300";
      default:
        return "border-slate-700 bg-slate-900 text-slate-200";
    }
  }, [toast.kind]);

  return (
    <div
      role="status"
      className={`min-w-72 max-w-sm rounded-lg border px-4 py-3 text-sm shadow-lg ${cls}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <div>{toast.message}</div>
          {toast.href ? (
            <a
              href={toast.href}
              className="mt-1 inline-block text-xs underline decoration-dotted hover:opacity-80"
            >
              {toast.hrefLabel ?? "View"}
            </a>
          ) : null}
        </div>
        <button
          type="button"
          aria-label="Dismiss notification"
          className="text-slate-400 hover:text-slate-100"
          onClick={onDismiss}
        >
          <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
            <path
              d="M3 3l8 8M11 3l-8 8"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
            />
          </svg>
        </button>
      </div>
    </div>
  );
}
