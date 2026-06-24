"use client";

interface DriftCalloutProps {
  declared: string[];
  observed: string[];
}

export function DriftCallout({ declared, observed }: DriftCalloutProps) {
  const declaredSet = new Set(declared);
  const observedSet = new Set(observed);
  const drifted = observed.filter((c) => !declaredSet.has(c));
  const unused = declared.filter((c) => !observedSet.has(c));

  return (
    <section
      aria-labelledby="drift-title"
      className="rounded-xl border border-rose-500/30 bg-rose-500/5 p-5"
    >
      <h3
        id="drift-title"
        className="text-sm font-semibold text-rose-300 uppercase tracking-wider"
      >
        Capability drift
      </h3>
      <p className="mt-1 text-xs text-slate-400">
        The runtime exercised capabilities not declared in the package&apos;s static
        capability set. This is the strongest signal that supply-chain integrity
        was breached.
      </p>

      <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
        <CapList
          title="Declared"
          values={declared}
          highlight={unused}
          highlightCls="line-through text-slate-500"
          emptyLabel="No declared capabilities"
        />
        <CapList
          title="Observed"
          values={observed}
          highlight={drifted}
          highlightCls="text-rose-300 font-semibold underline decoration-rose-400 decoration-2"
          emptyLabel="No observed capabilities"
        />
      </div>

      {drifted.length > 0 ? (
        <div className="mt-3 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          <strong>Drift:</strong> {drifted.join(", ")}
        </div>
      ) : null}
    </section>
  );
}

function CapList({
  title,
  values,
  highlight,
  highlightCls,
  emptyLabel,
}: {
  title: string;
  values: string[];
  highlight: string[];
  highlightCls: string;
  emptyLabel: string;
}) {
  const highlightSet = new Set(highlight);
  return (
    <div>
      <div className="mb-1 text-xs font-medium text-slate-400">{title}</div>
      {values.length === 0 ? (
        <div className="text-xs text-slate-500">{emptyLabel}</div>
      ) : (
        <ul className="flex flex-wrap gap-1.5" role="list">
          {values.map((v) => (
            <li
              key={v}
              className={`rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-xs ${
                highlightSet.has(v) ? highlightCls : "text-slate-300"
              }`}
            >
              {v}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
