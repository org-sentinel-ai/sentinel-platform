import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

const badgeVariants = cva(
  "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2",
  {
    variants: {
      variant: {
        default:
          "border-transparent bg-primary text-primary-foreground shadow",
        secondary:
          "border-transparent bg-secondary text-secondary-foreground",
        destructive:
          "border-transparent bg-destructive text-destructive-foreground shadow",
        outline: "text-foreground",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
)

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <div className={cn(badgeVariants({ variant }), className)} {...props} />
  )
}

/** Severity Badge — maps CRITICAL → destructive, HIGH → amber, etc. */
function SeverityBadge({ severity, className }: { severity: string; className?: string }) {
  const colors: Record<string, string> = {
    CRITICAL: "border-rose-500/30 bg-rose-500/10 text-rose-400",
    HIGH: "border-orange-500/30 bg-orange-500/10 text-orange-400",
    MEDIUM: "border-yellow-500/30 bg-yellow-500/10 text-yellow-400",
    LOW: "border-sky-500/30 bg-sky-500/10 text-sky-400",
    INFO: "border-slate-600 bg-slate-800 text-slate-300",
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${colors[severity] || colors.INFO} ${className ?? ""}`}>
      {severity}
    </span>
  );
}

/** Status Badge — maps OPEN → rose, ACKNOWLEDGED → amber, etc. */
function StatusBadge({ status, className }: { status: string; className?: string }) {
  const colors: Record<string, string> = {
    OPEN: "border-rose-500/30 bg-rose-500/10 text-rose-400",
    ACKNOWLEDGED: "border-amber-500/30 bg-amber-500/10 text-amber-400",
    SUPPRESSED: "border-slate-600 bg-slate-800 text-slate-300",
    RESOLVED: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium ${colors[status] || colors.SUPPRESSED} ${className ?? ""}`}>
      {status}
    </span>
  );
}

export { Badge, badgeVariants, SeverityBadge, StatusBadge }
