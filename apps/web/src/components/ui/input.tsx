import { cn } from "@/lib/utils";

export function Input({ className, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        "flex h-9 w-full min-w-0 rounded-md border border-border bg-raised px-3 py-1 file:inline-flex file:h-7 file:border-0 file:bg-transparent file:text-foreground text-sm text-foreground placeholder:text-faint transition-colors aria-invalid:border-danger aria-invalid:outline-danger focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}
