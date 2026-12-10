import { useEffect, useRef, useState } from "react";
import { cn } from "@/lib/utils";

const canCopy = () => typeof navigator !== "undefined" && !!navigator.clipboard && window.isSecureContext !== false;

// A command to type, with a copy button where the clipboard works (never a button that does nothing).
export function Code({ command, className }: { command: string; className?: string }) {
  const [copied, setCopied] = useState(false);
  const [copyable] = useState(canCopy); // the page renders only in the browser, so this is known at once
  const timer = useRef(0);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const copy = () =>
    navigator.clipboard.writeText(command).then(() => {
      setCopied(true);
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1600);
    });
  return (
    <div className={cn("flex w-fit max-w-full items-center gap-3 rounded-full border border-border bg-card py-1.5 pl-5 pr-1.5 font-mono text-sm", className)}>
      <span className="text-hazard-ink" aria-hidden="true">$</span>
      <code translate="no" className="min-w-0 overflow-x-auto whitespace-nowrap py-1">{command}</code>
      {copyable && (
        <button
          type="button"
          onClick={copy}
          className="min-h-9 shrink-0 pointer-coarse:min-h-11 rounded-full bg-secondary px-3.5 font-display text-xs text-secondary-foreground transition-[background-color,scale] duration-150 hover:bg-steel-light active:scale-[0.97]"
        >
          {/* Both words share one grid cell, so the button is always as wide as "Copied". */}
          <span className="grid" aria-live="polite">
            <span className={cn("[grid-area:1/1]", copied && "invisible")}>Copy</span>
            <span className={cn("[grid-area:1/1]", !copied && "invisible")} aria-hidden={!copied}>
              Copied
            </span>
          </span>
          <span className="sr-only"> the command {command}</span>
        </button>
      )}
    </div>
  );
}
