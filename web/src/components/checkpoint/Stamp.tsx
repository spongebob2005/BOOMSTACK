import { stampWord } from "@/report/conveyor";
import type { Report } from "@/report/types";
import { cn } from "@/lib/utils";

const SIZES = { sm: "text-[2rem]", md: "text-[3.2rem]", lg: "text-[4.2rem]" } as const;

// The verdict, stamped. Colour follows the surface it lands on (floor or paper).
export function Stamp({ report, size = "md", className }: { report: Report; size?: keyof typeof SIZES; className?: string }) {
  const { word, tone } = stampWord(report);
  return (
    <span className={cn("stamp untrusted", `tone-${tone}`, SIZES[size], className)} role="img" aria-label={`Verdict: ${word}`}>
      {word}
    </span>
  );
}
