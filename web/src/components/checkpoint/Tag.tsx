import type { ReactNode } from "react";

// A signal id as a shipping tag.
export function Tag({ children }: { children: ReactNode }) {
  return <span className="tag untrusted" translate="no">{children}</span>;
}
