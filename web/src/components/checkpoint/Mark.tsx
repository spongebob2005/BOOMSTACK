// The BOOM STACK mark: the gate's arch over a stack of package layers, with the burst in hazard orange.
export function Mark({ className = "" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      <path d="M6 26V6h52v20" fill="none" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
      <g stroke="var(--color-hazard)" strokeWidth="4.5" strokeLinecap="round">
        <path d="M32 10v8" />
        <path d="M24 13l5 6" />
        <path d="M40 13l-5 6" />
        <path d="M18 21l8 2" />
        <path d="M46 21l-8 2" />
      </g>
      <rect x="8" y="30" width="48" height="8" rx="3" fill="currentColor" />
      <rect x="8" y="42" width="48" height="8" rx="3" fill="currentColor" opacity="0.75" />
      <rect x="8" y="54" width="48" height="8" rx="3" fill="currentColor" opacity="0.5" />
    </svg>
  );
}
