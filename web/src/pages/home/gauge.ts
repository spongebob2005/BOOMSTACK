// The default policy's score bands (t1 = 0.40, t2 = 0.75), drawn by the score gauge in the
// "Decides" section and read by its animation.
export const GAUGE_BANDS = [
  { band: "low", from: 0, to: 0.2, action: "allow", tone: "allow", fill: "bg-allow-ink/45" },
  { band: "medium", from: 0.2, to: 0.4, action: "allow", tone: "allow", fill: "bg-allow-ink/75" },
  { band: "high", from: 0.4, to: 0.75, action: "warn", tone: "warn", fill: "bg-warn-ink/80" },
  { band: "critical", from: 0.75, to: 1, action: "block", tone: "block", fill: "bg-block-ink/85" },
] as const;

export const bandAt = (score: number) => GAUGE_BANDS.find((b) => score < b.to) ?? GAUGE_BANDS[GAUGE_BANDS.length - 1];
