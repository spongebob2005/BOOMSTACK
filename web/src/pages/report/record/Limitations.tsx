import type { Report } from "@/report/types";
import { F, Note, Part, list, text } from "./kit";

export function Limitations({ report }: { report: Report }) {
  const notes = list(report.limitations);
  return (
    <Part id="rec-limitations" path="limitations" title="Not checked">
      {notes.length ? (
        <ul className="max-w-[68ch] list-disc space-y-1.5 pl-5 leading-relaxed">
          {notes.map((note, i) => (
            <F key={i} as="li" path="limitations[]" className="untrusted">{text(note)}</F>
          ))}
        </ul>
      ) : (
        <Note>The report lists no limitations.</Note>
      )}
    </Part>
  );
}
