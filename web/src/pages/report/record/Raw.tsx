import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import type { Report } from "@/report/types";

export function Raw({ report }: { report: Report }) {
  return (
    <section aria-label="Raw report" className="border-t-2 border-ink pt-2">
      <Accordion type="single" collapsible>
        <AccordionItem value="raw" className="border-0">
          <AccordionTrigger className="min-h-12 text-lg font-bold">View the JSON report</AccordionTrigger>
          <AccordionContent>
            <pre className="untrusted max-h-[32rem] overflow-auto whitespace-pre-wrap rounded-lg bg-ink p-4 font-mono text-[0.8rem] text-chalk">
              {JSON.stringify(report, null, 2)}
            </pre>
          </AccordionContent>
        </AccordionItem>
      </Accordion>
    </section>
  );
}
