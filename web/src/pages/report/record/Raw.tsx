import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import type { Report } from "@/report/types";

export function Raw({ report }: { report: Report }) {
  return (
    <section aria-labelledby="rec-raw-title" className="border-t-2 border-ink pt-2">
      <h2 id="rec-raw-title" className="sr-only">
        The report as JSON
      </h2>
      <Accordion type="single" collapsible>
        <AccordionItem value="raw" className="border-0">
          <AccordionTrigger className="min-h-12 text-lg font-bold focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-paper">View the JSON report</AccordionTrigger>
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
