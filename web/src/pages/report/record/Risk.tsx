import { BANDS, type Report } from "@/report/types";
import { known } from "@/report/verdict";
import { Badge, F, Fact, Facts, Note, Part, Sub, bandTone, fixed, isMissing, list, obj, orNone, text, unit, yesNo } from "./kit";

const pct = (value: unknown) => `${(unit(value) * 100).toFixed(2)}%`;

export function Risk({ report }: { report: Report }) {
  const risk = obj(report.risk);
  const thresholds = obj(risk.thresholds);
  const components = obj(risk.components);
  const ml = obj(risk.ml);
  const band = known(risk.band, BANDS);
  const families = Object.entries(obj(risk.family_scores)).sort((a, b) => unit(b[1]) - unit(a[1]));
  const incomplete = list(risk.incomplete_reasons);
  const rules = list(risk.rules_fired).map(obj);
  const reasons = list(risk.reasons);
  const component = (value: unknown) => (isMissing(value) ? "off" : fixed(value));
  const t1 = unit(thresholds.t1);
  const t2 = unit(thresholds.t2);

  return (
    <Part
      id="rec-risk"
      path="risk"
      title={
        <>
          Risk score <F path="risk.score" className="tabular">{fixed(risk.score)}</F>, band{" "}
          <Badge path="risk.band" tone={bandTone(risk.band)} className="align-middle text-base">
            {band === "other" ? orNone(risk.band) : band}
          </Badge>
        </>
      }
    >
      <Note>
        s = <F path="risk.aggregation" as="code" className="untrusted font-mono text-[0.9em] text-ink">{orNone(risk.aggregation)}</F>.{" "}
        <F path="risk.thresholds.calibrated">
          {thresholds.calibrated === true
            ? "The thresholds are calibrated."
            : "The thresholds t1 and t2 are placeholders that have not been calibrated, so the score is a ranking, not a probability."}
        </F>
      </Note>

      <F
        path="risk.thresholds"
        as="div"
        className="relative mb-10 mt-8 h-3 rounded-full bg-paper-shade"
      >
        <span role="img" aria-label={`Risk score ${fixed(risk.score)} of 1, band ${text(risk.band)}. Warn from ${fixed(t1)}, block from ${fixed(t2)}.`} className="absolute inset-0" />
        <span className="absolute inset-y-0 bg-[color-mix(in_oklab,var(--color-warn-ink)_35%,transparent)]" style={{ left: pct(t1), width: pct(t2 - t1) }} />
        <span className="absolute inset-y-0 right-0 rounded-r-full bg-[color-mix(in_oklab,var(--color-block-ink)_40%,transparent)]" style={{ left: pct(t2) }} />
        {(
          [
            ["risk.thresholds.medium", thresholds.medium, `medium ${fixed(thresholds.medium)}`],
            ["risk.thresholds.t1", t1, `t1 ${fixed(t1)}`],
            ["risk.thresholds.t2", t2, `t2 ${fixed(t2)}`],
          ] as const
        ).map(([path, value, label]) => (
          <span key={path} className="absolute -top-1 h-5 w-px bg-ink-soft" style={{ left: pct(value) }}>
            <F path={path} className="tabular absolute left-1/2 top-full mt-1 -translate-x-1/2 whitespace-nowrap text-[0.75rem] text-ink-soft">
              {label}
            </F>
          </span>
        ))}
        <span className="absolute -top-2 size-7 -translate-x-1/2 rounded-full border-4 border-paper bg-ink" style={{ left: `clamp(0.875rem, ${pct(risk.score)}, calc(100% - 0.875rem))` }} aria-hidden="true" />
      </F>

      {(band === "unknown" || risk.complete === false) && (
        <p className="border-l-4 border-unknown-ink bg-paper-shade px-4 py-3">
          <strong>Unknown is not safe.</strong> The scan did not finish, so this score covers only what was checked.
        </p>
      )}

      <div className="grid grid-cols-[minmax(0,1fr)] gap-x-12 gap-y-8 md:grid-cols-2">
        <div>
          <Sub>Parts of the score</Sub>
          <F path="risk.components" as="div" className="mt-2 border-b border-paper-line">
            <Facts>
              <Fact path="risk.components.s_rule" term="From rules, s_rule">{component(components.s_rule)}</Fact>
              <Fact path="risk.components.s_plugin" term="From plugins, s_plugin">{component(components.s_plugin)}</Fact>
              <Fact path="risk.components.s_ml" term="From the model, s_ml">{component(components.s_ml)}</Fact>
            </Facts>
          </F>
          <Facts>
            <Fact path="risk.complete" term="Scan finished">{yesNo(risk.complete)}</Fact>
            <Fact path="risk.incomplete_reasons" term="Gaps">
              {incomplete.length ? (
                <ul className="space-y-1">
                  {incomplete.map((reason, i) => (
                    <F key={i} as="li" path="risk.incomplete_reasons[]">{text(reason)}</F>
                  ))}
                </ul>
              ) : (
                "none"
              )}
            </Fact>
            <Fact path="risk.ml" term="ML model">
              <F path="risk.ml.enabled">{ml.enabled === true ? "on" : "off"}</F>: <F path="risk.ml.reason">{orNone(ml.reason)}</F>
            </Fact>
          </Facts>
        </div>
        <F path="risk.family_scores" as="div">
          <Sub>By family</Sub>
          {families.length ? (
            <ul className="mt-3 space-y-2.5">
              {families.map(([name, score]) => (
                <li key={name} className="grid grid-cols-[minmax(0,9rem)_minmax(0,1fr)_3rem] items-center gap-3 text-[0.95rem]">
                  <span className="untrusted">{name}</span>
                  <span className="h-2 rounded-full bg-paper-shade" aria-hidden="true">
                    <span className="block h-full rounded-full bg-ink" style={{ width: pct(score) }} />
                  </span>
                  <span className="tabular text-right">{fixed(score)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <Note>No family scored anything.</Note>
          )}
        </F>
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] gap-x-12 gap-y-8 md:grid-cols-2">
        <F path="risk.rules_fired" as="div">
          <Sub>{rules.length ? "Rules fired" : "No rules fired"}</Sub>
          {rules.length ? (
            <ul className="mt-3 space-y-2">
              {rules.map((rule, i) => (
                <F key={i} as="li" path="risk.rules_fired[]" className="untrusted leading-relaxed">
                  <F path="risk.rules_fired[].id" as="code" className="font-mono text-[0.88em]">{orNone(rule.id)}</F> sets the score to at least{" "}
                  <F path="risk.rules_fired[].score" className="tabular">{fixed(rule.score)}</F>: <F path="risk.rules_fired[].description">{orNone(rule.description)}</F>
                </F>
              ))}
            </ul>
          ) : (
            <Note>Rules are fixed combinations that set a floor on the score, such as an install script that downloads and runs code.</Note>
          )}
        </F>
        <F path="risk.reasons" as="div">
          <Sub>Top reasons</Sub>
          {reasons.length ? (
            <ol className="mt-3 list-decimal space-y-1.5 pl-5">
              {reasons.map((reason, i) => (
                <F key={i} as="li" path="risk.reasons[]" className="untrusted">{text(reason)}</F>
              ))}
            </ol>
          ) : (
            <Note>None given.</Note>
          )}
        </F>
      </div>
    </Part>
  );
}
