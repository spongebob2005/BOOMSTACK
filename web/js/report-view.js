// Renders boomstack.report/v1 reports: the pipeline track (home page and viewer) and the full
// inspection record (viewer). Contract: docs/report-v1.md.
//
// Security rule: excerpts, explanations, names, paths and anything else in a report can be
// written by the author of a malicious package. Every value goes into the page as a text node
// (BOOMSTACK.el never parses markup), and only values from a fixed list become class names or
// data attributes. A report is never fetched from anywhere: it comes from reports.js or from a
// file the visitor picks, read locally.
//
// Compatibility rule (contract 6.9): unknown fields are ignored and unknown enum values are shown
// as a neutral grey badge with their own word, because enums such as signal_id and stage.status
// grow within v1.
//
// Needs js/common.js first; uses anime.js (vendor/anime.umd.min.js) when it is there.

"use strict";

(() => {
  const BOOMSTACK = window.BOOMSTACK;
  const { el, append, known } = BOOMSTACK;

  const MAX_FILE_BYTES = 5 * 1024 * 1024;
  const ACTIONS = ["allow", "warn", "block"];
  const BANDS = ["low", "medium", "high", "critical", "unknown"];
  const STAGE_STATUSES = ["ok", "warn", "failed", "skipped", "disabled"];
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const POST_CHECK = ["passed", "failed", "skipped"];
  const STATUS_WORDS = {
    ok: "done",
    warn: "warning",
    failed: "failed",
    skipped: "skipped",
    disabled: "off",
  };
  const VERDICT_WORDS = { allow: "Allow", warn: "Warn", block: "Block" };
  const EXIT_MEANINGS = {
    0: "allowed",
    1: "internal error",
    2: "usage error",
    3: "warning not confirmed",
    4: "blocked by policy",
    5: "install failed or did not match the scan",
  };

  const text = (value) => (value === null || value === undefined ? "" : String(value));
  const list = (value) => (Array.isArray(value) ? value : []);
  const obj = (value) => (value && typeof value === "object" && !Array.isArray(value) ? value : {});

  function unit(value) {
    const number = Number(value);
    return Number.isFinite(number) ? Math.min(1, Math.max(0, number)) : 0;
  }

  const fixed = (value, digits = 2) => unit(value).toFixed(digits);

  function bytes(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return "";
    if (number < 1024) return `${number} bytes`;
    if (number < 1024 * 1024) return `${(number / 1024).toFixed(1)} KB`;
    return `${(number / 1024 / 1024).toFixed(1)} MB`;
  }

  // Report helpers

  function subject(report) {
    const pkg = report.package;
    const target = obj(report.target);
    if (pkg && typeof pkg === "object") return `${text(pkg.name)}@${text(pkg.version)}`;
    return text(target.spec || target.path || "unknown package");
  }

  function commandLine(report) {
    const target = obj(report.target);
    const what = text(target.kind === "local" ? target.path : target.spec);
    return report.command === "install" ? `boomstack install npm ${what}` : `boomstack scan ${what}`;
  }

  function effectiveVerdict(report) {
    const decision = obj(report.decision);
    return known(decision.effective_action, ACTIONS);
  }

  // Motion (anime.js, vendor/anime.umd.min.js).
  //
  // Two moments move: the crate riding the belt to the gate when a package is picked, and the
  // inspection record arriving when it scrolls into view. Without anime.js, or with reduced
  // motion, the page shows the final state at once (reduced motion keeps short fades).

  const anime = window.anime && typeof window.anime.createTimeline === "function" ? window.anime : null;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const moving = () => anime !== null && !reducedMotion.matches;
  // The same curves as --ease-out and --ease-in-out in styles.css.
  const EASE_OUT = anime ? anime.cubicBezier(0.23, 1, 0.32, 1) : null;
  const EASE_MOVE = anime ? anime.cubicBezier(0.77, 0, 0.175, 1) : null;
  const HOP_MS = 150; // one station to the next
  const DWELL_MS = 80; // the crate pauses at a station that checked it; skipped ones it rolls past
  const CHECKED = ["ok", "warn", "failed"];

  // Sets transforms and opacity: through anime.js when it is there, so it keeps track of them.
  function put(node, props) {
    if (!node) return;
    if (anime) {
      anime.utils.set(node, props);
      return;
    }
    const parts = [];
    if ("x" in props || "y" in props) parts.push(`translate(${props.x || 0}px, ${props.y || 0}px)`);
    if ("scaleX" in props) parts.push(`scaleX(${props.scaleX})`);
    if ("scaleY" in props) parts.push(`scaleY(${props.scaleY})`);
    if (parts.length) node.style.setProperty("transform", parts.join(" "));
    if ("opacity" in props) node.style.setProperty("opacity", String(props.opacity));
  }

  // createTrack(root): root holds .rail > .rail-fill, .crate and ol.stations.
  // Returns { show(report, { ride }), start(delayMs) }: show draws the stations and rides at once
  // (ride "now") or only sets the start state (ride "later", for the first load).
  function createTrack(root) {
    // The hero track: the crate (the package) rides the belt station by station and stops at the
    // gate, or at Install when the install went ahead. A Block drops a barrier and the crate
    // bounces back off it.

    const track = root;
    const stationsList = root.querySelector(".stations");
    const rail = track.querySelector(".rail");
    const railFill = track.querySelector(".rail-fill");
    const crate = track.querySelector(".crate");
    let journey = null; // what the selected report asks the track to show
    let running = null; // the anime.js timeline playing it

    function renderTrack(report) {
      if (running) {
        running.cancel();
        running = null;
      }
      const stages = list(report.stages).map(obj);
      stationsList.replaceChildren();
      track.style.setProperty("--stations", String(Math.max(stages.length, 1)));

      const verdict = effectiveVerdict(report);
      const unknownRisk = obj(report.risk).band === "unknown";
      const policy = stages.findIndex((stage) => stage.id === "policy");
      const install = stages.findIndex((stage) => stage.id === "install");
      let stop = policy;
      if (verdict === "allow" && install >= 0 && stages[install].status === "ok") stop = install;
      if (stop < 0) stop = stages.length - 1;

      let verdictNode = null;
      let gateBar = null;
      stages.forEach((stage) => {
        const status = known(stage.status, STAGE_STATUSES);
        const item = el(
          "li",
          { class: stage.id === "policy" ? "station gate" : "station", "data-status": status },
          el("span", { class: "station-marker", "aria-hidden": "true" }),
          el("span", { class: "station-name" }, text(stage.label || stage.id)),
          el(
            "span",
            { class: "station-status", title: text(stage.detail) },
            status === "other" ? text(stage.status) : STATUS_WORDS[status],
          ),
        );
        if (stage.id === "policy") {
          const word = unknownRisk && verdict !== "allow" ? "Unknown: blocked" : VERDICT_WORDS[verdict];
          verdictNode = el(
            "span",
            { class: "gate-verdict", "data-verdict": unknownRisk && verdict !== "allow" ? "unknown" : verdict },
            verdict === "other" ? text(obj(report.decision).effective_action) : word,
          );
          item.append(verdictNode);
          if (verdict === "block") {
            gateBar = el("span", { class: "gate-bar", "aria-hidden": "true" });
            item.append(gateBar);
          }
        }
        stationsList.append(item);
      });

      journey = {
        stop: Math.max(stop, 0),
        policy,
        blocked: verdict === "block",
        verdict: verdictNode,
        gateBar,
        statuses: stages.map((stage) => known(stage.status, STAGE_STATUSES)),
      };
    }

    // Where things go, measured from the station markers, so the same code drives the
    // horizontal belt on wide screens and the vertical one on phones.
    function measure() {
      const markers = [...stationsList.querySelectorAll(".station-marker")];
      if (!markers.length) return null;
      const box = track.getBoundingClientRect();
      const points = markers.map((marker) => {
        const r = marker.getBoundingClientRect();
        return { x: r.left + r.width / 2 - box.left, y: r.top + r.height / 2 - box.top };
      });
      const first = points[0];
      const last = points[points.length - 1];
      const vertical = Math.abs(last.y - first.y) > Math.abs(last.x - first.x);
      const length = Math.max(1, vertical ? last.y - first.y : last.x - first.x);

      track.dataset.axis = vertical ? "y" : "x";
      rail.style.setProperty("left", `${first.x}px`);
      rail.style.setProperty("top", `${first.y}px`);
      rail.style.setProperty(vertical ? "height" : "width", `${length}px`);
      rail.style.removeProperty(vertical ? "width" : "height");

      // The crate rides above the belt, or beside it when the belt runs down the screen.
      const at = (i) => (vertical ? { x: points[i].x - 34, y: points[i].y } : { x: points[i].x, y: points[i].y - 28 });
      const recoil = (i) => {
        const p = at(i);
        return vertical ? { x: p.x, y: p.y - 8 } : { x: p.x - 9, y: p.y };
      };
      const fillAt = (i) => {
        const amount = (vertical ? points[i].y - first.y : points[i].x - first.x) / length;
        return vertical ? { scaleX: 1, scaleY: amount } : { scaleX: amount, scaleY: 1 };
      };
      return { markers, at, recoil, fillAt };
    }

    // The final state, at once: used without anime.js, with reduced motion and after a resize.
    function settle() {
      if (!journey) return;
      const geo = measure();
      if (!geo) return;
      for (const item of stationsList.children) item.classList.remove("is-pending");
      if (anime) anime.utils.set(geo.markers, { scale: 1 });
      put(crate, { ...(journey.blocked ? geo.recoil(journey.stop) : geo.at(journey.stop)), opacity: 1 });
      put(railFill, geo.fillAt(journey.stop));
      put(journey.gateBar, { scaleY: 1 });
      put(journey.verdict, { opacity: 1 });
    }

    // The start state: crate hidden at the first station, every station waiting.
    function prepare() {
      const geo = measure();
      if (!geo) return null;
      for (const item of stationsList.children) item.classList.add("is-pending");
      anime.utils.set(geo.markers, { scale: 1 });
      put(crate, { ...geo.at(0), opacity: 0 });
      put(railFill, geo.fillAt(0));
      put(journey.gateBar, { scaleY: 0 });
      put(journey.verdict, { opacity: 0 });
      return geo;
    }

    function travel(delay) {
      const geo = prepare();
      if (!geo) return null;
      const items = [...stationsList.children];
      const { stop, policy, blocked, gateBar, verdict, statuses } = journey;
      const light = (i) => () => items[i].classList.remove("is-pending");
      const lightAll = () => items.forEach((item) => item.classList.remove("is-pending"));

      const tl = anime.createTimeline({
        delay,
        onComplete: () => {
          running = null;
        },
      });
      // Timeline positions are absolute milliseconds, counted in t.
      let t = 0;
      tl.add(crate, { opacity: [0, 1], duration: 200, ease: EASE_OUT }, t);
      tl.call(light(0), t);
      tl.add(geo.markers[0], { scale: [0.7, 1], duration: 240, ease: EASE_OUT }, t);
      t += 200;

      for (let i = 1; i <= stop; i++) {
        if (CHECKED.includes(statuses[i - 1])) t += DWELL_MS;
        tl.add(crate, { ...geo.at(i), duration: HOP_MS, ease: EASE_MOVE }, t);
        tl.add(railFill, { ...geo.fillAt(i), duration: HOP_MS, ease: EASE_MOVE }, t);
        t += HOP_MS;
        tl.call(light(i), t);
        tl.add(geo.markers[i], { scale: [0.7, 1], duration: 240, ease: EASE_OUT }, t);

        if (i === policy) {
          tl.add(verdict, { opacity: [0, 1], duration: 240, ease: EASE_OUT }, t);
          if (blocked && i === stop) {
            tl.add(gateBar, { scaleY: [0, 1], duration: 200, ease: EASE_OUT }, t + 40);
            tl.add(crate, { ...geo.recoil(i), duration: 300, ease: EASE_OUT }, t + 150);
          }
          t += 160; // a beat at the gate before an allowed package rolls on
        }
      }
      tl.call(lightAll, t + 120);
      return tl;
    }

    function startJourney(delay) {
      if (running) {
        running.cancel();
        running = null;
      }
      if (!moving()) {
        settle();
        return;
      }
      running = travel(delay);
    }

    // A resize moves the stations: put everything where it now belongs, without animating.
    let trackSize = "";
    function onTrackResize() {
      const size = `${track.clientWidth}x${track.clientHeight}`;
      if (size === trackSize) return;
      const firstReading = trackSize === "";
      trackSize = size;
      if (firstReading || !journey) return;
      if (running) {
        running.cancel();
        running = null;
        settle();
      } else if (moving() && stationsList.querySelector(".is-pending")) {
        prepare(); // still waiting for the first ride
      } else {
        settle();
      }
    }
    if ("ResizeObserver" in window) new ResizeObserver(onTrackResize).observe(track);
    else window.addEventListener("resize", onTrackResize);

    return {
      show(report, { ride = "now" } = {}) {
        renderTrack(report);
        if (ride === "later" && moving()) prepare();
        else startJourney(0);
      },
      start(delay) {
        if (!running) startJourney(delay);
      },
    };
  }

  // createRecord(root): root is the article the inspection record is drawn into.
  // Returns { render(report) }; the record animates in when it scrolls into view.
  function createRecord(root) {
    // Helpers for the record. Every value a report holds is marked with data-field="<its path>",
    // so a check can prove each field of the contract is on screen (tools/viewer-check.js).

    const PLUGIN_STATUSES = ["finding", "no_finding", "skipped", "error"];
    const PLUGIN_WORDS = { finding: "found something", no_finding: "nothing found", skipped: "skipped", error: "error" };
    const isMissing = (value) => value === null || value === undefined;
    const orNone = (value, word = "none") => (isMissing(value) || value === "" ? word : text(value));
    const yesNo = (value) => (value === true ? "yes" : value === false ? "no" : orNone(value));
    const ms = (value) => (isMissing(value) ? "none" : `${text(value)} ms`);
    const field = (path, tag, props, ...children) => el(tag, { ...props, "data-field": path }, ...children);

    // One fact: a term and its value in a dl.
    const fact = (path, term, ...value) =>
      el("div", { class: "fact" }, el("dt", {}, term), field(path, "dd", {}, ...value));

    // A record part: a heading that names it and links to where format.html explains its fields.
    function part(id, path, title, anchor, ...children) {
      return el(
        "section",
        { class: "sheet-part", id, "data-field": path, "aria-labelledby": `${id}-title` },
        el(
          "div",
          { class: "part-head" },
          el("h3", { id: `${id}-title` }, title),
          el("a", { class: "part-ref", href: `format.html#${anchor}` }, "Field reference", el("span", { class: "visually-hidden" }, `: ${anchor}`)),
        ),
        ...children,
      );
    }

    const missing = (what) => el("p", { class: "part-note" }, `${what} is not in this report.`);

    // The report sheet

    const sheet = root;

    function renderSheet(report) {
      // Only fixed values reach this attribute; it colours the sheet's edge and head.
      const unknownRisk = obj(report.risk).band === "unknown";
      const verdict = effectiveVerdict(report);
      sheet.dataset.verdict = unknownRisk && verdict !== "allow" ? "unknown" : verdict;
      sheet.replaceChildren(
        summaryPart(report),
        el(
          "div",
          { class: "sheet-body" },
          pipelinePart(report),
          riskPart(report),
          findingsPart(report),
          checksPart(report),
          packagePart(report),
          featuresPart(report),
          installPart(report),
          limitationsPart(report),
          rawPart(report),
        ),
      );
    }

    function verdictNotes(report) {
      const decision = obj(report.decision);
      const verdict = effectiveVerdict(report);
      const action = known(decision.action, ACTIONS);
      const notes = [];
      if (obj(report.risk).band === "unknown") {
        notes.push(el("p", { class: "risk-unknown" }, "Risk unknown: the scan did not finish"));
      }
      let rule = `Rule ${orNone(decision.rule_id)} in policy ${orNone(decision.policy_version)}`;
      if (decision.policy_source && decision.policy_source !== "builtin") rule += ` (${text(decision.policy_source)})`;
      notes.push(el("p", { class: "verdict-rule" }, `${rule}.`));
      if (action === "warn" && verdict === "block") {
        notes.push(
          el(
            "p",
            { class: "verdict-rule" },
            decision.confirmed_by_user === false
              ? "The policy said Warn and the user declined, so the package was blocked."
              : "The policy said Warn. Nobody confirmed it, so the package counts as blocked.",
          ),
        );
      } else if (action === "warn" && verdict === "allow") {
        notes.push(el("p", { class: "verdict-rule" }, "The policy said Warn and the user confirmed it."));
      }
      if (decision.exception_id) {
        notes.push(el("p", { class: "verdict-rule" }, `Exception applied: ${text(decision.exception_id)}.`));
      }
      return notes;
    }

    function summaryPart(report) {
      const decision = obj(report.decision);
      const tool = obj(report.tool);
      const verdict = effectiveVerdict(report);
      const action = known(decision.action, ACTIONS);
      const word = (value, kind) => (kind === "other" ? orNone(value) : VERDICT_WORDS[kind]);
      const confirmed =
        decision.confirmed_by_user === true
          ? "yes"
          : decision.confirmed_by_user === false
            ? "no, declined"
            : "not asked";

      return el(
        "header",
        { class: "sheet-head", id: "rec-summary", "aria-labelledby": "rec-summary-title" },
        el(
          "div",
          { class: "sheet-head-main" },
          el(
            "div",
            {},
            el("p", { class: "package-name", id: "rec-summary-title" }, subject(report)),
            el(
              "p",
              { class: "package-meta" },
              field("command", "code", {}, commandLine(report)),
            ),
          ),
          el(
            "div",
            { class: "verdict" },
            field("decision.effective_action", "span", { class: "verdict-word", "data-verdict": verdict }, word(decision.effective_action, verdict)),
            verdictNotes(report),
          ),
        ),
        el(
          "div",
          { class: "head-facts" },
          el(
            "div",
            {},
            el("h3", { class: "facts-title" }, "Run ", el("a", { class: "part-ref", href: "format.html#top-level" }, "Field reference", el("span", { class: "visually-hidden" }, ": top-level fields"))),
            el(
              "dl",
              { class: "facts" },
              fact("mode", "Mode", orNone(report.mode)),
              fact("exit_code", "Exit code", `${orNone(report.exit_code)}, ${EXIT_MEANINGS[report.exit_code] || "unknown code"}`),
              fact("generated_at", "Generated", el("time", { datetime: text(report.generated_at) }, orNone(report.generated_at))),
              fact("duration_ms", "Took", ms(report.duration_ms)),
              fact("tool", "Tool", field("tool.name", "span", {}, orNone(tool.name)), " ", field("tool.version", "span", {}, orNone(tool.version))),
              fact("schema", "Format", el("code", {}, orNone(report.schema))),
            ),
          ),
          field(
            "decision",
            "div",
            {},
            el("h3", { class: "facts-title" }, "Decision ", el("a", { class: "part-ref", href: "format.html#decision" }, "Field reference", el("span", { class: "visually-hidden" }, ": decision"))),
            el(
              "dl",
              { class: "facts" },
              fact("decision.action", "Policy said", word(decision.action, action)),
              fact("decision.confirmed_by_user", "Confirmed", confirmed),
              fact("decision.rule_id", "Rule", el("code", {}, orNone(decision.rule_id))),
              fact("decision.policy_version", "Policy", orNone(decision.policy_version)),
              fact("decision.policy_source", "Policy from", orNone(decision.policy_source)),
              fact("decision.policy_sha256", "Policy hash", el("code", { class: "hash" }, orNone(decision.policy_sha256))),
              fact("decision.exception_id", "Exception", orNone(decision.exception_id)),
            ),
          ),
        ),
      );
    }

    function pipelinePart(report) {
      const stages = list(report.stages).map(obj);
      const rows = stages.map((stage) => {
        const status = known(stage.status, STAGE_STATUSES);
        return field(
          "stages[]",
          "tr",
          {},
          el("th", { scope: "row" }, field("stages[].label", "span", {}, orNone(stage.label)), " ", field("stages[].id", "code", { class: "stage-id" }, orNone(stage.id))),
          el("td", {}, field("stages[].status", "span", { class: "status-word", "data-status": status }, status === "other" ? orNone(stage.status) : STATUS_WORDS[status])),
          field("stages[].detail", "td", { class: "detail" }, orNone(stage.detail, "")),
          field("stages[].duration_ms", "td", { class: "num" }, ms(stage.duration_ms)),
        );
      });
      return part(
        "rec-pipeline",
        "stages",
        "Pipeline",
        "stages",
        el(
          "div",
          { class: "table-wrap" },
          el(
            "table",
            { class: "stage-table" },
            el("thead", {}, el("tr", {}, ["Stage", "Status", "What happened", "Time"].map((h) => el("th", { scope: "col" }, h)))),
            el("tbody", {}, rows),
          ),
        ),
      );
    }

    function riskPart(report) {
      const risk = obj(report.risk);
      const thresholds = obj(risk.thresholds);
      const components = obj(risk.components);
      const ml = obj(risk.ml);
      const band = known(risk.band, BANDS);
      const medium = unit(thresholds.medium);
      const t1 = unit(thresholds.t1);
      const t2 = unit(thresholds.t2);
      const pct = (value) => `${(unit(value) * 100).toFixed(2)}%`;
      // Keep a label near either end of the scale inside the gauge.
      const edge = (value) => (unit(value) > 0.92 ? "end" : unit(value) < 0.08 ? "start" : null);
      const component = (value) => (isMissing(value) ? "off" : fixed(value));

      const tick = (path, value, label) =>
        field(path, "span", { class: "gauge-tick", style: { left: pct(value) } }, el("span", { class: "gauge-tick-label" }, label));

      const gauge = field(
        "risk.thresholds",
        "div",
        {
          class: "gauge",
          role: "img",
          "aria-label": `Risk score ${fixed(risk.score)} of 1, band ${text(risk.band)}. Warn from ${fixed(t1)}, block from ${fixed(t2)}.`,
        },
        el("span", { class: "gauge-zone warn", style: { left: pct(t1), width: `${(unit(t2 - t1) * 100).toFixed(2)}%` } }),
        el("span", { class: "gauge-zone block", style: { left: pct(t2), right: "0" } }),
        tick("risk.thresholds.medium", medium, `medium ${fixed(medium)}`),
        tick("risk.thresholds.t1", t1, `t1 ${fixed(t1)}, warn`),
        tick("risk.thresholds.t2", t2, `t2 ${fixed(t2)}, block`),
        el("span", { class: "gauge-needle", "data-band": band, style: { left: pct(risk.score) } },
          el("span", { class: "gauge-value", "data-edge": edge(risk.score) }, fixed(risk.score))),
      );

      const families = Object.entries(obj(risk.family_scores)).sort((a, b) => unit(b[1]) - unit(a[1]));
      const familyList = field(
        "risk.family_scores",
        "div",
        {},
        el("h4", {}, "By family"),
        families.length
          ? el(
              "ul",
              { class: "bars" },
              families.map(([name, score]) =>
                el(
                  "li",
                  {},
                  el("span", { class: "bar-name" }, name),
                  el("span", { class: "bar", "aria-hidden": "true" }, el("span", { class: "bar-fill", style: { width: pct(score) } })),
                  el("span", { class: "num" }, fixed(score)),
                ),
              ),
            )
          : el("p", { class: "part-note" }, "No family scored anything."),
      );

      const incomplete = list(risk.incomplete_reasons);
      const rules = list(risk.rules_fired).map(obj);
      const reasons = list(risk.reasons);

      const result = part(
        "rec-risk",
        "risk",
        el("span", {}, "Risk score ", field("risk.score", "span", {}, fixed(risk.score)), ", band ", field("risk.band", "span", {}, band === "other" ? orNone(risk.band) : band)),
        "risk",
        el(
          "p",
          { class: "part-note" },
          "s = ",
          field("risk.aggregation", "code", {}, orNone(risk.aggregation)),
          ". ",
          field(
            "risk.thresholds.calibrated",
            "span",
            {},
            thresholds.calibrated === true
              ? "The thresholds are calibrated."
              : "The thresholds t1 and t2 are placeholders that have not been calibrated, so the score is a ranking, not a probability.",
          ),
        ),
        gauge,
      );

      if (band === "unknown" || risk.complete === false) {
        result.append(
          el(
            "div",
            { class: "callout unknown" },
            el("strong", {}, "Unknown is not safe. "),
            "The scan did not finish, so this score covers only what was checked.",
          ),
        );
      }

      result.append(
        el(
          "div",
          { class: "risk-grid" },
          el(
            "div",
            {},
            el("h4", {}, "Parts of the score"),
            el(
              "dl",
              { class: "facts" },
              field(
                "risk.components",
                "div",
                { class: "fact-group" },
                fact("risk.components.s_rule", "From rules, s_rule", component(components.s_rule)),
                fact("risk.components.s_plugin", "From plugins, s_plugin", component(components.s_plugin)),
                fact("risk.components.s_ml", "From the model, s_ml", component(components.s_ml)),
              ),
              fact("risk.complete", "Scan finished", yesNo(risk.complete)),
              fact(
                "risk.incomplete_reasons",
                "Gaps",
                incomplete.length
                  ? el("ul", { class: "plain-list" }, incomplete.map((r) => field("risk.incomplete_reasons[]", "li", {}, text(r))))
                  : "none",
              ),
              fact("risk.ml", "ML model", field("risk.ml.enabled", "span", {}, ml.enabled === true ? "on" : "off"), ": ", field("risk.ml.reason", "span", {}, orNone(ml.reason))),
            ),
          ),
          familyList,
        ),
        el(
          "div",
          { class: "risk-grid" },
          field(
            "risk.rules_fired",
            "div",
            {},
            el("h4", {}, rules.length ? "Rules fired" : "No rules fired"),
            rules.length
              ? el(
                  "ul",
                  { class: "plain-list" },
                  rules.map((r) =>
                    field("risk.rules_fired[]", "li", {},
                      field("risk.rules_fired[].id", "code", {}, orNone(r.id)),
                      " sets the score to at least ", field("risk.rules_fired[].score", "span", { class: "num" }, fixed(r.score)), ": ",
                      field("risk.rules_fired[].description", "span", {}, orNone(r.description)),
                    ),
                  ),
                )
              : el("p", { class: "part-note" }, "Rules are fixed combinations that set a floor on the score, such as an install script that downloads and runs code."),
          ),
          field(
            "risk.reasons",
            "div",
            {},
            el("h4", {}, "Top reasons"),
            reasons.length
              ? el("ol", { class: "plain-list numbered" }, reasons.map((r) => field("risk.reasons[]", "li", {}, text(r))))
              : el("p", { class: "part-note" }, "None given."),
          ),
        ),
      );
      return result;
    }

    function findingsPart(report) {
      if (!Array.isArray(report.findings)) return part("rec-findings", "findings", "Findings", "findings", missing("The findings list"));
      const findings = report.findings.map(obj);
      const counted = findings.filter((f) => f.counted).length;
      if (!findings.length) {
        return part(
          "rec-findings",
          "findings",
          "No findings",
          "findings",
          el("p", { class: "part-note" }, "None of the checks fired. That is not proof the package is safe: see what was not checked below."),
        );
      }
      const items = findings.map((finding) => {
        const severity = known(finding.severity, SEVERITIES);
        const evidence = list(finding.evidence).map(obj);
        const flags = [];
        if (finding.in_script) flags.push(el("span", { class: "flag install-time" }, "runs at install"));
        if (finding.suppressed_by) flags.push(el("span", { class: "flag" }, `waived by ${text(finding.suppressed_by)}`));
        else if (!finding.counted) flags.push(el("span", { class: "flag" }, "not counted"));

        return field(
          "findings[]",
          "li",
          { class: finding.counted ? "finding" : "finding row-quiet" },
          el("div", { class: "finding-severity" },
            field("findings[].severity", "span", { class: "severity", "data-severity": severity }, severity === "other" ? orNone(finding.severity) : severity)),
          el(
            "div",
            { class: "finding-body" },
            el("p", { class: "finding-title" },
              field("findings[].signal_id", "span", { class: "signal" }, orNone(finding.signal_id)),
              flags.length ? el("span", { class: "flags" }, flags) : null),
            field("findings[].explanation", "p", { class: "explanation" }, orNone(finding.explanation, "")),
            field(
              "findings[].evidence",
              "ul",
              { class: "evidence" },
              evidence.map((item) =>
                field("findings[].evidence[]", "li", {},
                  field("findings[].evidence[].kind", "span", { class: "evidence-kind" }, orNone(item.kind)),
                  " ",
                  field("findings[].evidence[].location", "span", { class: "location" }, orNone(item.location)),
                  item.excerpt
                    ? field("findings[].evidence[].excerpt", "code", { class: "excerpt" }, text(item.excerpt))
                    : field("findings[].evidence[].excerpt", "span", { class: "excerpt-none" }, "no excerpt"),
                ),
              ),
            ),
            el(
              "dl",
              { class: "finding-facts" },
              fact("findings[].id", "ID", orNone(finding.id)),
              fact("findings[].family", "Family", orNone(finding.family)),
              fact("findings[].group", "Group", orNone(finding.group)),
              fact("findings[].plugin_id", "Plugin", orNone(finding.plugin_id)),
              fact("findings[].plugin_version", "Version", orNone(finding.plugin_version)),
              fact("findings[].confidence", "Confidence", fixed(finding.confidence)),
              fact("findings[].weight", "Weight", fixed(finding.weight)),
              fact("findings[].contribution", "Contribution", fixed(finding.contribution)),
              fact("findings[].counted", "Counted", yesNo(finding.counted)),
              fact("findings[].suppressed_by", "Waived by", orNone(finding.suppressed_by)),
              fact("findings[].in_script", "In an install script", yesNo(finding.in_script)),
            ),
          ),
        );
      });
      return part(
        "rec-findings",
        "findings",
        `Findings: ${findings.length}, ${counted} counted in the score`,
        "findings",
        el("p", { class: "part-note" }, "Strongest first. Only the strongest finding of each group counts; the rest are shown so you can see all the evidence."),
        el("ol", { class: "finding-list" }, items),
      );
    }

    function checksPart(report) {
      if (!Array.isArray(report.plugins)) return part("rec-checks", "plugins", "Plugins", "plugins", missing("The plugin list"));
      const plugins = report.plugins.map(obj);
      if (!plugins.length) {
        return part("rec-checks", "plugins", "Plugins", "plugins", el("p", { class: "part-note" }, "No plugin ran, so nothing was checked by a plugin."));
      }
      const rows = plugins.map((plugin) => {
        const status = known(plugin.status, PLUGIN_STATUSES);
        return field(
          "plugins[]",
          "tr",
          {},
          el("th", { scope: "row" }, field("plugins[].id", "code", {}, orNone(plugin.id))),
          field("plugins[].version", "td", {}, orNone(plugin.version)),
          field("plugins[].mandatory", "td", {}, plugin.mandatory === true ? "required" : plugin.mandatory === false ? "optional" : orNone(plugin.mandatory)),
          el("td", {}, field("plugins[].status", "span", { class: "status-word", "data-status": status }, status === "other" ? orNone(plugin.status) : PLUGIN_WORDS[status])),
          field("plugins[].duration_ms", "td", { class: "num" }, ms(plugin.duration_ms)),
          field("plugins[].error", "td", { class: "detail" }, orNone(plugin.error)),
        );
      });
      return part(
        "rec-checks",
        "plugins",
        "Plugins",
        "plugins",
        el("p", { class: "part-note" }, "A required plugin that fails makes the risk unknown. An optional one that is skipped is listed under what was not checked."),
        el(
          "div",
          { class: "table-wrap" },
          el(
            "table",
            { class: "plugin-table" },
            el("thead", {}, el("tr", {}, ["Plugin", "Version", "Kind", "Result", "Time", "Error"].map((h) => el("th", { scope: "col" }, h)))),
            el("tbody", {}, rows),
          ),
        ),
      );
    }

    function packagePart(report) {
      const target = obj(report.target);
      const targetFacts = field(
        "target",
        "div",
        {},
        el("h4", {}, "What was asked for"),
        el(
          "dl",
          { class: "facts" },
          fact("target.kind", "Source", target.kind === "local" ? "local file" : target.kind === "registry" ? "npm registry" : orNone(target.kind)),
          fact("target.spec", "Spec", orNone(target.spec)),
          fact("target.path", "Path", orNone(target.path)),
        ),
      );
      const pkg = report.package && typeof report.package === "object" ? report.package : null;
      if (!pkg) {
        return part(
          "rec-package",
          "package",
          "Package",
          "package",
          el("div", { class: "risk-grid" }, targetFacts, el("div", {}, el("h4", {}, "What was downloaded"),
            missing("The package"), el("p", { class: "part-note" }, "It could not be resolved, so nothing was downloaded."))),
        );
      }
      const verified = pkg.integrity_verified === true;
      const computed = pkg.integrity_source === "computed";
      return part(
        "rec-package",
        "package",
        "Package",
        "package",
        el(
          "div",
          { class: "risk-grid" },
          targetFacts,
          el(
            "div",
            {},
            el("h4", {}, "What was downloaded"),
            el(
              "dl",
              { class: "facts" },
              fact("package.ecosystem", "Ecosystem", orNone(pkg.ecosystem)),
              fact("package.name", "Name", orNone(pkg.name)),
              fact("package.version", "Version", orNone(pkg.version)),
              fact("package.registry", "Registry", orNone(pkg.registry, "none: local file")),
              fact("package.tarball_url", "Tarball", el("code", { class: "hash" }, orNone(pkg.tarball_url))),
              fact("package.size_bytes", "Size", isMissing(pkg.size_bytes) ? "not downloaded" : bytes(pkg.size_bytes)),
              fact("package.file_count", "Files", orNone(pkg.file_count)),
            ),
          ),
        ),
        el("h4", {}, "Integrity"),
        el(
          "dl",
          { class: "facts" },
          fact(
            "package.integrity_verified",
            "Hash check",
            el(
              "span",
              { class: "status-word", "data-status": verified ? "true" : computed ? "other" : "false" },
              verified ? "matches the registry" : computed ? "computed here, nothing to compare with" : "not verified",
            ),
          ),
          fact("package.integrity_source", "Hash from", orNone(pkg.integrity_source)),
          fact("package.integrity", "Integrity", el("code", { class: "hash" }, orNone(pkg.integrity))),
          fact("package.sha256", "SHA-256", el("code", { class: "hash" }, orNone(pkg.sha256, "not downloaded"))),
        ),
      );
    }

    function featuresPart(report) {
      const features = report.features && typeof report.features === "object" ? report.features : null;
      if (!features) {
        return part("rec-features", "features", "Static features", "features", missing("The feature list"),
          el("p", { class: "part-note" }, "The scan stopped before the code was read."));
      }
      // What the code does first (true or non-zero), then what it does not.
      const values = Object.entries(obj(features.values));
      const lit = ([, value]) => value === true || (typeof value === "number" && value !== 0);
      const sorted = [...values.filter(lit), ...values.filter((entry) => !lit(entry))];
      const shown = (value) => (value === true ? "yes" : value === false ? "no" : typeof value === "object" ? JSON.stringify(value) : text(value));
      return part(
        "rec-features",
        "features",
        "Static features",
        "features",
        el(
          "p",
          { class: "part-note" },
          `${values.length} values read from the code without running it (`,
          field("features.schema", "code", {}, orNone(features.schema)),
          ", extractor ",
          field("features.extractor_version", "span", {}, orNone(features.extractor_version)),
          "). They feed the plugins and, later, the model.",
        ),
        el(
          "details",
          { class: "features" },
          el("summary", {}, `Show all ${values.length} values, ${values.filter(lit).length} of them set`),
          field(
            "features.values",
            "dl",
            { class: "feature-list" },
            sorted.map(([name, value]) =>
              el("div", { class: lit([name, value]) ? "fact is-set" : "fact" }, el("dt", {}, el("code", {}, name)), el("dd", {}, shown(value))),
            ),
          ),
        ),
      );
    }

    function installPart(report) {
      const install = report.install;
      if (!install || typeof install !== "object") {
        return part(
          "rec-install",
          "install",
          "Install",
          "install",
          field("install", "p", { class: "part-note" }, report.command === "scan" ? "Nothing was installed: scan only downloads and reads the package." : "Install details are not in this report."),
        );
      }
      const check = obj(install.post_check);
      const checkStatus = known(check.status, POST_CHECK);
      return part(
        "rec-install",
        "install",
        install.attempted ? "Install" : "Install not attempted",
        "install",
        el(
          "dl",
          { class: "facts" },
          fact("install.argv", "Command run", el("code", {}, list(install.argv).map(text).join(" "))),
          fact("install.npm_version", "npm", orNone(install.npm_version)),
          fact("install.scripts", "Install scripts", install.scripts === "ignored" ? "not run (--ignore-scripts)" : orNone(install.scripts)),
          fact("install.post_check.status", "Lockfile check",
            el("span", { class: "status-word", "data-status": checkStatus }, checkStatus === "other" ? orNone(check.status) : checkStatus)),
          fact("install.post_check.lock_integrity", "Lockfile integrity", el("code", { class: "hash" }, orNone(check.lock_integrity))),
          fact("install.unscanned_packages", "Installed unscanned", `${orNone(install.unscanned_packages)} other packages (dependencies)`),
        ),
      );
    }

    function limitationsPart(report) {
      const notes = list(report.limitations);
      return part(
        "rec-limitations",
        "limitations",
        "Not checked",
        "limitations",
        notes.length
          ? el("ul", { class: "plain-list" }, notes.map((note) => field("limitations[]", "li", {}, text(note))))
          : el("p", { class: "part-note" }, "The report lists no limitations."),
      );
    }

    function rawPart(report) {
      return el(
        "section",
        { class: "sheet-part", id: "rec-raw", "aria-label": "Raw report" },
        el(
          "details",
          { class: "raw" },
          el("summary", {}, "View the JSON report"),
          el("pre", {}, JSON.stringify(report, null, 2)),
        ),
      );
    }

    // The record arrives when it scrolls into view: its parts rise in turn, the verdict lands like
    // a stamp and the needle sweeps up to the score while the number counts with it.

    let sheetIntro = null;
    const sheetWatcher =
      "IntersectionObserver" in window
        ? new IntersectionObserver(
            (entries) => {
              if (sheetIntro && entries.some((entry) => entry.isIntersecting)) playSheetIntro();
            },
            { threshold: 0.12 },
          )
        : null;
    if (sheetWatcher) sheetWatcher.observe(sheet);

    function playSheetIntro() {
      const run = sheetIntro;
      sheetIntro = null;
      if (run) run();
    }

    function introduceSheet() {
      sheetIntro = null;
      if (!anime || !sheetWatcher) return;
      const parts = [...sheet.querySelectorAll(".sheet-head, .sheet-part")];
      const word = sheet.querySelector(".verdict-word");
      const gauge = sheet.querySelector(".gauge");
      const needle = sheet.querySelector(".gauge-needle");
      const value = sheet.querySelector(".gauge-value");
      anime.utils.set(parts, { opacity: 0 });
      if (word) anime.utils.set(word, { opacity: 0 });

      sheetIntro = () => {
        if (reducedMotion.matches) {
          anime.animate(parts, { opacity: [0, 1], duration: 200, delay: anime.stagger(40), ease: EASE_OUT });
          if (word) anime.animate(word, { opacity: [0, 1], duration: 200, ease: EASE_OUT });
          return;
        }
        anime.animate(parts, { opacity: [0, 1], y: [10, 0], duration: 340, delay: anime.stagger(55), ease: EASE_OUT });
        if (word) anime.animate(word, { opacity: [0, 1], scale: [1.12, 1], duration: 300, delay: 140, ease: EASE_OUT });
        if (gauge && needle && value) {
          const final = value.textContent;
          const score = unit(final);
          const counter = { v: 0 };
          anime.utils.set(needle, { x: -gauge.clientWidth * score });
          value.textContent = (0).toFixed(2);
          anime.animate(needle, { x: 0, duration: 760, delay: 220, ease: EASE_OUT });
          anime.animate(counter, {
            v: score,
            duration: 760,
            delay: 220,
            ease: EASE_OUT,
            onUpdate: () => {
              value.textContent = counter.v.toFixed(2);
            },
            onComplete: () => {
              value.textContent = final;
            },
          });
        }
      };

      // Already on screen (a report opened from the file button): play now.
      const box = sheet.getBoundingClientRect();
      if (box.top < window.innerHeight * 0.88 && box.bottom > 0) playSheetIntro();
    }

    return {
      render(report) {
        renderSheet(report);
        introduceSheet();
      },
    };
  }

  function validate(report) {
    if (!report || typeof report !== "object" || Array.isArray(report)) {
      return "This file is not a report: it does not hold a JSON object.";
    }
    if (typeof report.schema !== "string" || !report.schema.startsWith("boomstack.report/")) {
      return "This file is not a BOOM STACK report: its schema field does not name one.";
    }
    if (report.schema !== "boomstack.report/v1") {
      return `This page reads boomstack.report/v1, and this file is ${report.schema}.`;
    }
    if (!Array.isArray(report.stages) || !report.decision || !report.risk) {
      return "This report is missing its stages, risk or decision, so it cannot be shown.";
    }
    return null;
  }

  // The sample picker: one button per sample, the pressed one marked. Returns press(id).
  function samplePicker(box, samples, onPick) {
    function press(id) {
      for (const button of box.querySelectorAll("button")) {
        button.setAttribute("aria-pressed", button.dataset.sample === id ? "true" : "false");
      }
    }
    for (const sample of samples) {
      // The dot shows what the policy said (an unconfirmed Warn is still amber here).
      const verdict = known(obj(obj(sample.report).decision).action, ACTIONS);
      const unknownRisk = obj(obj(sample.report).risk).band === "unknown";
      box.append(
        el(
          "button",
          {
            type: "button",
            class: "sample-button",
            "data-sample": sample.id,
            "aria-pressed": "false",
            onclick: () => {
              press(sample.id);
              onPick(sample);
            },
          },
          el("span", {
            class: "sample-dot",
            "aria-hidden": "true",
            style: { color: `var(--${unknownRisk ? "unknown" : verdict === "other" ? "other" : verdict})` },
          }),
          sample.title,
        ),
      );
    }
    return press;
  }

  // The first ride waits for the typefaces, because they move the stations when they arrive.
  function fontsReady() {
    if (!moving()) return Promise.resolve();
    return document.fonts && document.fonts.ready
      ? Promise.race([document.fonts.ready, new Promise((resolve) => setTimeout(resolve, 900))])
      : Promise.resolve();
  }

  // One entrance for a page's first view: parts fade and rise in turn.
  function introduce(parts) {
    if (!anime || !parts.length) return;
    if (reducedMotion.matches) {
      anime.animate(parts, { opacity: [0, 1], duration: 240, delay: anime.stagger(60), ease: EASE_OUT });
      return;
    }
    anime.animate(parts, { opacity: [0, 1], y: [14, 0], duration: 560, delay: anime.stagger(80), ease: EASE_OUT });
  }

  BOOMSTACK.report = {
    MAX_FILE_BYTES,
    validate,
    createTrack,
    createRecord,
    samplePicker,
    commandLine,
    fontsReady,
    introduce,
  };
  BOOMSTACK.samples = Array.isArray(window.BOOMSTACK_SAMPLES) ? window.BOOMSTACK_SAMPLES : [];
})();
