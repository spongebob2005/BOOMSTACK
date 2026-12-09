// Renders a boomstack.report/v1 report (docs/report-v1.md in the scanner branch).
//
// Security rule: excerpts, explanations, names, paths and anything else in a report can be
// written by the author of a malicious package. Every value goes into the page as a text node
// (el() below never touches innerHTML), and only values from a fixed list become class names or
// data attributes. A report is also never fetched from anywhere: it comes from reports.js or from
// a file the visitor picks, read locally.
//
// Compatibility rule (contract 6.9): unknown fields are ignored and unknown enum values are shown
// as a neutral grey "other" badge with their own word, because enums such as signal_id and
// stage.status will grow within v1.

"use strict";

(() => {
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

  // DOM helpers. Strings always become text nodes.

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "style") {
        // Through the CSSOM: the page's CSP blocks style attributes, not style properties.
        for (const [property, setting] of Object.entries(value)) node.style.setProperty(property, setting);
      }
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  const text = (value) => (value === null || value === undefined ? "" : String(value));
  const known = (value, list) => (list.includes(value) ? value : "other");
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

  // The hero track: the crate (the package) rides the belt station by station and stops at the
  // gate, or at Install when the install went ahead. A Block drops a barrier and the crate
  // bounces back off it.

  const track = document.getElementById("track");
  const stationsList = document.getElementById("stations");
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

  // The report sheet

  const sheet = document.getElementById("sheet");

  function renderSheet(report) {
    // Only fixed values reach this attribute; it colours the sheet's edge and head.
    const unknownRisk = obj(report.risk).band === "unknown";
    const verdict = effectiveVerdict(report);
    sheet.dataset.verdict = unknownRisk && verdict !== "allow" ? "unknown" : verdict;
    sheet.replaceChildren(
      sheetHead(report),
      el(
        "div",
        { class: "sheet-body" },
        riskPart(report),
        findingsPart(report),
        rulesAndPackagePart(report),
        installPart(report),
        notCheckedPart(report),
        rawPart(report),
      ),
    );
  }

  function sheetHead(report) {
    const decision = obj(report.decision);
    const target = obj(report.target);
    const verdict = effectiveVerdict(report);
    const action = known(decision.action, ACTIONS);

    const where = target.kind === "local" ? "local tarball" : "npm registry";
    const meta = [
      `${report.command === "install" ? "Install" : "Scan"} from the ${where}`,
      `${text(report.mode)} mode`,
      `generated ${text(report.generated_at)}`,
      `exit code ${text(report.exit_code)} (${EXIT_MEANINGS[report.exit_code] || "unknown"})`,
    ];

    let rule = `Rule ${text(decision.rule_id)} in policy ${text(decision.policy_version)}`;
    if (decision.policy_source && decision.policy_source !== "builtin") {
      rule += ` (${text(decision.policy_source)})`;
    }
    rule += ".";
    const notes = [el("p", { class: "verdict-rule" }, rule)];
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
      notes.push(
        el("p", { class: "verdict-rule" }, "The policy said Warn and the user confirmed it."),
      );
    }
    if (obj(report.risk).band === "unknown") {
      notes.unshift(el("p", { class: "risk-unknown" }, "Risk unknown: the scan did not finish"));
    }
    if (decision.exception_id) {
      notes.push(el("p", { class: "verdict-rule" }, `Exception applied: ${text(decision.exception_id)}.`));
    }

    return el(
      "header",
      { class: "sheet-head" },
      el(
        "div",
        {},
        el("p", { class: "package-name" }, subject(report)),
        el("p", { class: "package-meta" }, meta.join(", ")),
      ),
      el(
        "div",
        { class: "verdict" },
        el(
          "span",
          { class: "verdict-word", "data-verdict": verdict },
          verdict === "other" ? text(decision.effective_action) : VERDICT_WORDS[verdict],
        ),
        notes,
      ),
    );
  }

  function riskPart(report) {
    const risk = obj(report.risk);
    const thresholds = obj(risk.thresholds);
    const components = obj(risk.components);
    const band = known(risk.band, BANDS);
    const medium = unit(thresholds.medium);
    const t1 = unit(thresholds.t1);
    const t2 = unit(thresholds.t2);
    const pct = (value) => `${(unit(value) * 100).toFixed(2)}%`;
    // Keep a label near either end of the scale inside the gauge.
    const edge = (value) => (unit(value) > 0.92 ? "end" : unit(value) < 0.08 ? "start" : null);

    const tick = (value, label) =>
      el("span", { class: "gauge-tick", style: { left: pct(value) } },
        el("span", { class: "gauge-tick-label" }, label));

    const gauge = el(
      "div",
      {
        class: "gauge",
        role: "img",
        "aria-label": `Risk score ${fixed(risk.score)} of 1, band ${text(risk.band)}. Warn from ${fixed(t1)}, block from ${fixed(t2)}; placeholder thresholds.`,
      },
      el("span", { class: "gauge-zone warn", style: { left: pct(t1), width: `${(unit(t2 - t1) * 100).toFixed(2)}%` } }),
      el("span", { class: "gauge-zone block", style: { left: pct(t2), right: "0" } }),
      tick(medium, `medium ${fixed(medium)}`),
      tick(t1, `t1 ${fixed(t1)}, warn`),
      tick(t2, `t2 ${fixed(t2)}, block`),
      el("span", { class: "gauge-needle", "data-band": band, style: { left: pct(risk.score) } },
        el("span", { class: "gauge-value", "data-edge": edge(risk.score) }, fixed(risk.score))),
    );

    const part = el(
      "section",
      { class: "sheet-part", "aria-label": "Risk score" },
      el("h3", {}, `Risk score ${fixed(risk.score)}, band ${band === "other" ? text(risk.band) : band}`),
      el(
        "p",
        { class: "part-note" },
        `s = ${text(risk.aggregation)}. The thresholds t1 and t2 are placeholders`,
        thresholds.calibrated === true ? "." : " that have not been calibrated, so the score is a ranking, not a probability.",
      ),
      gauge,
      el(
        "dl",
        { class: "score-line" },
        el("div", {}, el("dt", {}, "Rules"), el("dd", {}, fixed(components.s_rule))),
        el("div", {}, el("dt", {}, "Plugins"), el("dd", {}, fixed(components.s_plugin))),
        el(
          "div",
          {},
          el("dt", {}, "ML model"),
          el("dd", {}, components.s_ml === null || components.s_ml === undefined ? "off" : fixed(components.s_ml)),
        ),
      ),
    );

    const reasons = list(risk.incomplete_reasons);
    if (band === "unknown" || risk.complete === false) {
      part.append(
        el(
          "div",
          { class: "callout" },
          el("strong", {}, "Unknown is not safe. "),
          "The scan did not finish, so this score covers only what was checked.",
          reasons.length ? el("ul", {}, reasons.map((r) => el("li", {}, text(r)))) : null,
        ),
      );
    }
    return part;
  }

  function findingsPart(report) {
    const findings = list(report.findings).map(obj);
    const part = el("section", { class: "sheet-part", "aria-label": "Findings" });
    const counted = findings.filter((f) => f.counted).length;
    part.append(el("h3", {}, findings.length ? `Findings: ${findings.length}, ${counted} counted in the score` : "No findings"));
    if (!findings.length) {
      part.append(
        el("p", { class: "part-note" }, "None of the checks fired. That is not proof the package is safe: see what was not checked below."),
      );
      return part;
    }
    part.append(
      el("p", { class: "part-note" }, "Strongest first. Only the strongest finding of each group counts; the rest are shown so you can see all the evidence."),
    );

    const rows = findings.map((finding) => {
      const severity = known(finding.severity, SEVERITIES);
      const evidence = list(finding.evidence).map(obj);
      const first = evidence[0] || {};
      const flags = [];
      if (finding.in_script) flags.push(el("span", { class: "flag install-time" }, "runs at install"));
      if (finding.suppressed_by) flags.push(el("span", { class: "flag" }, `waived by ${text(finding.suppressed_by)}`));
      else if (!finding.counted) flags.push(el("span", { class: "flag" }, "not counted"));

      return el(
        "tr",
        { class: finding.counted ? null : "row-quiet" },
        el("td", {}, el("span", { class: "severity", "data-severity": severity }, severity === "other" ? text(finding.severity) : severity)),
        el("td", {}, el("span", { class: "signal" }, text(finding.signal_id))),
        el("td", {}, el("span", { class: "location" }, text(first.location))),
        el(
          "td",
          {},
          el("span", { class: "explanation" }, text(finding.explanation)),
          first.excerpt ? el("code", { class: "excerpt" }, text(first.excerpt)) : null,
          flags.length ? el("span", { class: "flags" }, flags) : null,
        ),
      );
    });

    part.append(
      el(
        "div",
        { class: "table-wrap" },
        el(
          "table",
          { class: "findings" },
          el(
            "thead",
            {},
            el("tr", {}, ["Severity", "Signal", "Where", "What it found"].map((h) => el("th", { scope: "col" }, h))),
          ),
          el("tbody", {}, rows),
        ),
      ),
    );
    return part;
  }

  function rulesAndPackagePart(report) {
    const risk = obj(report.risk);
    const rules = list(risk.rules_fired).map(obj);
    const pkg = report.package && typeof report.package === "object" ? report.package : null;

    const rulesBlock = el(
      "div",
      {},
      el("h3", {}, rules.length ? "Rules fired" : "No rules fired"),
      rules.length
        ? el(
            "ul",
            { class: "plain-list" },
            rules.map((r) => el("li", {}, el("code", {}, text(r.id)), ` (floor ${fixed(r.score)}): ${text(r.description)}`)),
          )
        : el("p", { class: "part-note" }, "Rules are fixed combinations that set a floor on the score, such as an install script that downloads and runs code."),
    );

    let packageBlock;
    if (!pkg) {
      packageBlock = el(
        "div",
        {},
        el("h3", {}, "Package"),
        el("p", { class: "part-note" }, "The registry could not resolve this package, so there is nothing to describe."),
      );
    } else {
      const verified = pkg.integrity_verified === true;
      const computed = pkg.integrity_source === "computed";
      const files = Number(pkg.file_count) === 1 ? "1 file" : `${text(pkg.file_count)} files`;
      const rows = [
        ["Registry", pkg.registry ? text(pkg.registry) : "none: local file"],
        ["Integrity", el("code", {}, text(pkg.integrity || "none"))],
        [
          "Hash check",
          el(
            "span",
            { class: "status-word", "data-status": verified ? "true" : computed ? "other" : "false" },
            verified ? "matches the registry" : computed ? "computed here, nothing to compare with" : "not verified",
          ),
        ],
        ["SHA-256", el("code", {}, text(pkg.sha256 || "not downloaded"))],
        ["Size", pkg.size_bytes === null || pkg.size_bytes === undefined ? "not downloaded" : `${bytes(pkg.size_bytes)}, ${files}`],
      ];
      packageBlock = el(
        "div",
        {},
        el("h3", {}, "Package"),
        el("dl", { class: "facts" }, rows.map(([term, value]) => [el("dt", {}, term), el("dd", {}, value)])),
      );
    }
    return el("section", { class: "sheet-part two-col", "aria-label": "Rules and package" }, rulesBlock, packageBlock);
  }

  function installPart(report) {
    const install = report.install;
    if (!install || typeof install !== "object") return null;
    const check = obj(install.post_check);
    const checkStatus = known(check.status, POST_CHECK);
    const rows = [
      ["Command run", el("code", {}, list(install.argv).map(text).join(" "))],
      ["npm", text(install.npm_version)],
      ["Install scripts", install.scripts === "ignored" ? "not run (--ignore-scripts)" : text(install.scripts)],
      [
        "Lockfile check",
        el("span", { class: "status-word", "data-status": checkStatus }, checkStatus === "other" ? text(check.status) : checkStatus),
      ],
      ["Lockfile integrity", el("code", {}, text(check.lock_integrity || "none"))],
      ["Installed unscanned", `${text(install.unscanned_packages)} other packages (dependencies)`],
    ];
    return el(
      "section",
      { class: "sheet-part", "aria-label": "Install" },
      el("h3", {}, install.attempted ? "Install" : "Install not attempted"),
      el("dl", { class: "facts" }, rows.map(([term, value]) => [el("dt", {}, term), el("dd", {}, value)])),
    );
  }

  function notCheckedPart(report) {
    const notes = list(report.limitations);
    return el(
      "section",
      { class: "sheet-part not-checked", "aria-label": "Not checked" },
      el("h3", {}, "Not checked"),
      notes.length
        ? el("ul", { class: "plain-list" }, notes.map((note) => el("li", {}, text(note))))
        : el("p", { class: "part-note" }, "The report lists no limitations."),
    );
  }

  function rawPart(report) {
    return el(
      "section",
      { class: "sheet-part", "aria-label": "Raw report" },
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

  // Loading

  const provenance = document.getElementById("provenance");
  const loadError = document.getElementById("load-error");
  const heroCommand = document.getElementById("hero-command");
  const samplesBox = document.getElementById("samples");
  const fileInput = document.getElementById("report-file");

  // ride: "now", or "later" to set the start state and leave the ride to the caller.
  function show(report, note, ride = "now") {
    loadError.hidden = true;
    provenance.textContent = note;
    heroCommand.textContent = commandLine(report);
    renderTrack(report);
    renderSheet(report);
    introduceSheet();
    if (ride === "later" && moving()) prepare();
    else startJourney(0);
  }

  function fail(message) {
    loadError.textContent = message;
    loadError.hidden = false;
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

  function press(id) {
    for (const button of samplesBox.querySelectorAll("button")) {
      button.setAttribute("aria-pressed", button.dataset.sample === id ? "true" : "false");
    }
  }

  const samples = Array.isArray(window.BOOMSTACK_SAMPLES) ? window.BOOMSTACK_SAMPLES : [];
  for (const sample of samples) {
    // The dot shows what the policy said (an unconfirmed Warn is still amber here).
    const verdict = known(obj(sample.report.decision).action, ACTIONS);
    const unknownRisk = obj(sample.report.risk).band === "unknown";
    samplesBox.append(
      el(
        "button",
        {
          type: "button",
          class: "sample-button",
          "data-sample": sample.id,
          "aria-pressed": "false",
          onclick: () => {
            press(sample.id);
            show(sample.report, sample.note);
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

  fileInput.addEventListener("change", () => {
    const file = fileInput.files && fileInput.files[0];
    fileInput.value = "";
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      fail("This file is larger than 5 MB, which is far bigger than any report. Pick the file boomstack wrote.");
      return;
    }
    file.text().then(
      (body) => {
        let report;
        try {
          report = JSON.parse(body);
        } catch {
          fail("This file is not valid JSON. Pick the file written by boomstack scan --json-out.");
          return;
        }
        const problem = validate(report);
        if (problem) {
          fail(problem);
          return;
        }
        press(null);
        show(report, `Your report: ${file.name}. Read in this browser only.`);
      },
      () => fail("The browser could not read this file. Try picking it again."),
    );
  });

  // Theme

  const toggle = document.getElementById("theme-toggle");
  const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

  function currentTheme() {
    return document.documentElement.dataset.theme || (systemDark.matches ? "dark" : "light");
  }

  function paintToggle() {
    const dark = currentTheme() === "dark";
    toggle.setAttribute("aria-pressed", dark ? "true" : "false");
    toggle.textContent = dark ? "Light theme" : "Dark theme";
  }

  toggle.addEventListener("click", () => {
    const next = currentTheme() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("boomstack-theme", next);
    } catch {
      // Not saved; the choice lasts until the page is closed.
    }
    paintToggle();
  });
  systemDark.addEventListener("change", paintToggle);
  paintToggle();

  // First load: the hero settles in once, then the first package rides the belt. The ride waits
  // for the typefaces, because they move the stations when they arrive.

  function introduceHero() {
    const parts = [...document.querySelectorAll("[data-intro], .track-figure")];
    if (!anime || !parts.length) return;
    if (reducedMotion.matches) {
      anime.animate(parts, { opacity: [0, 1], duration: 240, delay: anime.stagger(60), ease: EASE_OUT });
      return;
    }
    anime.animate(parts, { opacity: [0, 1], y: [14, 0], duration: 560, delay: anime.stagger(80), ease: EASE_OUT });
  }

  introduceHero();
  if (samples.length) {
    press(samples[0].id);
    const first = samples[0];
    show(first.report, first.note, "later");
    if (moving()) {
      const fontsReady =
        document.fonts && document.fonts.ready
          ? Promise.race([document.fonts.ready, new Promise((resolve) => setTimeout(resolve, 900))])
          : Promise.resolve();
      fontsReady.then(() => {
        // Skip it if the visitor has already picked another package.
        const pressed = samplesBox.querySelector('[aria-pressed="true"]');
        if (pressed && pressed.dataset.sample === first.id && !running) startJourney(450);
      });
    }
  }
})();
