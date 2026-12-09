// Browser check for report.html. The page's CSP blocks fetch, so the field list is an argument:
// call this function with the array in tools/fields.json, from the console of report.html or from a
// Playwright evaluate. It resolves to a list of problems; an empty list means the check passed.
//
// 1. For every sample, every field path in tools/fields.json that the sample holds is marked in the
//    record by an element with data-field="<path>".
// 2. A report with no package and no features (null), and empty plugins and findings lists, still
//    renders. A null part says "not in this report"; an empty list is a real answer and says so.
// 3. A report whose text holds markup is shown as text: no element or script is injected.

async (fields) => {
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const problems = [];
  const sheet = document.getElementById("sheet");
  const input = document.getElementById("report-file");

  const has = (report, path) => {
    let values = [report];
    for (const part of path.split(".")) {
      const array = part.endsWith("[]");
      const key = array ? part.slice(0, -2) : part;
      values = values.flatMap((value) => (value && typeof value === "object" && key in value ? [value[key]] : []));
      if (array) values = values.flatMap((value) => (Array.isArray(value) ? value : []));
    }
    return values.length > 0;
  };

  async function open(report, name) {
    const files = new DataTransfer();
    files.items.add(new File([JSON.stringify(report)], name, { type: "application/json" }));
    input.files = files.files;
    input.dispatchEvent(new Event("change"));
    await wait(300);
  }

  for (const button of document.querySelectorAll("#samples button")) {
    button.click();
    await wait(300);
    const sample = window.BOOMSTACK_SAMPLES.find((s) => s.id === button.dataset.sample);
    for (const path of fields) {
      if (!has(sample.report, path)) continue;
      if (!sheet.querySelector(`[data-field="${CSS.escape(path)}"]`)) problems.push(`${sample.id}: ${path} not shown`);
    }
  }

  const empty = structuredClone(window.BOOMSTACK_SAMPLES[0].report);
  Object.assign(empty, { package: null, features: null, plugins: [], findings: [] });
  await open(empty, "empty.json");
  const expected = {
    "rec-package": "not in this report",
    "rec-features": "not in this report",
    "rec-checks": "No plugin ran",
    "rec-findings": "None of the checks fired",
  };
  for (const [id, phrase] of Object.entries(expected)) {
    const part = document.getElementById(id);
    if (!part) problems.push(`empty report: #${id} missing`);
    else if (!part.textContent.includes(phrase)) problems.push(`empty report: #${id} does not say "${phrase}"`);
  }

  window.__pwned = false;
  const evil = '<img src=x onerror="window.__pwned=true"><script>window.__pwned=true<\/script>';
  const hostile = structuredClone(window.BOOMSTACK_SAMPLES[0].report);
  hostile.package.name = evil;
  hostile.findings[0].explanation = evil;
  hostile.findings[0].evidence[0].excerpt = evil;
  hostile.findings[0].severity = "apocalyptic";
  hostile.stages[0].status = "exploded";
  hostile.limitations.push(evil);
  await open(hostile, "hostile.json");
  if (window.__pwned) problems.push("hostile report ran code");
  if (sheet.querySelector("img, script")) problems.push("hostile report injected an element");
  if (!sheet.textContent.includes("<img src=x")) problems.push("hostile text is not shown as text");
  if (sheet.querySelector('[data-severity="other"]')?.textContent !== "apocalyptic") problems.push("unknown severity not shown as its own word");

  return problems;
}
