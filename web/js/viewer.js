// Report viewer: open a boomstack.report/v1 file (read in the browser, never uploaded) or pick an
// example, then show its pipeline and the full inspection record.
// Needs js/common.js, reports.js and js/report-view.js first.

"use strict";

(() => {
  const { report: view, samples } = window.BOOMSTACK;
  const box = document.getElementById("samples");
  const provenance = document.getElementById("provenance");
  const command = document.getElementById("hero-command");
  const loadError = document.getElementById("load-error");
  const fileInput = document.getElementById("report-file");
  const track = view.createTrack(document.getElementById("track"));
  const record = view.createRecord(document.getElementById("sheet"));

  function show(report, note, ride = "now") {
    loadError.hidden = true;
    provenance.textContent = note;
    command.textContent = view.commandLine(report);
    track.show(report, { ride });
    record.render(report);
  }

  function fail(message) {
    loadError.textContent = message;
    loadError.hidden = false;
  }

  const press = view.samplePicker(box, samples, (sample) => show(sample.report, sample.note));

  fileInput.addEventListener("change", () => {
    const file = fileInput.files && fileInput.files[0];
    fileInput.value = "";
    if (!file) return;
    if (file.size > view.MAX_FILE_BYTES) {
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
        const problem = view.validate(report);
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

  // report.html#<sample id> opens that example (the home page links here).
  const named = () => samples.find((s) => `#${encodeURIComponent(s.id)}` === location.hash);
  window.addEventListener("hashchange", () => {
    const sample = named();
    if (sample) {
      press(sample.id);
      show(sample.report, sample.note);
    }
  });

  if (samples.length) {
    const first = named() || samples[0];
    press(first.id);
    show(first.report, first.note, "later");
    view.fontsReady().then(() => {
      const pressed = box.querySelector('[aria-pressed="true"]');
      if (pressed && pressed.dataset.sample === first.id) track.start(300);
    });
  }
})();
