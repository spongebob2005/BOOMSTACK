// Home page: the sample picker drives the pipeline track in the hero.
// Needs js/common.js, reports.js and js/report-view.js first.

"use strict";

(() => {
  const { report: view, samples } = window.BOOMSTACK;
  const box = document.getElementById("samples");
  const trackEl = document.getElementById("track");
  const provenance = document.getElementById("provenance");
  const command = document.getElementById("hero-command");
  if (!box || !trackEl || !samples.length) return;

  const track = view.createTrack(trackEl);

  function show(sample, ride) {
    if (provenance) provenance.textContent = sample.note;
    if (command) command.textContent = view.commandLine(sample.report);
    track.show(sample.report, { ride });
    const link = document.getElementById("full-report");
    if (link) link.href = `report.html#${encodeURIComponent(sample.id)}`;
  }

  const press = view.samplePicker(box, samples, (sample) => show(sample, "now"));

  view.introduce([...document.querySelectorAll("[data-intro], .track-figure")]);
  const first = samples[0];
  press(first.id);
  show(first, "later");
  view.fontsReady().then(() => {
    // Skip it if the visitor has already picked another package.
    const pressed = box.querySelector('[aria-pressed="true"]');
    if (pressed && pressed.dataset.sample === first.id) track.start(450);
  });
})();
