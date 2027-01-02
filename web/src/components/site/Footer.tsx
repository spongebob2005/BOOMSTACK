const REPO = "https://github.com/spongebob2005/BOOMSTACK";

export function Footer() {
  return (
    <footer className="bg-ink px-6 py-12 text-sm text-fog md:px-10">
      <div className="mx-auto grid max-w-304 gap-6 md:grid-cols-[1fr_auto]">
        <div className="max-w-[60ch] space-y-2">
          <p translate="no" className="font-semibold text-chalk">BOOM STACK</p>
          <p>A security gate for npm: it checks a package before it is installed, and installs only what it checked.</p>
          <p>Scores use placeholder weights and thresholds that have not been calibrated on labelled data, so a score is a ranking, not a probability.</p>
        </div>
        <ul className="flex flex-wrap gap-x-6 gap-y-2 md:flex-col">
          <li><a className="inline-block py-1 underline-offset-4 pointer-coarse:py-3 hover:text-chalk hover:underline" href={REPO}>Source code on GitHub</a></li>
          <li><a className="inline-block py-1 underline-offset-4 pointer-coarse:py-3 hover:text-chalk hover:underline" href={`${REPO}/blob/main/docs/report-v1.md`}>Report format (boomstack.report/v1)</a></li>
          <li><a className="inline-block py-1 underline-offset-4 pointer-coarse:py-3 hover:text-chalk hover:underline" href="report.html">Report viewer</a></li>
          <li><a className="inline-block py-1 underline-offset-4 pointer-coarse:py-3 hover:text-chalk hover:underline" href="dashboard-demo.html">Dashboard with example data</a></li>
        </ul>
      </div>
    </footer>
  );
}
