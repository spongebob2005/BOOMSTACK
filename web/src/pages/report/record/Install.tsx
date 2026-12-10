import { POST_CHECK, type Report } from "@/report/types";
import { known } from "@/report/verdict";
import { Badge, F, Fact, Facts, Hash, Part, count, list, obj, orNone, statusTone, text, yesNo } from "./kit";

export function Install({ report }: { report: Report }) {
  const install = report.install;
  if (!install || typeof install !== "object") {
    return (
      <Part id="rec-install" path="install" title="Install">
        <p className="max-w-[68ch] leading-relaxed text-ink-soft">
          {report.command === "scan" ? "Nothing was installed: scan only downloads and reads the package." : "Install details are not in this report."}
        </p>
      </Part>
    );
  }
  const check = obj(install.post_check);
  const status = known(check.status, POST_CHECK);
  return (
    <Part id="rec-install" path="install" title={install.attempted ? "Install" : "Install not attempted"}>
      <Facts>
        <Fact path="install.attempted" term="npm ran">{yesNo(install.attempted)}</Fact>
        <Fact path="install.argv" term="Command">
          <code translate="no" className="font-mono text-[0.88rem]">
            {list(install.argv).map((arg, i) => (
              <F key={i} path="install.argv[]">{(i ? " " : "") + text(arg)}</F>
            ))}
          </code>
        </Fact>
        <Fact path="install.npm_version" term="npm">{orNone(install.npm_version)}</Fact>
        <Fact path="install.scripts" term="Install scripts">{install.scripts === "ignored" ? "not run (--ignore-scripts)" : orNone(install.scripts)}</Fact>
        <Fact path="install.exit_code" term="npm exit code">{orNone(install.exit_code, "npm did not run")}</Fact>
        <Fact path="install.detail" term="What happened">{orNone(install.detail)}</Fact>
        <Fact path="install.unscanned_packages" term="Installed unscanned">
          {install.unscanned_packages === 1 ? "1 other package (a dependency)" : `${count(install.unscanned_packages)} other packages (dependencies)`}
        </Fact>
      </Facts>
      <F path="install.post_check" as="div">
        <h3 className="text-lg font-bold">Lockfile check</h3>
        <Facts className="mt-2">
          <Fact path="install.post_check.status" term="Result">
            <Badge tone={statusTone(check.status)}>{status === "other" ? orNone(check.status) : status}</Badge>
          </Fact>
          <Fact path="install.post_check.detail" term="Detail">{orNone(check.detail)}</Fact>
          <Fact path="install.post_check.lock_version" term="Lockfile version">{orNone(check.lock_version)}</Fact>
          <Fact path="install.post_check.lock_integrity" term="Lockfile integrity"><Hash>{orNone(check.lock_integrity)}</Hash></Fact>
        </Facts>
      </F>
    </Part>
  );
}
