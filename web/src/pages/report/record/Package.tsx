import type { Report } from "@/report/types";
import { Badge, F, Fact, Facts, Hash, Missing, Note, Part, Sub, bytes, count, isMissing, obj, orNone } from "./kit";

export function Package({ report }: { report: Report }) {
  const target = obj(report.target);
  const targetFacts = (
    <F path="target" as="div">
      <Sub>What was asked for</Sub>
      <Facts className="mt-2">
        <Fact path="target.kind" term="Source">
          {target.kind === "local" ? "local file" : target.kind === "registry" ? "npm registry" : orNone(target.kind)}
        </Fact>
        <Fact path="target.spec" term="Spec">{orNone(target.spec)}</Fact>
        <Fact path="target.path" term="Path">{orNone(target.path)}</Fact>
      </Facts>
    </F>
  );
  const pkg = report.package && typeof report.package === "object" ? report.package : null;
  if (!pkg) {
    return (
      <Part id="rec-package" path="package" title="Package">
        <div className="grid grid-cols-[minmax(0,1fr)] gap-x-12 gap-y-8 md:grid-cols-2">
          {targetFacts}
          <div className="space-y-2">
            <Sub>What was downloaded</Sub>
            <Missing what="The package" />
            <Note>It could not be resolved, so nothing was downloaded.</Note>
          </div>
        </div>
      </Part>
    );
  }
  const verified = pkg.integrity_verified === true;
  const computed = pkg.integrity_source === "computed";
  return (
    <Part id="rec-package" path="package" title="Package">
      <div className="grid grid-cols-[minmax(0,1fr)] gap-x-12 gap-y-8 md:grid-cols-2">
        {targetFacts}
        <div>
          <Sub>What was downloaded</Sub>
          <Facts className="mt-2">
            <Fact path="package.ecosystem" term="Ecosystem">{orNone(pkg.ecosystem)}</Fact>
            <Fact path="package.name" term="Name">{orNone(pkg.name)}</Fact>
            <Fact path="package.version" term="Version">{orNone(pkg.version)}</Fact>
            <Fact path="package.registry" term="Registry">{orNone(pkg.registry, "none: local file")}</Fact>
            <Fact path="package.tarball_url" term="Tarball"><Hash>{orNone(pkg.tarball_url)}</Hash></Fact>
            <Fact path="package.size_bytes" term="Size">{isMissing(pkg.size_bytes) ? "not downloaded" : bytes(pkg.size_bytes)}</Fact>
            <Fact path="package.file_count" term="Files">{count(pkg.file_count)}</Fact>
          </Facts>
        </div>
      </div>
      <div>
        <Sub>Integrity</Sub>
        <Facts className="mt-2">
          <Fact path="package.integrity_verified" term="Hash check">
            <Badge tone={verified ? "allow" : computed ? "other" : "block"}>
              {verified ? "matches the registry" : computed ? "computed here, nothing to compare with" : "not verified"}
            </Badge>
          </Fact>
          <Fact path="package.integrity_source" term="Hash from">{orNone(pkg.integrity_source)}</Fact>
          <Fact path="package.integrity" term="Integrity"><Hash>{orNone(pkg.integrity)}</Hash></Fact>
          <Fact path="package.sha256" term="SHA-256"><Hash>{orNone(pkg.sha256, "not downloaded")}</Hash></Fact>
        </Facts>
      </div>
    </Part>
  );
}
