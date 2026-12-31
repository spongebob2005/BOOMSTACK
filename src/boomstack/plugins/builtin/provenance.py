"""Findings for a release without the signed build record that earlier ones had.

npm and PyPI can show a signed record of the repository and the workflow that built a file. Somebody
with a stolen password or token can publish a version, but not one with the record of the
project's own workflow. So a project that had such records and suddenly has none may have been
taken over. It can also have changed how it publishes: that was the case for about 1 in 100 releases
after one with a record (701 on npm, 3,150 on PyPI, Dec 2026).

Only the presence is looked at. Whether the signature is right, and whose workflow it names, is not
checked, so a record is no evidence of safety. The severity is a placeholder set before any
evaluation.
"""

from __future__ import annotations

from collections.abc import Iterable

from ...models import Evidence, PluginFinding, Severity
from ..base import HISTORY_NOT_READ, AnalysisContext, SkipPlugin, make_finding


class ProvenancePlugin:
    id = "provenance"
    version = "0.1.0"
    mandatory = False
    ecosystems = frozenset({"npm", "pypi"})
    summary = "Build records: whether earlier versions had a signed one and this one has none"

    def analyse(self, context: AnalysisContext) -> Iterable[PluginFinding]:
        history = context.history
        if history is None:
            raise SkipPlugin(
                "no registry history for a local file" if context.is_local else HISTORY_NOT_READ
            )
        release = history.release
        if release.build_record is None:
            raise SkipPlugin("the registry does not say whether there is a build record")
        if release.build_record:
            return
        recorded = {r.version for r in history.releases if r.build_record}
        if release.version in recorded:
            # Whoever can upload to a project on PyPI can add files to a version that is in use.
            yield self._finding(
                "provenance.missing_for_file",
                history.source.build_record,
                f"none; other files of {release.version} have one",
                "Other files of this version have a signed record of how they were built, and this "
                "one has none. It may have been added in another way.",
            )
        elif history.earlier and history.earlier.version in recorded:
            yield self._finding(
                "provenance.missing",
                history.source.build_record,
                f"none; {history.earlier.version} has one",
                f"Version {history.earlier.version} has a signed record of how it was built, and "
                "this one has none. It was published in another way.",
            )

    def _finding(self, signal: str, location: str, excerpt: str, explanation: str) -> PluginFinding:
        evidence = [Evidence("metadata", location, excerpt)]
        return make_finding(self, signal, Severity.MEDIUM, 1.0, evidence, explanation)
