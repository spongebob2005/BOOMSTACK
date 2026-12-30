"""The built-in plugins, in the order they run and are listed."""

from __future__ import annotations

from .base import Plugin
from .builtin.code_behaviour import CodeBehaviourPlugin
from .builtin.dependency_risk import DependencyRiskPlugin
from .builtin.install_hooks import InstallHooksPlugin
from .builtin.manifest_integrity import ManifestIntegrityPlugin
from .builtin.metadata_anomaly import MetadataAnomalyPlugin
from .builtin.provenance import ProvenancePlugin
from .builtin.secret_exfiltration import SecretExfiltrationPlugin
from .builtin.typosquat import TyposquatPlugin


def builtin_plugins() -> list[Plugin]:
    return [
        InstallHooksPlugin(),
        CodeBehaviourPlugin(),
        SecretExfiltrationPlugin(),
        ManifestIntegrityPlugin(),
        DependencyRiskPlugin(),
        TyposquatPlugin(),
        MetadataAnomalyPlugin(),
        ProvenancePlugin(),
    ]
