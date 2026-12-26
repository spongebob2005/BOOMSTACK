"""Shadow AI: find calls to AI services, and guard what they carry.

``ai serve`` is a local gateway. An app sends its AI calls to it instead of to the service; the
gateway checks each call before it leaves the machine, puts guardrails on a risky one and
forwards it. ``ai audit`` reads network logs for AI services that are used without the gateway.
The package gate never imports this package.
"""
