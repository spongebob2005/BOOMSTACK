"""An example of a plugin: find packages that name the places where crypto wallets keep their keys.

    boomstack plugin add samples/plugins/wallet_files.py

docs/plugins.md explains each part.
"""

from boomstack.plugins.api import Evidence, Severity, finding

# In lower case. The two long ones are browser extensions, MetaMask and Phantom.
NAMES = (
    "wallet.dat",
    "exodus.wallet",
    "nkbihfbeogaeaoehlefnkodbefgpgknn",
    "bfnaelmomeimhlpmgjnjophhpkkoljpa",
)


class Plugin:
    id = "wallet-files"
    version = "1.0.0"
    ecosystems = {"npm", "pypi"}
    summary = "Files that name the places where crypto wallets keep their keys"

    def analyse(self, context):
        for file in context.contents.files:
            text = (file.text or "").lower()
            name = next((name for name in NAMES if name in text), None)
            if name is None:
                continue
            # A wallet has a reason to do this, but hardly while it is being installed.
            at_install = file.path in context.extraction.script_files
            line = text.count("\n", 0, text.index(name)) + 1
            yield finding(
                self,
                "named",
                Severity.HIGH if at_install else Severity.MEDIUM,
                0.8,
                [Evidence("file", f"{file.path}:{line}", name)],
                f"The file names {name!r}, where a crypto wallet keeps its keys.",
            )
