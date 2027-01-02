"""Registries that a script tells a package manager to use, other than those that everyone uses.

A name such as "left-pad" means the package that the public registry has under it. With another
registry, a name means whatever that server answers, and it can answer each computer differently. So
an install script that names one runs code from an address, just as if it gave the address of the
package itself.

Mirrors of the public registries are no such thing: many packages from China name one, because it is
faster there, and the packages are the same. Each of them was asked for a package before it was
listed here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

_MIRRORS = (
    # npm
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "npm.jsr.io",
    "registry.npmmirror.com",
    "registry.npm.taobao.org",  # the former name of npmmirror.com, which old scripts still have
    "r.cnpmjs.org",
    # pip
    "pypi.org",
    "pypi.python.org",
    "download.pytorch.org",
    "pypi.nvidia.com",
    "pypi.tuna.tsinghua.edu.cn",
    "mirrors.tuna.tsinghua.edu.cn",
    "pypi.mirrors.ustc.edu.cn",
    "mirrors.ustc.edu.cn",
    "mirrors.bfsu.edu.cn",
    "mirrors.sustech.edu.cn",
    "mirrors.aliyun.com",
    "pypi.doubanio.com",
    # both
    "mirrors.cloud.tencent.com",
    "mirrors.tencent.com",
    "mirrors.huaweicloud.com",
    "repo.huaweicloud.com",
)
# npm and pip do not read every address in the same way: in "https://a\@b" and with a tab in the
# name, they ask different servers. So only the plain form of an address is known. The path does not
# matter, as it cannot change the server.
_KNOWN_RE = re.compile(
    rf"https?://(?:{'|'.join(map(re.escape, _MIRRORS))})(?:/.*)?",
    re.IGNORECASE | re.ASCII | re.DOTALL,
)
_ADDRESS = r"https?:[^ \"']*"
_ADDRESS_RE = re.compile(_ADDRESS, re.IGNORECASE)

# "--registry", of which npm takes any beginning and any number of hyphens, the same for the
# packages of one scope, and the names that settings have for it.
_NPM_OPTION = r"-*(?:@[^\s=:]*:)?reg(?:i(?:s(?:t(?:r(?:y)?)?)?)?)?"
_NPM_OPTION_RE = re.compile(_NPM_OPTION, re.IGNORECASE)
_NPM_RE = re.compile(
    rf"(?:(?:^|\s)[\"']?{_NPM_OPTION}|npmRegistryServer)[\"']?[\s=:]+[\"']?({_ADDRESS})",
    re.IGNORECASE,
)
# pip takes the beginning of an option, too, and uv a name in front of the address.
_PIP_SHORT = r"-[A-Za-z]*[if]"
_PIP_LONG = r"--(?:ind|ext|default-index|find|pypi-url)[\w-]*"
_PIP_OPTION_RE = re.compile(rf"{_PIP_SHORT}|{_PIP_LONG}")
_PIP_RE = re.compile(
    rf"(?:^|[\s=])[\"']?(?:{_PIP_SHORT}[\s=]*|{_PIP_LONG}[\s=]+(?:[\w.-]+=)?)[\"']?({_ADDRESS})",
    re.IGNORECASE,
)
_PIP_SETTING_RE = re.compile(r"\w+\.(?:extra[-_])?(?:index[-_]url|find[-_]links)", re.IGNORECASE)
_VARIABLE_RE = re.compile(
    r"(?:p?npm_config|yarn|bun_config)_(?:@[^=]*:)?registry|yarn_npm_registry_server|"
    r"pip_(?:(?:extra_)?index_url|pypi_url|find_links)|"
    r"uv_(?:index|(?:default_|extra_)?index_url|default_index|find_links)",
    re.IGNORECASE,
)

# The settings of package managers, in the folder that they run in. Bun reads its own when it runs a
# file, too, so they are not in the list for installations.
NPM_SETTINGS = ".npmrc"
BUN_SETTINGS = "bunfig.toml"
_SETTINGS = {
    "npm": (NPM_SETTINGS,),
    "yarn": (NPM_SETTINGS, ".yarnrc", ".yarnrc.yml"),
    "pnpm": (NPM_SETTINGS, "pnpm-workspace.yaml"),
}
REGISTRY_SETTINGS = (*{file for files in _SETTINGS.values() for file in files}, BUN_SETTINGS)
_COMMENT_RE = re.compile(r"(?:^|\s)[#;].*")


def is_foreign(text: str) -> bool:
    """Whether one of the addresses in a text is not that of a known registry."""
    return any(not _KNOWN_RE.fullmatch(address) for address in _ADDRESS_RE.findall(text))


def is_npm_option(option: str) -> bool:
    return _NPM_OPTION_RE.fullmatch(option) is not None


def is_pip_option(option: str) -> bool:
    return _PIP_OPTION_RE.fullmatch(option) is not None


def names_npm_registry(words: Iterable[str]) -> bool:
    """Whether options or settings for npm, and for programs like it, name a foreign registry."""
    return _has_foreign(_NPM_RE, " ".join(words))


def names_pip_index(words: Iterable[str]) -> bool:
    """Whether options or settings for pip and uv name a foreign index."""
    words = list(words)
    if any(map(_PIP_SETTING_RE.fullmatch, words)):  # "pip config set global.index-url ..."
        return is_foreign(" ".join(words))
    return _has_foreign(_PIP_RE, " ".join(words))


def _has_foreign(pattern: re.Pattern[str], text: str) -> bool:
    return any(not _KNOWN_RE.fullmatch(match[1]) for match in pattern.finditer(text))


def variable_names_registry(name: str, value: str) -> bool:
    """Whether a variable makes the package managers that start after it use a foreign registry."""
    return _VARIABLE_RE.fullmatch(name) is not None and is_foreign(value)


def settings_files(manager: str) -> tuple[str, ...]:
    return _SETTINGS.get(manager, (NPM_SETTINGS,))


def foreign_settings(name: str, text: str) -> Iterator[tuple[int, str]]:
    """The lines of a file with settings that name a foreign registry, with their numbers."""
    # There, the address can stand behind the name of a scope, and no other addresses are in them.
    has_scopes = name.endswith((".toml", ".yaml"))
    for number, line in enumerate(text.splitlines(), 1):
        setting = _COMMENT_RE.sub("", line)
        if is_foreign(setting) if has_scopes else names_npm_registry([setting]):
            yield number, line
