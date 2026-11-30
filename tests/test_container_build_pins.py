# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Supply-chain pins in the engine image build (BACKLOG #1193, ASVS 15.2.4).

``docker/Dockerfile`` used to start from a floating tag, and its builder stage ran an unpinned
``pip install build``. Both let a registry or index hand the build something nobody reviewed. The
Dockerfile header says why the fix looks the way it does; this module keeps it from quietly coming
back, since no CI job reads the Dockerfile for pins (``trivy config`` in security.yml ends in
``|| true``).

At least these invariants:

* every REGISTRY image the build pulls, by ``FROM`` or ``COPY --from``, is named by tag AND digest,
  written literally, because Dependabot's ``docker`` entry cannot follow an ARG-interpolated tag
  and has nothing to move without a tag;
* every ``pip install`` is either hash-checked or installs only the locally built engine wheel with
  ``--no-deps``;
* the build frontend comes from ``ci/locks/release-tools.lock``, the lock CI and the release use;
* no base is a digest inspected and found to carry a CA root an advisory removed. That test carries
  its own control, since :data:`_PRE_FIX` has no digest;
* every apt source list or keyring a RUN writes is removed again in that same RUN, after the last
  apt-get that reads it, so no image keeps a configured third-party repo (BACKLOG #6181);
* the store directory is made owner-only in the RUN that makes it, and no chmod widens it
  (BACKLOG #6181).

:data:`_PRE_FIX` is the positive control for the first three, and the last two carry their own.
Each is asserted to FIRE on its control before the real file is checked, because a predicate that
fires on nothing looks the same as a clean file.
"""

from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path

_DOCKERFILE = Path(__file__).resolve().parent.parent / "docker" / "Dockerfile"

#: The shape this module exists to refuse, kept from the pre-fix Dockerfile.
_PRE_FIX = """\
ARG PYTHON_VERSION=3.14
FROM python:${PYTHON_VERSION}-slim-bookworm AS builder-base
RUN python -m pip install build \\
 && python -m build --wheel --outdir /wheels .
FROM builder-base AS builder
RUN /opt/venv/bin/pip install --require-hashes -r /tmp/req.lock \\
 && /opt/venv/bin/pip install --no-deps /wheels/messagefoundry-*.whl
"""

_FROM = re.compile(r"^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE)
_COPY_FROM = re.compile(r"^COPY\s.*--from=(\S+)", re.IGNORECASE)
#: `<name>:<tag>@sha256:<digest>`. The TAG is required as well as the digest: a digest-only
#: reference gives Dependabot nothing to track, so the pin would freeze the base image.
_PINNED = re.compile(r"^[^@\s$]+:[^@/:\s$]+@sha256:[0-9a-f]{64}$")
_PIP_INSTALL = re.compile(r"\bpip3?(?:\.\d+)?\s+install\b")


def _instructions(text: str) -> list[str]:
    """One string per instruction, as BuildKit reads them.

    Comment lines go FIRST, because BuildKit drops a comment line even in the middle of a
    continued instruction; joining first would cut that instruction in two at the comment. A
    backslash followed by trailing blanks still continues the line, as it does for BuildKit.
    """
    kept = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    joined = re.sub(r"\\[ \t]*\n\s*", " ", kept)
    return [line.strip() for line in joined.splitlines() if line.strip()]


def _registry_bases(text: str) -> list[str]:
    """Every image the build pulls: a FROM or COPY --from that is not an earlier stage.

    A FROM line the parser cannot read is returned whole rather than skipped, so it fails the
    pin check instead of passing unexamined. Stage names match case-insensitively and a stage may
    be named by its index, as BuildKit allows.
    """
    stages: set[str] = set()
    bases: list[str] = []
    index = 0
    for line in _instructions(text):
        if re.match(r"FROM\s", line, re.IGNORECASE):
            match = _FROM.match(line)
            if match is None:
                bases.append(line)
                continue
            image, alias = match.group(1), match.group(2)
            if image.lower() not in stages:
                bases.append(image)
            stages.add(str(index))
            index += 1
            if alias:
                stages.add(alias.lower())
        elif (copied := _COPY_FROM.match(line)) and copied.group(1).lower() not in stages:
            bases.append(copied.group(1))
    return bases


def _unpinned_bases(text: str) -> list[str]:
    return [b for b in _registry_bases(text) if not _PINNED.match(b)]


def _run_commands(instruction: str) -> list[str]:
    """The shell commands of one RUN, split at each shell separator; none for any other instruction."""
    if not re.match(r"RUN\s", instruction, re.IGNORECASE):
        return []
    body = re.sub(r"^(?:--\S+\s+)*", "", instruction[3:].strip())
    # A body that is not JSON is shell form beginning with the `[` test command.
    if body.startswith("["):
        with contextlib.suppress(json.JSONDecodeError):
            body = " ".join(json.loads(body))
    return [c.strip() for c in re.split(r"&&|\|\||[;&|]", body)]


def _pip_install_commands(text: str) -> list[str]:
    """Every shell command in a RUN that invokes pip install, split at each shell separator."""
    return [
        c for line in _instructions(text) for c in _run_commands(line) if _PIP_INSTALL.search(c)
    ]


def _unchecked_pip_installs(text: str) -> list[str]:
    """Every pip install that neither checks hashes nor installs only the locally built wheel."""
    found: list[str] = []
    for command in _pip_install_commands(text):
        if "--require-hashes" in command:
            continue
        args = _PIP_INSTALL.split(command, maxsplit=1)[1].split()
        targets = [a for a in args if not a.startswith("-")]
        if "--no-deps" in args and targets and all(t.startswith("/wheels/") for t in targets):
            continue
        found.append(command)
    return found


_DIGEST = "@sha256:" + "0" * 64


def test_the_predicates_fire_on_the_pre_fix_shape() -> None:
    """Positive control, run first, so the checks below cannot pass by matching nothing."""
    assert _registry_bases(_PRE_FIX) == ["python:${PYTHON_VERSION}-slim-bookworm"]
    assert _unpinned_bases(_PRE_FIX) == ["python:${PYTHON_VERSION}-slim-bookworm"]
    assert _unchecked_pip_installs(_PRE_FIX) == ["python -m pip install build"]


def test_the_predicates_fire_on_the_evasions_a_review_named() -> None:
    """Each shape here once passed an earlier cut of these predicates."""
    bases = (
        f"FROM python{_DIGEST} AS a\n"  # a digest with no tag, so nothing for Dependabot to move
        f"FROM --platform=linux/amd64 --foo=bar python:3.14 AS b\n"  # extra flags
        f"COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/\n"  # a registry image outside FROM
        f"FROM python:3.14{_DIGEST} AS c\n"
        f"COPY --from=c /x /y\n"  # an earlier stage, which is fine
    )
    assert _unpinned_bases(bases) == [
        f"python{_DIGEST}",
        "python:3.14",
        "ghcr.io/astral-sh/uv:latest",
    ]
    installs = (
        "RUN pip install --require-hashes -r /tmp/x.lock; pip install build\n"
        "RUN pip3 install build\n"
        'RUN ["pip", "install", "build"]\n'
        "RUN true \\\n    # a comment inside a continued RUN\n && pip install build\n"
        "RUN pip install --no-deps /wheels/a.whl build\n"
        "RUN pip install /wheels/a.whl\n"  # no --no-deps, so pip resolves dependencies
        "RUN pip install --no-deps /wheels/a.whl\n"  # fine
        "RUN true \\ \n && pip install build\n"  # trailing blank after the backslash
        'RUN --network=none ["pip", "install", "build"]\n'  # exec form behind a RUN flag
        "RUN pip install --require-hashes -r x.lock & pip install build\n"
        'RUN [ "$(uname -m)" = "x86_64" ] && pip install --require-hashes -r y.lock\n'  # fine
    )
    assert len(_unchecked_pip_installs(installs)) == 9, _unchecked_pip_installs(installs)
    # Stage references BuildKit accepts are not registry pulls: a case change and an index.
    stages = f"FROM python:3.14{_DIGEST} AS base\nFROM BASE AS b\nCOPY --from=0 /x /y\n"
    assert _unpinned_bases(stages) == []


def test_every_registry_base_is_pinned_by_a_literal_digest() -> None:
    text = _DOCKERFILE.read_text(encoding="utf-8")
    bases = _registry_bases(text)
    assert bases, "no registry FROM found -- the parser is broken, so the check below is vacuous"
    assert not _unpinned_bases(text), (
        f"{_unpinned_bases(text)} is not pinned by a literal digest. Pin it as "
        f"<tag>@sha256:<digest>, written out so Dependabot can see it (BACKLOG #1193)."
    )


#: Base digests inspected and found to carry a CA root an advisory removed; a revert is refused.
_DISTRUSTED_ROOT_DIGESTS = frozenset(
    {
        # GHSA-6q48-6c7w-9gw2 (BACKLOG #3905; the readings are in the docker/Dockerfile header):
        # the multi-arch index, then its linux/amd64 manifest, the platform inspected.
        "sha256:48b13b003dda20b16f9442b8475aa05fe21bf6579a8c881db92ffb4d8fd20f83",
        "sha256:a66d3a463d0be3cc537c269b0d3418746dda512417a975559a0eaa8a6406baaf",
    }
)


def _known_bad_bases(text: str) -> list[str]:
    return [b for b in _registry_bases(text) if b.rpartition("@")[2] in _DISTRUSTED_ROOT_DIGESTS]


def test_no_base_is_a_digest_known_to_carry_a_distrusted_root() -> None:
    # Positive control, per entry: a malformed entry could never match a parsed reference.
    for bad in _DISTRUSTED_ROOT_DIGESTS:
        assert _PINNED.match(f"python:3.14@{bad}"), bad
        assert _known_bad_bases(f"FROM python:3.14-slim-bookworm@{bad} AS python-base\n"), bad
    text = _DOCKERFILE.read_text(encoding="utf-8")
    assert _registry_bases(text), "no registry FROM found -- the check below is vacuous"
    found = _known_bad_bases(text)
    assert not found, f"{found} carries a CA root an advisory removed; see the Dockerfile header"


def test_every_pip_install_is_hash_checked() -> None:
    text = _DOCKERFILE.read_text(encoding="utf-8")
    # Counted over PARSED commands, not raw text: a comment mentioning pip would satisfy a text
    # search while the parser examined nothing.
    assert _pip_install_commands(text), "no RUN-level pip install parsed -- the check is vacuous"
    assert not _unchecked_pip_installs(text), (
        f"unchecked install(s) {_unchecked_pip_installs(text)}: use --require-hashes -r <lock> "
        f"(BACKLOG #1193)"
    )


def test_the_build_frontend_comes_from_the_release_tools_lock() -> None:
    text = _DOCKERFILE.read_text(encoding="utf-8")
    copied = [
        i.split()[-1]
        for i in _instructions(text)
        if re.match(r"COPY\s", i, re.IGNORECASE)
        and "ci/locks/release-tools.lock" in i.split()[1:-1]
    ]
    assert len(copied) == 1, f"expected one COPY of ci/locks/release-tools.lock, found {copied}"
    target = copied[0]
    assert not target.endswith("/"), f"copy it to a named file, not the directory {target}"
    installed = [
        c
        for c in _pip_install_commands(text)
        if "--require-hashes" in c.split() and re.search(rf"-r\s+{re.escape(target)}(\s|$)", c)
    ]
    assert installed, f"ci/locks/release-tools.lock is copied to {target} but never installed"


#: Where apt reads a source list or a signing key. A file a RUN leaves under one of these configures
#: a repo, or trusts a key, for every later apt-get in the image and in any image built FROM it.
_APT_CONFIG_PATH = re.compile(
    r"(?:/etc/apt/sources\.list\.d|/etc/apt/trusted\.gpg\.d|/etc/apt/keyrings|/usr/share/keyrings)"
    r"/[^\s\"';|&)]+"
)
#: An apt command that reads the configured repos. purge and autoremove read none.
_APT_READS = re.compile(r"\bapt(?:-get)?\s+(?:\S+\s+)*?(?:update|install|upgrade|dist-upgrade)\b")
_RM = re.compile(r"rm\s")


def _apt_paths_written(commands: list[str]) -> list[str]:
    """Every apt source list or keyring path these commands name outside an rm."""
    return [p for c in commands if not _RM.match(c) for p in _APT_CONFIG_PATH.findall(c)]


def _apt_config_written(text: str) -> list[str]:
    return [p for line in _instructions(text) for p in _apt_paths_written(_run_commands(line))]


def _apt_config_left_behind(text: str) -> list[str]:
    """Every apt source list or keyring a RUN writes and does not remove after its last apt read.

    Per RUN: a removal in a LATER RUN still leaves the file in an earlier layer of the image.
    """
    left: list[str] = []
    for line in _instructions(text):
        commands = _run_commands(line)
        last_read = max((i for i, c in enumerate(commands) if _APT_READS.search(c)), default=-1)
        removed = {
            path
            for c in commands[last_read + 1 :]
            if _RM.match(c)
            for path in _APT_CONFIG_PATH.findall(c)
        }
        left += [p for p in _apt_paths_written(commands) if p not in removed]
    return list(dict.fromkeys(left))


_MS_KEY = "/usr/share/keyrings/microsoft-prod.gpg"
_MS_LIST = "/etc/apt/sources.list.d/mssql-release.list"

#: The runtime-sqlserver layer as it was before BACKLOG #6181: both files outlive the install.
_PRE_FIX_APT = f"""\
FROM runtime-base AS runtime-sqlserver
RUN apt-get update \\
 && curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o {_MS_KEY} \\
 && curl -fsSL "https://packages.microsoft.com/config/debian/12/prod.list" -o {_MS_LIST} \\
 && apt-get update \\
 && ACCEPT_EULA=Y apt-get install -y --no-install-recommends msodbcsql18 unixodbc \\
 && apt-get purge -y gnupg && apt-get autoremove -y \\
 && rm -rf /var/lib/apt/lists/*
"""


def test_the_apt_config_predicate_fires_on_the_pre_fix_shape_and_its_evasions() -> None:
    """Positive control, run first, so the check below cannot pass by matching nothing."""
    assert _apt_config_left_behind(_PRE_FIX_APT) == [_MS_KEY, _MS_LIST]
    # A removal before the last apt read, so a later install could not have used the repo.
    early = f"RUN curl -o {_MS_LIST} x && rm -f {_MS_LIST} && apt-get update\n"
    # A removal in a later RUN: the file stays in the earlier layer.
    later = f"RUN curl -o {_MS_LIST} x && apt-get update\nRUN rm -f {_MS_LIST}\n"
    # A key dropped into trusted.gpg.d by tee, and a removal of a different path.
    other = "RUN curl x | tee /etc/apt/trusted.gpg.d/a.asc && rm -f /etc/apt/keyrings/b.gpg\n"
    assert _apt_config_left_behind(early) == [_MS_LIST]
    assert _apt_config_left_behind(later) == [_MS_LIST]
    assert _apt_config_left_behind(other) == ["/etc/apt/trusted.gpg.d/a.asc"]
    fixed = f"RUN curl -o {_MS_LIST} x && apt-get update && rm -f {_MS_LIST}\n"
    assert _apt_config_left_behind(fixed) == []


def test_no_image_keeps_a_configured_third_party_apt_repo() -> None:
    text = _DOCKERFILE.read_text(encoding="utf-8")
    written = _apt_config_written(text)
    assert {_MS_KEY, _MS_LIST} <= set(written), (
        f"the parser no longer sees the Microsoft key and list being written ({written}), so the "
        f"check below may be vacuous; update {_MS_KEY} / {_MS_LIST} here if they moved"
    )
    left = _apt_config_left_behind(text)
    assert not left, (
        f"{left} outlive the RUN that writes them. Remove each with rm in the same RUN, after its "
        f"last apt-get update or install, so the image keeps no configured repo (BACKLOG #6181)."
    )


_STORE_DIR = "/var/lib/mefor"
_OWNER_ONLY = frozenset({"700", "0700"})


def _names_store_dir(command: str) -> bool:
    return any(arg.rstrip("/") == _STORE_DIR for arg in command.split()[1:])


def _store_dir_chmod_mode(command: str) -> str | None:
    """The mode a `chmod` command gives the store directory, or None if it is not one."""
    words = command.split()
    if words[:1] != ["chmod"] or not _names_store_dir(command):
        return None
    return next((w for w in words[1:] if not w.startswith("-")), "")


def _store_dir_mode_faults(text: str) -> list[str]:
    """Why the store directory would not end owner-only; empty when it does.

    Every RUN that makes the directory must chmod it 0700 later in that same RUN, and no chmod
    anywhere may give it another mode.
    """
    faults: list[str] = []
    made = 0
    for line in _instructions(text):
        commands = _run_commands(line)
        for i, c in enumerate(commands):
            if re.match(r"mkdir\s", c) and _names_store_dir(c):
                made += 1
                if not any(_store_dir_chmod_mode(d) in _OWNER_ONLY for d in commands[i + 1 :]):
                    faults.append(f"{line!r} makes {_STORE_DIR} without `chmod 0700` after it")
            mode = _store_dir_chmod_mode(c)
            if mode is not None and mode not in _OWNER_ONLY:
                faults.append(f"{c!r} gives {_STORE_DIR} a mode other than 0700")
    if not made:
        faults.append(f"no RUN makes {_STORE_DIR}, so this check examined nothing")
    return faults


#: runtime-base's user step as it was before BACKLOG #6181: the directory keeps mkdir's 0755.
_PRE_FIX_STORE = f"""\
FROM python-base AS runtime-base
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin mefor \\
 && mkdir -p {_STORE_DIR} /config \\
 && chown -R 10001:10001 {_STORE_DIR}
WORKDIR {_STORE_DIR}
"""


def _with_chmod(mode: str) -> str:
    """:data:`_PRE_FIX_STORE` with `chmod <mode>` on the store directory after the chown."""
    anchor = f"chown -R 10001:10001 {_STORE_DIR}\n"
    assert anchor in _PRE_FIX_STORE
    return _PRE_FIX_STORE.replace(anchor, f"{anchor[:-1]} \\\n && chmod {mode} {_STORE_DIR}\n")


def test_the_store_dir_predicate_fires_on_the_pre_fix_shape_and_its_evasions() -> None:
    """Positive control, run first, so the check below cannot pass by matching nothing."""
    assert len(_store_dir_mode_faults(_PRE_FIX_STORE)) == 1
    fixed = _with_chmod("0700")
    assert _store_dir_mode_faults(fixed) == []
    # Widened again by a later stage, with a flag and a trailing slash.
    widened = fixed + f"FROM runtime-base AS runtime\nRUN chmod -R 0755 {_STORE_DIR}/\n"
    assert len(_store_dir_mode_faults(widened)) == 1
    # Locked before the directory is made, or only in a later RUN.
    before = _PRE_FIX_STORE.replace("RUN useradd", f"RUN chmod 0700 {_STORE_DIR} && useradd")
    later = _PRE_FIX_STORE + f"RUN chmod 0700 {_STORE_DIR}\n"
    assert len(_store_dir_mode_faults(before)) == 1
    assert len(_store_dir_mode_faults(later)) == 1
    # A group-readable mode is both a missing lock and a wider mode.
    assert len(_store_dir_mode_faults(_with_chmod("0750"))) == 2
    assert _store_dir_mode_faults("RUN mkdir -p /config\n") == [
        f"no RUN makes {_STORE_DIR}, so this check examined nothing"
    ]


def test_the_store_directory_is_owner_only() -> None:
    text = _DOCKERFILE.read_text(encoding="utf-8")
    assert f"MEFOR_STORE_PATH={_STORE_DIR}/" in text, (
        f"the image no longer keeps its store under {_STORE_DIR}; move this test with it"
    )
    faults = _store_dir_mode_faults(text)
    assert not faults, f"{faults}: the store directory must stay owner-only (BACKLOG #6181)"
