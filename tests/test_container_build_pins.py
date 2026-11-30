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
* every apt source list, signing key or configuration fragment a RUN writes is removed again in
  that same RUN, after both the write and the last apt command that reads it, and no COPY or ADD
  writes into apt's configuration, so no image keeps a configured third-party repo (BACKLOG #6181);
* the store directory is made owner-only in the RUN that makes it, and no chmod, ``install -d`` or
  ``mkdir -m`` gives it another mode (BACKLOG #6181).

:data:`_PRE_FIX` is the positive control for the first two invariants, the fourth and the last two
carry their own, and the build-frontend check has none: it reads only the real file. Each control
is asserted to FIRE before the real file is checked, because a predicate that fires on nothing
looks the same as a clean file. The last two read RUN shell text, not the built image, so a shape
they do not parse can still pass them; a heredoc RUN is refused for that reason.
"""

from __future__ import annotations

import contextlib
import json
import posixpath
import re
import shlex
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
_LEADING_FLAG = re.compile(r"--\S+\s+")


def _after_flags(body: str) -> str:
    """``body`` without the ``--flag`` words that start it. One flag a match. Each copies the rest
    of the text, so a very long run of flags takes quadratic time."""
    while (flag := _LEADING_FLAG.match(body)) is not None:
        body = body[flag.end() :]
    return body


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
    body = _after_flags(instruction[3:].strip())
    # A body that is not JSON is shell form beginning with the `[` test command.
    if body.startswith("["):
        with contextlib.suppress(json.JSONDecodeError):
            parsed = json.loads(body)
            # Exec form is a list of strings; `RUN [ 1 ]` is shell form that also parses as JSON.
            if isinstance(parsed, list) and all(isinstance(word, str) for word in parsed):
                body = " ".join(parsed)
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


#: Where apt reads its configuration: source lists, signing keys, and apt.conf, auth.conf and
#: preferences, each as a single file or a fragment directory. A file a RUN leaves at one of these
#: configures a repo, or trusts a key, for every later apt command in the image and in any image
#: built FROM it. A command that names a directory itself, as `cp x /etc/apt/sources.list.d/` does,
#: writes into it.
_APT_CONFIG_ROOTS = ("/etc/apt", "/usr/share/keyrings")
_APT_CONFIG_PATH = re.compile(
    r"/etc/apt/(?:sources\.list|trusted\.gpg|apt\.conf|auth\.conf|preferences)(?![\w.\-/])"
    r"|(?:/etc/apt/(?:sources\.list|trusted\.gpg|apt\.conf|auth\.conf|preferences)\.d"
    r"|/etc/apt/keyrings|/usr/share/keyrings)(?:/[^\s\"';|&)\]]*)?(?![\w.\-])"
)
#: `apt-key add` writes this keyring, whatever key file it names, unless --keyring names another.
_APT_KEY_ADD = re.compile(r"\bapt-key\s(?:.*\s)?add(?=\s|$)", re.DOTALL)
_APT_KEY_RING = "/etc/apt/trusted.gpg"
#: An apt command that reads the configured repos: the verb is the first word after its options.
#: purge, remove, autoremove and clean read none.
_APT_CALL = re.compile(r"\bapt(?:-get)?\s+")
_APT_READ_VERBS = frozenset(
    [
        "update",
        "install",
        "reinstall",
        "upgrade",
        "dist-upgrade",
        "full-upgrade",
        "build-dep",
        "source",
        "download",
        "satisfy",
    ]
)
#: The only options this check lets take the next word as their value. apt has others, so a read
#: after one of those can be missed.
_APT_VALUED_OPTIONS = frozenset({"-o", "-c", "-t"})
_RM = re.compile(r"rm\s")
#: A Dockerfile heredoc ends its instruction's first line, so what this parser sees after it is not
#: what BuildKit runs. Such a RUN is refused rather than read.
_HEREDOC = re.compile(r"<<-?\s*['\"]?\w")


def _reads_apt_repos(command: str) -> bool:
    """Whether a listed read verb follows an apt call, past the option words this check knows. A
    False is not proof that nothing is read: it misses at least ``--target-release stable
    install``, ``--option A=b install``, ``-yt stable install`` and quoted values with spaces.
    """
    for call in _APT_CALL.finditer(command):
        previous = ""
        for word in command[call.end() :].split():
            if word in _APT_READ_VERBS:
                return True
            is_option = len(word) > 1 and word.startswith("-")
            if not is_option and previous not in _APT_VALUED_OPTIONS:
                break
            previous = word
    return False


def _apt_paths_written(command: str) -> list[str]:
    """Every apt configuration path a command names outside an rm, and apt-key's own keyring."""
    if _RM.match(command):
        return []
    paths: list[str] = _APT_CONFIG_PATH.findall(command)
    if _APT_KEY_ADD.search(command) and "--keyring" not in command:
        paths.append(_APT_KEY_RING)
    return paths


def _copy_destination(instruction: str) -> str | None:
    """Where a COPY or ADD writes; None for any other instruction."""
    if not re.match(r"(?:COPY|ADD)\s", instruction, re.IGNORECASE):
        return None
    body = _after_flags(instruction.split(None, 1)[1])
    if body.startswith("["):
        with contextlib.suppress(ValueError):
            parsed = json.loads(body)
            if isinstance(parsed, list) and parsed:
                return posixpath.normpath(str(parsed[-1]))
    return posixpath.normpath(body.split()[-1])


def _apt_config(text: str) -> tuple[list[str], list[str]]:
    """The apt configuration the build writes, and what of it outlives the RUN that writes it.

    A path counts as removed only by an rm later in its RUN than both the write and the RUN's last
    apt read. A removal in a LATER RUN still leaves the file in an earlier layer, and a COPY or ADD
    into apt's configuration, or into a directory above it such as `/` or `/etc`, makes a layer no
    RUN can clean, so each of those is left.
    """
    written: list[str] = []
    left: list[str] = []
    for line in _instructions(text):
        if (copied := _copy_destination(line)) is not None:
            above = copied.rstrip("/") + "/"
            if any(
                copied == r or r.startswith(above) or copied.startswith(r + "/")
                for r in _APT_CONFIG_ROOTS
            ):
                written.append(copied)
                left.append(copied)
            continue
        commands = _run_commands(line)
        if commands and _HEREDOC.search(line):
            left.append(f"a heredoc RUN this check cannot read: {line!r}")
            continue
        last_read = max((i for i, c in enumerate(commands) if _reads_apt_repos(c)), default=-1)
        for i, command in enumerate(commands):
            for path in _apt_paths_written(command):
                written.append(path)
                after = commands[max(i, last_read) + 1 :]
                if not any(_RM.match(d) and path in _APT_CONFIG_PATH.findall(d) for d in after):
                    left.append(path)
    return written, left


def _apt_config_left_behind(text: str) -> list[str]:
    return _apt_config(text)[1]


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
    # A removal before the write, and a second write after the removal.
    assert _apt_config_left_behind(f"RUN rm -f {_MS_LIST} && curl -o {_MS_LIST} x\n") == [_MS_LIST]
    rewritten = (
        f"RUN curl -o {_MS_LIST} x && apt-get update && rm -f {_MS_LIST} && cp y {_MS_LIST}\n"
    )
    assert _apt_config_left_behind(rewritten) == [_MS_LIST]
    # The single-file sources list and apt-key's keyring, which a repo is often added through.
    appended = "RUN echo 'deb https://x bookworm main' >> /etc/apt/sources.list && apt-get update\n"
    assert _apt_config_left_behind(appended) == ["/etc/apt/sources.list"]
    assert _apt_config_left_behind("RUN curl x | apt-key add - && apt-get update\n") == [
        _APT_KEY_RING
    ]
    # A COPY or ADD into apt's configuration, which no RUN can remove from its layer.
    copied = "COPY prod.list /etc/apt/sources.list.d/\nADD https://x/k.asc /etc/apt/trusted.gpg.d/k.asc\n"
    assert _apt_config_left_behind(copied) == [
        "/etc/apt/sources.list.d",
        "/etc/apt/trusted.gpg.d/k.asc",
    ]
    assert _apt_config_left_behind("COPY rootfs/ /\nCOPY etc/ /etc/\nCOPY . /src\n") == [
        "/",
        "/etc",
    ]
    # apt-key's keyring though the command names its source key; the single-file apt.conf and
    # auth.conf; and a fragment directory named as a copy target.
    named_key = "RUN apt-key add /usr/share/keyrings/k.gpg && apt-get update && rm -f /usr/share/keyrings/k.gpg\n"
    assert _apt_config_left_behind(named_key) == [_APT_KEY_RING]
    for single in ("/etc/apt/apt.conf", "/etc/apt/auth.conf", "/etc/apt/preferences"):
        assert _apt_config_left_behind(f"RUN echo x > {single} && apt-get update\n") == [single]
    into_dir = "RUN cp /tmp/k.list /etc/apt/sources.list.d/ && apt-get update\n"
    assert _apt_config_left_behind(into_dir) == ["/etc/apt/sources.list.d/"]
    # A heredoc RUN, whose body this parser cannot read.
    assert len(_apt_config_left_behind(f"RUN <<EOT\ncurl -o {_MS_LIST} x\nEOT\n")) == 1
    # A read after the removal, and a purge whose package name holds a read verb.
    late_read = (
        f"RUN curl -o {_MS_LIST} x && apt-get update && rm -f {_MS_LIST} && apt-get build-dep y\n"
    )
    purge = f"RUN curl -o {_MS_LIST} x && apt-get update && rm -f {_MS_LIST} && apt-get purge -y install-info\n"
    assert _apt_config_left_behind(late_read) == [_MS_LIST]
    assert _apt_config_left_behind(purge) == []
    # A clean RUN whose list line names its key as `[signed-by=...]`.
    signed = (
        "RUN echo 'deb [signed-by=/usr/share/keyrings/k.gpg] https://x bookworm main' > /etc/apt/sources.list.d/k.list"
        " && curl k | gpg --dearmor -o /usr/share/keyrings/k.gpg && apt-get -o A=b install -y x"
        " && rm -f /etc/apt/sources.list.d/k.list /usr/share/keyrings/k.gpg\n"
    )
    assert _apt_config_left_behind(signed) == []


def test_no_image_keeps_a_configured_third_party_apt_repo() -> None:
    written, left = _apt_config(_DOCKERFILE.read_text(encoding="utf-8"))
    assert {_MS_KEY, _MS_LIST} <= set(written), (
        f"the parser no longer sees the Microsoft key and list being written ({written}), so the "
        f"check below may be vacuous; update {_MS_KEY} / {_MS_LIST} here if they moved"
    )
    assert not left, (
        f"{left} outlive the RUN that writes them. Remove each with rm in the same RUN, after its "
        f"last apt-get update or install, so the image keeps no configured repo (BACKLOG #6181)."
    )


def test_which_apt_commands_count_as_reads() -> None:
    """The old expression's matches grew exponentially on repeated ``-c`` (CodeQL ``py/redos``).

    These cases pin only the commands listed here, and that the long call returns. They do not
    cover every verb or option.
    """
    assert not _reads_apt_repos("apt " + "-c " * 5000 + "x")
    for read in (
        "apt-get -o Dpkg::Use-Pty=0 -y install x",
        "apt -t stable update",
        "apt-get -c -c update",
    ):
        assert _reads_apt_repos(read), read
    for other in ("apt-get clean", "apt-get foo install x", "apt-get -y foo update"):
        assert not _reads_apt_repos(other), other


_STORE_DIR = "/var/lib/mefor"
#: Options of chmod, mkdir and install that take the next word as their value.
_VALUED_OPTIONS = frozenset({"-o", "-g", "-t", "-S", "--owner", "--group", "--suffix"})


def _words(command: str) -> list[str]:
    """A command's words as the shell reads its quotes; split at blanks if they are unbalanced."""
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def _is_owner_only(mode: str) -> bool:
    """Whether a mode is the absolute octal 0700. A symbolic mode is not read, so it counts as
    another mode, and so does `+700`, which GNU chmod reads as bits to ADD."""
    return re.fullmatch(r"0*700", mode) is not None


def _store_dir_op(command: str) -> tuple[bool, str | None]:
    """Whether a command makes the store directory, and the mode it gives it (None for none).

    `mkdir` and `install -d` make it. `chmod`, `mkdir -m` and `install -d -m` set its mode, and an
    `install -d` with no -m sets 0755. A recursive chmod of a directory above it reaches it too.
    """
    words = _words(command)
    program = posixpath.basename(words[0]) if words else ""
    if program not in {"chmod", "mkdir", "install"}:
        return False, None
    mode: str | None = None
    recursive = directory = False
    operands: list[str] = []
    args = iter(words[1:])
    for word in args:
        if word in ("-m", "--mode"):
            mode = next(args, "")
        elif word.startswith("--mode="):
            mode = word.partition("=")[2]
        elif word in _VALUED_OPTIONS:
            next(args, None)
        elif word in ("--recursive", "--directory"):
            recursive = recursive or word == "--recursive"
            directory = directory or word == "--directory"
        elif word.startswith("-") and len(word) > 1 and not word.startswith("--"):
            recursive = recursive or "R" in word
            directory = directory or "d" in word
        else:
            operands.append(word)
    if program == "install" and not directory:
        return False, None
    if program == "chmod":
        mode = operands.pop(0) if operands else ""
    elif program == "install" and mode is None:
        mode = "755"
    above = recursive and program == "chmod"

    def reaches(arg: str) -> bool:
        path = posixpath.normpath(arg)
        return path == _STORE_DIR or (above and _STORE_DIR.startswith(path.rstrip("/") + "/"))

    if not any(reaches(a) for a in operands):
        return False, None
    return program != "chmod", mode


def _store_dir_mode_faults(text: str) -> list[str]:
    """Why the store directory would not end owner-only; empty when it does.

    Every RUN that makes the directory must make it 0700 there or later in that same RUN, and no
    command anywhere may give it another mode.
    """
    faults: list[str] = []
    made = False
    for line in _instructions(text):
        commands = _run_commands(line)
        if commands and _HEREDOC.search(line):
            faults.append(f"{line!r} is a heredoc RUN this check cannot read")
            continue
        ops = [_store_dir_op(c) for c in commands]
        for i, (makes, mode) in enumerate(ops):
            if makes:
                made = True
                if not any(m is not None and _is_owner_only(m) for _, m in ops[i:]):
                    faults.append(f"{line!r} makes {_STORE_DIR} without making it 0700 after")
            if mode is not None and not _is_owner_only(mode):
                faults.append(f"{commands[i]!r} gives {_STORE_DIR} a mode other than 0700")
    if not made:
        faults.append(f"no RUN makes {_STORE_DIR}, so this check examined nothing")
    return faults


def _store_paths(text: str) -> list[str]:
    """Every value an ENV instruction gives MEFOR_STORE_PATH; a comment is not an instruction."""
    return [
        m.group(1).strip("\"'")
        for i in _instructions(text)
        if re.match(r"ENV\s", i, re.IGNORECASE)
        for m in re.finditer(r"(?:^|\s)MEFOR_STORE_PATH=(\S+)", i[3:])
    ]


def _with_chmod(mode: str | None) -> str:
    """runtime-base's user step, with `chmod <mode>` on the store directory after the chown."""
    lock = "" if mode is None else f" \\\n && chmod {mode} {_STORE_DIR}"
    return f"""\
FROM python-base AS runtime-base
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin mefor \\
 && mkdir -p {_STORE_DIR} /config \\
 && chown -R 10001:10001 {_STORE_DIR}{lock}
WORKDIR {_STORE_DIR}
"""


#: runtime-base's user step as it was before BACKLOG #6181: the directory keeps mkdir's 0755.
_PRE_FIX_STORE = _with_chmod(None)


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
    # Widened through a quoted path, a full program path, a trailing `/.`, a recursive chmod of a
    # directory above it, `install -d` with and without -m, and a heredoc RUN.
    for wider in (
        f'chmod 0755 "{_STORE_DIR}"',
        f"/bin/chmod 755 {_STORE_DIR}",
        f"chmod +700 {_STORE_DIR}",
        f"chmod 755 {_STORE_DIR}/.",
        "chmod -R 755 /var/lib",
        f"install -d -m 0755 {_STORE_DIR}",
        f"install -d {_STORE_DIR}",
    ):
        faults = _store_dir_mode_faults(fixed + f"RUN {wider}\n")
        assert any("a mode other than 0700" in f for f in faults), (wider, faults)
    assert len(_store_dir_mode_faults(fixed + f"RUN <<EOT\nchmod 0755 {_STORE_DIR}\nEOT\n")) == 1
    # Not widened: a chmod of a sibling path, and a recursive chmod below it.
    for narrower in (f"chmod 0755 {_STORE_DIR}x", f"chmod -R 0750 {_STORE_DIR}/out"):
        assert _store_dir_mode_faults(fixed + f"RUN {narrower}\n") == [], narrower
    # Made owner-only by the command that makes it.
    assert _store_dir_mode_faults(f"RUN mkdir -m 0700 -p {_STORE_DIR}\n") == []
    assert _store_dir_mode_faults(f"RUN install -d -o 10001 -m 700 {_STORE_DIR}\n") == []
    # A shell-form `[` test whose body also parses as JSON is read as shell, not raised on.
    assert _run_commands("RUN [ 1 ]") == ["[ 1 ]"]
    # The store path is read from the ENV instruction, never from a comment.
    moved = f"# MEFOR_STORE_PATH={_STORE_DIR}/x.db\nENV A=1 \\\n    MEFOR_STORE_PATH=/data/x.db\n"
    assert _store_paths(moved) == ["/data/x.db"]


def test_the_store_directory_is_owner_only() -> None:
    text = _DOCKERFILE.read_text(encoding="utf-8")
    stores = _store_paths(text)
    assert stores and all(posixpath.dirname(p) == _STORE_DIR for p in stores), (
        f"the image keeps its store at {stores}, not under {_STORE_DIR}; move this test with it"
    )
    faults = _store_dir_mode_faults(text)
    assert not faults, f"{faults}: the store directory must stay owner-only (BACKLOG #6181)"
