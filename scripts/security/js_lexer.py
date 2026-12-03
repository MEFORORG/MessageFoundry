# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A small string-aware JavaScript/TypeScript comment blanker, shared by the tests and the gates.

Moved here from ``tests/test_browser_storage_doc_drift.py`` (BACKLOG #5578) so the crypto inventory
gate's JS/TS arms can read the same code view the doc-drift probes do. A line-based stripper that
tracked block state, tried while building #5578 and never merged, read a ``/*`` that began a line
inside a template literal as a block comment and hid real code up to the next ``*/`` anywhere in the
file. A lexer that skips string, template and regex literals does not.

Its consumers want opposite safe directions. The doc-drift probes need a comment mention NOT to
count (BACKLOG #2056: ``app.js`` names ``localStorage`` in comments, so a raw scan stayed True after
the real storage calls were deleted). The crypto gate needs a misread NOT to hide code, so it unions
this view with its per-line view rather than tuning the lexer toward keeping text, and reads the
verdict :func:`strict_verdicts` gives to judge each token only this view finds.
"""

from __future__ import annotations

import re

#: Characters after which a ``/`` opens a regex literal rather than dividing.
_REGEX_OPENERS = frozenset("(,=:[!&|?{};+-*%<>~^")
#: Keywords after which a ``/`` opens a regex literal too (``return /x/.test(s)``).
_REGEX_KEYWORDS = frozenset(
    {
        "return",
        "typeof",
        "case",
        "do",
        "else",
        "in",
        "of",
        "void",
        "delete",
        "throw",
        "new",
        "yield",
        "await",
        "default",
        "instanceof",
    }
)


#: The verdict :func:`classify_js` gives each character: code, a literal's text on the line the
#: literal opens on, a literal's text on a later line (a template literal, or a string continued by
#: a backslash), or a comment.
CODE, LITERAL, CONTINUED, COMMENT = "c", "l", "t", "#"


def blank_js_comments(source: str) -> str:
    """``source`` with every JavaScript comment blanked to spaces; string literals are kept.

    A small scanner, not a parser: it skips quoted strings, template literals and regex literals (a ``/``
    after an operator, an opening bracket or a keyword such as ``return``) so a ``//`` inside one is
    not read as a comment. A template literal's ``${}`` holes are treated as string. A quote with no
    closing quote on its line ends at the newline, so one misread cannot run to the end of the file.
    Newlines are kept, so line numbers hold.
    """
    return _scan(source, with_verdicts=False, holes=False)[0]


def classify_js(source: str) -> tuple[str, str]:
    """``(blanked, verdicts)``: :func:`blank_js_comments`'s text, and beside it one verdict per
    character of ``source``: :data:`CODE`, :data:`LITERAL` (inside a string, template or regex
    literal, its delimiters included, on the line it opens on), :data:`CONTINUED` (the same, on a
    later line) or :data:`COMMENT`. A newline is kept as itself in both, so the two split into the
    same lines. The crypto inventory gate reads the verdict at a match's first character, as
    :func:`strict_verdicts` combines it (BACKLOG #5578)."""
    return _scan(source, with_verdicts=True, holes=False)


def template_verdicts(source: str) -> str:
    """A second verdict per character of ``source``, from a scan that differs from
    :func:`classify_js`'s in two ways (BACKLOG #5578). A template literal's ``${}`` holes are
    scanned as code up to the ``}`` that balances their ``{``, nested templates included. A regex
    read with no closing ``/`` on its line that would swallow an unescaped backtick is read as a
    division instead, so the backtick opens its template (a TypeScript ``x! / y``)."""
    return _scan(source, with_verdicts=True, holes=True)[1]


def strict_verdicts(first: str, second: str) -> str:
    """One verdict per character from two verdict strings of one source (:func:`classify_js`'s and
    :func:`template_verdicts`'s): :data:`CODE` only where both say so, and :data:`CODE` or
    :data:`LITERAL` only where both say one of those. So the second scan can only withhold a
    verdict the first gives, never give one it withholds."""
    if first == second:
        return first
    both = (CODE, LITERAL)

    def combined(a: str, b: str) -> str:
        return "".join(
            x if x == y else LITERAL if x in both and y in both else CONTINUED
            for x, y in zip(a, b, strict=True)
        )

    # The two agree on most of a source, so compare a slice at a time and character by character
    # only where a slice differs. Slices, not lines, so a minified file gains too.
    out: list[str] = []
    for i in range(0, max(len(first), len(second)), 256):
        a, b = first[i : i + 256], second[i : i + 256]
        out.append(a if a == b else combined(a, b))
    return "".join(out)


def classify_strict(source: str) -> tuple[str, str]:
    """``(blanked, verdicts)`` as :func:`classify_js` gives them, the verdicts combined with
    :func:`template_verdicts`'s by :func:`strict_verdicts`. Both differences between the two scans
    need a backtick in the source, so without one the second scan is skipped; a third difference
    that does not need one must drop that test."""
    blanked, verdicts = classify_js(source)
    if "`" in source:
        verdicts = strict_verdicts(verdicts, template_verdicts(source))
    return blanked, verdicts


def _raw_backtick(source: str, start: int, end: int) -> bool:
    """Whether ``source[start:end]`` holds a backtick no backslash escapes."""
    i, end = start, min(end, len(source))
    while i < end:
        if source[i] == "\\":
            i += 2
            continue
        if source[i] == "`":
            return True
        i += 1
    return False


#: A run of plain code: no character in it opens or closes a literal, a comment or a ``${}`` hole.
#: A brace matters only inside a hole, which its depth closes.
_RUN = re.compile(r"[^'\"`/]*+")
_HOLE_RUN = re.compile(r"[^'\"`/{}]*+")
#: The text a quote opens, up to its closing quote, or for ``'`` and ``"`` up to the newline that
#: ends it unclosed. A backslash takes the next character with it, a newline included.
_QUOTED_TEXT = {
    "'": re.compile(r"[^'\\\n]*+(?:\\[\s\S]?+[^'\\\n]*+)*+"),
    '"': re.compile(r'[^"\\\n]*+(?:\\[\s\S]?+[^"\\\n]*+)*+'),
    "`": re.compile(r"[^`\\]*+(?:\\[\s\S]?+[^`\\]*+)*+"),
}
#: Template text up to its closing backtick or the ``${`` that opens a hole.
_TEMPLATE_TEXT = re.compile(r"[^`\\$]*+(?:(?:\\[\s\S]?+|\$(?!\{))[^`\\$]*+)*+")


def _past(pattern: re.Pattern[str], source: str, start: int) -> int:
    """Where ``pattern``, which can match nothing, stops when it starts at ``start``."""
    match = pattern.match(source, start)
    return match.end() if match else start


def _last_token(source: str, start: int, end: int) -> str:
    """What a ``/`` after the code run ``source[start:end]`` follows: the run's last word, or the
    character it ends on, ignoring trailing space. ``""`` when the run is all space."""
    while end > start and source[end - 1].isspace():
        end -= 1
    first = end
    while first > start and (source[first - 1].isalnum() or source[first - 1] in "_$"):
        first -= 1
    if first == end:
        return source[end - 1] if end > start else ""
    # A property named like a keyword (``obj.in``) is an operand, so a / after it divides.
    return "x" if first and source[first - 1] == "." else source[first:end]


def _scan(source: str, *, with_verdicts: bool, holes: bool) -> tuple[str, str]:
    """The scanner behind every entry point. ``with_verdicts=False`` skips building the verdict
    string, which :func:`blank_js_comments` would only discard; ``holes`` turns on the two
    differences :func:`template_verdicts` names."""
    out: list[str] = []
    verdicts: list[str] = []
    i, n = 0, len(source)
    prev = ""
    #: One entry per open ``${}`` hole, innermost last: ``[brace depth inside it, index of the
    #: template's opening backtick]``. Only ``holes`` fills it.
    open_holes: list[list[int]] = []

    def emit(text: str, kind: str, first: str | None = None) -> None:
        head = first or kind
        if "\n" not in text:  # almost every segment: one run of one verdict
            out.append(" " * len(text) if kind == COMMENT else text)
            if with_verdicts:
                verdicts.append(head * len(text))
            return
        lines = text.split("\n")
        out.append("\n".join(" " * len(p) for p in lines) if kind == COMMENT else text)
        if with_verdicts:
            later = CONTINUED if kind == LITERAL else kind
            verdicts.append("\n".join([head * len(lines[0]), *(later * len(p) for p in lines[1:])]))

    def template_text(start: int) -> tuple[int, bool]:
        """Template text from ``start``: ``(end, opens_hole)``, ``end`` just past the closing
        backtick or the ``${`` that opens a hole, or the end of the source."""
        j = _past(_TEMPLATE_TEXT, source, start)
        if source[j : j + 1] == "`":
            return j + 1, False
        return (j + 2, True) if j < n else (n, False)

    while i < n:
        # Everything up to the next character that can open or close something is one run of code.
        end = _past(_HOLE_RUN if open_holes else _RUN, source, i)
        if end > i:
            emit(source[i:end], CODE)
            prev = _last_token(source, i, end) or prev
            i = end
            continue
        char, nxt = source[i], source[i + 1 : i + 2]
        end = i + 1
        kind = CODE
        closes_hole = holes and char == "}" and bool(open_holes) and open_holes[-1][0] == 0
        if holes and (char == "`" or closes_hole):
            # A template literal, or its text resumed after a ``${}`` hole closes.
            opened = open_holes.pop()[1] if closes_hole else i
            end, opens_hole = template_text(i + 1)
            later_line = source.find("\n", opened, i) != -1
            emit(source[i:end], LITERAL, CONTINUED if later_line else None)
            if opens_hole:
                open_holes.append([0, opened])
                prev = "{"
            else:
                prev = "`"
            i = end
            continue
        if open_holes and char in "{}":
            open_holes[-1][0] += 1 if char == "{" else -1
        if char in "'\"`":
            kind = LITERAL
            end = _past(_QUOTED_TEXT[char], source, end) + 1
        elif char == "/" and nxt in ("/", "*"):
            close = source.find("\n" if nxt == "/" else "*/", i + 2)
            end = n if close == -1 else close + (0 if nxt == "/" else 2)
            emit(source[i:end], COMMENT)
            i = end
            continue
        elif char == "/" and (not prev or prev in _REGEX_OPENERS or prev in _REGEX_KEYWORDS):
            kind = LITERAL
            in_class = False
            while end < n and source[end] != "\n":
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == "/" and not in_class:
                    break
                if source[end] == "[":
                    in_class = True
                elif source[end] == "]":
                    in_class = False
                end += 1
            if holes and source[end : end + 1] != "/" and _raw_backtick(source, i + 1, end):
                # No closing ``/`` on the line, so the regex was a misread division, and the
                # backtick it would swallow may open a template: read the ``/`` as division.
                kind, end = CODE, i
            end += 1
        emit(source[i:end], kind)
        prev = char
        i = end
    return "".join(out), "".join(verdicts)
