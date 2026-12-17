#!/usr/bin/env python3
"""
Check a docs change for the URL and search mistakes that cost docs.defectdojo.com traffic.

    python3 scripts/docs_check_page_urls.py [--content <dir>] [--base origin/dev] [--all]

Run it from the repo root. --content defaults to `content` (dojo-pro-docs) or `docs/content`
(django-DefectDojo), whichever exists. It looks at the pages, translations included, that the
branch changed since it left --base (or every page with --all) and reports:

  moved      a page renamed or deleted whose old URL is in no page's `aliases:` (the old URL
             starts to 404 and its search ranking is lost). A translation (Name.de.md) is
             served under /de/, and its aliases carry that prefix themselves.
  chain      an alias that is the URL of another page (two pages claim one URL)
  duplicate  an alias two pages list (only one of them gets it)
  old-link   a link (markdown, reference-style or HTML href; absolute, relative or
             https://docs.defectdojo.com/...) to a URL that is now only an alias, instead of
             the page's current path, so every click goes through a redirect. A /en/... URL
             neither a page nor an alias here only warns: it may be the other repo's.
  title      an English page with a `title:` of "Index" or "_index", or no title
  desc       an English page with no `description:` (search results show the site default
             "Documentation for DefectDojo")

A page moved to the other docs repository is listed in .pages-moved-out beside the content
directory (content-relative, one per line); its alias lives there, so its move only warns. Links
inside fenced code blocks are examples and are not checked.

Exit 1 on moved, chain, duplicate, or old-link in changed lines. title and desc are warnings,
and without --all only for pages the branch adds or whose front matter it changes. Nothing is
written. Same file in dojo-pro-docs (scripts/check_page_urls.py, run by ci.yml) and
django-DefectDojo (scripts/docs_check_page_urls.py, run by validate_docs_build.yml); keep the
two in step.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urljoin

LANGS = ("de", "es", "fr", "it", "ja", "pt-br", "zh-hans")
FRONT = re.compile(r"\A---\n(.*?)\n---(?:\n|\Z)", re.DOTALL)
# A link to a site page: absolute (/a/b/), relative (../b/), or a full docs.defectdojo.com URL,
# written as a markdown link, a reference definition ([x]: /a/b/), or an HTML href.
TARGET = r"((?:https?://docs\.defectdojo\.com)?/[^)\s\"'>]*|\.\.?/[^)\s\"'>]*)"
LINK = re.compile(
    rf"\]\(\s*<?{TARGET}"  # [text](target)
    rf"|^\s{{0,3}}\[[^\]]+\]:\s*<?{TARGET}"  # [ref]: target
    rf"|\bhref\s*=\s*[\"']?{TARGET}",  # <a href="target">
    re.IGNORECASE,
)
ASSET = re.compile(r"\.(png|jpe?g|gif|svg|webp|pdf|zip|json|xml|txt|ya?ml)(#.*)?$", re.IGNORECASE)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout  # noqa: S607 - git from PATH, like the repo's other scripts


def lang_of(path: str) -> str | None:
    """The docs language of a translation (Name.de.md), None for an English page."""
    return next((lang for lang in LANGS if path.endswith(f".{lang}.md")), None)


def is_english(path: str) -> bool:
    return path.endswith(".md") and lang_of(path) is None


def front(text: str) -> str:
    m = FRONT.match(text)
    return m.group(1) if m else ""


def scalar(fm: str, key: str) -> str | None:
    m = re.search(rf"^{key}:\s*(.*)$", fm, re.MULTILINE)
    return m.group(1).strip().strip("\"'") if m else None


def aliases(fm: str) -> list[str]:
    # A block list may hold blank and comment lines between its items.
    m = re.search(r"^aliases:[ \t]*(\[.*?\])?[ \t]*$((?:\n(?:[ \t]*-[ \t]*.*|[ \t]*#.*|[ \t]*))*)", fm, re.MULTILINE)
    if not m:
        return []
    if m.group(1):
        items = re.findall(r"[\"']?([^,\"'\[\]]+)[\"']?", m.group(1))
    else:
        items = re.findall(r"^[ \t]*-[ \t]*(.*?)(?:[ \t]+#.*)?$", m.group(2), re.MULTILINE)
    return [norm(i.strip().strip("\"'")) for i in items if i.strip()]


def norm(url: str) -> str:
    url = re.sub(r"^https?://docs\.defectdojo\.com", "", url.strip()).split("#")[0].split("?")[0]
    if not url.startswith("/"):
        url = "/" + url
    if not url.endswith("/"):
        url += "/"
    return url.lower()


def has_description(fm: str) -> bool:
    """A non-empty `description:`, or a non-empty `seo:` `description:` (which Hugo's SEO partial prefers)."""
    if scalar(fm, "description"):
        return True
    return re.search(r"^[ \t]+description:[ \t]*[\"']?[^\"'\s#]", fm, re.MULTILINE) is not None


def fenced_lines(text: str) -> set[int]:
    """Line numbers inside fenced code blocks, where a link is an example, not a link."""
    inside, fence, nums = False, "", set()
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^[ \t]*(`{3,}|~{3,})", line)
        if m and (not inside or (m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence))):
            inside, fence = not inside, m.group(1)
            nums.add(n)
        elif inside:
            nums.add(n)
    return nums


def moved_out(top: Path, content: Path) -> set[str]:
    """
    Pages moved to the other docs repository, listed (content-relative, one per line) in
    .pages-moved-out beside the content directory. Their old URL gets its alias there, which
    this check cannot see, so a move listed here is not an error.
    """
    f = content.parent / ".pages-moved-out"
    if not f.exists():
        return set()
    return {ln.strip() for ln in f.read_text().splitlines() if ln.strip() and not ln.lstrip().startswith("#")}


def page_url(rel: str, fm: str) -> str:
    """
    Hugo's URL for a content file: its `url:` if set, else its path (with `slug:` for the last
    part), under /<lang>/ for a translation. (No translation sets `url:` today; one that does is
    taken as written.)
    """
    if scalar(fm, "url"):
        return norm(scalar(fm, "url"))
    lang = lang_of(rel)
    parts = rel[: -len(f".{lang}.md" if lang else ".md")].split("/")
    if lang:
        parts.insert(0, lang)
    if parts[-1] in {"_index", "index"}:
        parts = parts[:-1]
    elif scalar(fm, "slug"):
        parts[-1] = scalar(fm, "slug")
    return norm("/".join(parts))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--content", type=Path)
    ap.add_argument("--base", default="origin/dev")
    ap.add_argument("--all", action="store_true", help="check every English page, not only the changed ones")
    args = ap.parse_args()

    content = args.content or next((Path(p) for p in ("content", "docs/content") if Path(p).is_dir()), None)
    if not content:
        sys.exit("no content/ or docs/content/ here; pass --content")
    content = content.resolve()
    top = Path(git("rev-parse", "--show-toplevel").strip())
    prefix = str(content.relative_to(top)) + "/"

    # Every page now, translations included: its URL and its aliases.
    url_of, owners = {}, {}
    for f in content.rglob("*.md"):
        rel = str(f.relative_to(content))
        fm = front(f.read_text(errors="replace"))
        url_of[rel] = page_url(rel, fm)
        for a in aliases(fm):
            owners.setdefault(a, []).append(rel)
    alias_owner = {a: rels[0] for a, rels in owners.items()}
    urls = {u: r for r, u in url_of.items()}
    # Changed lines are compared with where the branch left --base, so a branch behind --base
    # is not blamed for lines --base changed since.
    fork = git("merge-base", args.base, "HEAD").strip()

    errors, warnings = [], []

    # Pages moved or deleted since --base must keep their old URL as an alias somewhere.
    changed: set[str] = set()
    added: set[str] = set()
    elsewhere = moved_out(top, content)
    if not args.all:
        diff = git("diff", "--name-status", "-M", f"{args.base}...HEAD", "--", prefix)
        diff += git("diff", "--name-status", "-M", "HEAD", "--", prefix)  # uncommitted work too
        for line in diff.splitlines():
            status, *paths = line.split("\t")
            paths = [p[len(prefix):] for p in paths]
            if status.startswith(("R", "D")) and paths[0].endswith(".md"):
                try:
                    old_fm = front(git("show", f"{args.base}:{prefix}{paths[0]}"))
                except subprocess.CalledProcessError:
                    continue  # added and removed inside this branch
                if paths[0] in elsewhere:
                    warnings.append(f"moved: {prefix}{paths[0]} is listed in .pages-moved-out; its old URL needs an alias in the other docs repository")
                    continue
                old = page_url(paths[0], old_fm)
                if old not in alias_owner and old not in urls:
                    errors.append(f"moved: {prefix}{paths[0]} was {old}; add `- {old}` to `aliases:` of the page that replaces it")
                # the old page's own aliases must move with it
                errors.extend(
                    f"moved: {prefix}{paths[0]} carried alias {a}; copy it to the page that replaces it"
                    for a in aliases(old_fm)
                    if a not in alias_owner and a not in urls
                )
            if not status.startswith("D") and paths[-1].endswith(".md"):
                changed.add(paths[-1])
                if status.startswith(("A", "R")):
                    added.add(paths[-1])

    # Aliases that claim a live page's URL, or that two pages list. Without --all, only those
    # the branch's pages are involved in.
    def involved(*rels: str) -> bool:
        return args.all or any(r in changed for r in rels)

    for a, rels in sorted(owners.items()):
        owner = rels[0]
        if a in urls and urls[a] != owner and involved(owner, urls[a]):
            errors.append(f"chain: {prefix}{owner} lists alias {a}, which is the URL of {prefix}{urls[a]}")
        if len(set(rels)) > 1 and involved(*rels):
            errors.append(f"duplicate: alias {a} is listed by {', '.join(prefix + r for r in sorted(set(rels)))}; keep it on one page")

    for rel in sorted(url_of if args.all else changed):
        f = content / rel
        if not f.exists():
            continue
        text = f.read_text(errors="replace")
        fm = front(text)
        nums: set[int] = set()
        if not args.all:
            hunks = git("diff", "-U0", fork, "--", str(f))
            for h in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", hunks, re.MULTILINE):
                start, count = int(h.group(1)), int(h.group(2) or 1)
                nums.update(range(start, start + count))
        # Search-field warnings: English pages only (translations follow them), and without --all
        # only for a page the branch adds or whose front matter it touches.
        fm_lines = fm.count("\n") + 3  # the front matter, with its two --- lines
        if is_english(rel) and (args.all or rel in added or any(n <= fm_lines for n in nums)):
            title = scalar(fm, "title")
            if not title or title in {"Index", "_index"}:
                warnings.append(f"title: {prefix}{rel} has title {title!r}; give it a title that names the topic")
            if not has_description(fm):
                warnings.append(f"desc: {prefix}{rel} has no description; search results show the site default")
        code = fenced_lines(text)
        lines = ((n, line) for n, line in enumerate(text.splitlines(), 1) if n not in code and (args.all or n in nums))
        for n, line in lines:
            for target in (t for groups in LINK.findall(line) for t in groups if t):
                if ASSET.search(target):
                    continue
                path = norm(urljoin(url_of[rel], target)) if target.startswith(".") else norm(target)
                if path in urls:
                    continue  # a live page
                fix = alias_owner.get(path)
                if fix:
                    anchor = "#" + target.split("#", 1)[1] if "#" in target else ""
                    errors.append(f"old-link: {prefix}{rel}:{n} links {target}, an alias; link {url_of[fix]}{anchor}")
                elif path.startswith("/en/"):
                    # It may be a page or alias in the other docs repository, which this check
                    # cannot see; the site build's link check fails if it resolves nowhere.
                    warnings.append(f"old-link: {prefix}{rel}:{n} links {target}; no page or alias in this repo has it, so check it resolves in the other docs repo and link its current path")

    out = [f"warning {w}" for w in warnings] + [f"error   {e}" for e in errors]
    out.append(f"{len(errors)} errors, {len(warnings)} warnings")
    sys.stdout.write("\n".join(out) + "\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
