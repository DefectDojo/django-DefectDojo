#!/usr/bin/env python3
"""
Check a docs change for the URL and search mistakes that cost docs.defectdojo.com traffic.

    python3 scripts/docs_check_page_urls.py [--content <dir>] [--base origin/dev] [--all]

Run it from the repo root. --content defaults to `content` (dojo-pro-docs) or `docs/content`
(django-DefectDojo), whichever exists. It looks at the English pages the branch changed since
--base (or every English page with --all) and reports:

  moved      a page renamed or deleted whose old URL is in no page's `aliases:` (the old URL
             starts to 404 and its search ranking is lost)
  chain      an alias that is itself an old alias target, or a page whose own URL another page
             lists as an alias (two pages claim one URL)
  old-link   a link (absolute, relative or https://docs.defectdojo.com/...) to a URL that is now
             only an alias, or to an unknown /en/... URL, instead of the page's current path,
             so every click goes through a redirect
  title      a `title:` of "Index" or "_index", or no title
  desc       no `description:` (the page shows the site default "Documentation for DefectDojo"
             in search results)

Exit 1 on moved, chain, or old-link in changed lines; title and desc are warnings. Nothing is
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
# A markdown link to a site page: absolute (/a/b/), relative (../b/), or a full docs.defectdojo.com URL.
LINK = re.compile(r"\]\(\s*((?:https?://docs\.defectdojo\.com)?/[^)\s]*|\.\.?/[^)\s]*)")
ASSET = re.compile(r"\.(png|jpe?g|gif|svg|webp|pdf|zip|json|xml|txt|ya?ml)(#.*)?$", re.IGNORECASE)


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout  # noqa: S607 - git from PATH, like the repo's other scripts


def is_english(path: str) -> bool:
    return path.endswith(".md") and not any(path.endswith(f".{lang}.md") for lang in LANGS)


def front(text: str) -> str:
    m = FRONT.match(text)
    return m.group(1) if m else ""


def scalar(fm: str, key: str) -> str | None:
    m = re.search(rf"^{key}:\s*(.*)$", fm, re.MULTILINE)
    return m.group(1).strip().strip("\"'") if m else None


def aliases(fm: str) -> list[str]:
    m = re.search(r"^aliases:\s*(\[.*?\])?\s*$((?:\n\s*-\s*.*)*)", fm, re.MULTILINE)
    if not m:
        return []
    if m.group(1):
        items = re.findall(r"[\"']?([^,\"'\[\]]+)[\"']?", m.group(1))
    else:
        items = re.findall(r"^\s*-\s*(.*)$", m.group(2), re.MULTILINE)
    return [norm(i.strip().strip("\"'")) for i in items if i.strip()]


def norm(url: str) -> str:
    url = re.sub(r"^https?://docs\.defectdojo\.com", "", url.strip()).split("#")[0].split("?")[0]
    if not url.startswith("/"):
        url = "/" + url
    if not url.endswith("/"):
        url += "/"
    return url.lower()


def page_url(rel: str, fm: str) -> str:
    """Hugo's URL for a content file: its `url:` if set, else its path (with `slug:` for the last part)."""
    if scalar(fm, "url"):
        return norm(scalar(fm, "url"))
    parts = rel[: -len(".md")].split("/")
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

    # Every English page now: its URL and its aliases.
    url_of, alias_owner = {}, {}
    for f in content.rglob("*.md"):
        rel = str(f.relative_to(content))
        if not is_english(rel):
            continue
        fm = front(f.read_text(errors="replace"))
        url_of[rel] = page_url(rel, fm)
        for a in aliases(fm):
            alias_owner.setdefault(a, rel)
    urls = {u: r for r, u in url_of.items()}

    errors, warnings = [], []

    # Pages moved or deleted since --base must keep their old URL as an alias somewhere.
    changed: set[str] = set()
    if not args.all:
        diff = git("diff", "--name-status", "-M", f"{args.base}...HEAD", "--", prefix)
        diff += git("diff", "--name-status", "-M", "HEAD", "--", prefix)  # uncommitted work too
        for line in diff.splitlines():
            status, *paths = line.split("\t")
            paths = [p[len(prefix):] for p in paths]
            if status.startswith(("R", "D")) and is_english(paths[0]):
                try:
                    old_fm = front(git("show", f"{args.base}:{prefix}{paths[0]}"))
                except subprocess.CalledProcessError:
                    continue  # added and removed inside this branch
                old = page_url(paths[0], old_fm)
                if old not in alias_owner and old not in urls:
                    errors.append(f"moved: {prefix}{paths[0]} was {old}; add `- {old}` to `aliases:` of the page that replaces it")
                # the old page's own aliases must move with it
                errors.extend(
                    f"moved: {prefix}{paths[0]} carried alias {a}; copy it to the page that replaces it"
                    for a in aliases(old_fm)
                    if a not in alias_owner and a not in urls
                )
            if not status.startswith("D") and is_english(paths[-1]):
                changed.add(paths[-1])

    # Aliases that point at another alias, or claim a live page's URL.
    for a, owner in alias_owner.items():
        if a in urls and urls[a] != owner:
            errors.append(f"chain: {prefix}{owner} lists alias {a}, which is the URL of {prefix}{urls[a]}")

    for rel in sorted(url_of if args.all else changed):
        f = content / rel
        if not f.exists():
            continue
        text = f.read_text(errors="replace")
        fm = front(text)
        title = scalar(fm, "title")
        if not title or title in {"Index", "_index"}:
            warnings.append(f"title: {prefix}{rel} has title {title!r}; give it a title that names the topic")
        if not scalar(fm, "description") and not re.search(r"^\s+description:", fm, re.MULTILINE):
            warnings.append(f"desc: {prefix}{rel} has no description; search results show the site default")
        if args.all:
            lines = enumerate(text.splitlines(), 1)
        else:
            added = git("diff", "-U0", args.base, "--", str(f))
            nums = set()
            for h in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", added, re.MULTILINE):
                start, count = int(h.group(1)), int(h.group(2) or 1)
                nums.update(range(start, start + count))
            lines = ((n, line) for n, line in enumerate(text.splitlines(), 1) if n in nums)
        for n, line in lines:
            for target in LINK.findall(line):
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
                    errors.append(f"old-link: {prefix}{rel}:{n} links {target}; no page or alias in this repo has it (check the other docs repo)")

    out = [f"warning {w}" for w in warnings] + [f"error   {e}" for e in errors]
    out.append(f"{len(errors)} errors, {len(warnings)} warnings")
    sys.stdout.write("\n".join(out) + "\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
