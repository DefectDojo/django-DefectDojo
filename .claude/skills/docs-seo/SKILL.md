---
name: docs-seo
description: "Keep the Open Source and shared pages of docs.defectdojo.com findable in search: page moves and renames with aliases, links to current URLs instead of old /en/ or alias URLs, unique titles and descriptions (parser pages included), and doc links from the app and README. Use when moving, renaming, splitting, merging or deleting a page under docs/content, writing a new docs or parser page, changing a docs link in dojo/templates, dojo/settings or README.md, reviewing a PR that does any of these, or when someone brings Search Console data about the docs."
---

# Docs search health (django-DefectDojo `docs/`)

The 2026 docs restructure moved most pages off `/en/...`. The old URLs still resolve, but the old
pages lost about 3K clicks over six months and branded queries slipped ("defectdojo scan types"
went from position 2.7 to 30). This skill stops the next move from doing the same.

The site itself (theme, layouts, config, menus, robots and sitemaps) and the Pro pages live in
DefectDojo-Inc/dojo-pro-docs, which has the same skill with a full-site audit (`scripts/audit_site.py`). This
repo holds the Open Source and shared pages, mounted into that site at the same paths. The page
check is `scripts/docs_check_page_urls.py` here and `scripts/check_page_urls.py` there, the same
file; keep the two in step.

## How the site redirects

docs.defectdojo.com is served by GitHub Pages, which cannot send a 301. An `aliases:` entry becomes
an HTML page that returns 200 with an instant meta refresh and a canonical link to the target.
Google reads that as a permanent redirect, but more slowly than a 301, so every redirect we avoid
helps:

- every old URL has one alias, on the page that replaces it;
- an alias points straight at a real page, never at another alias;
- nothing links to an alias: links go to the page's current path.

## Before you move, rename, split or delete a page

1. **Note the old URL.** `docs/content/a/b/page.md` serves `/a/b/page/`, `_index.md` serves
   `/a/b/`, and `url:` or `slug:` in front matter override it.
2. **Add it to `aliases:` on the replacing page**, and copy across the aliases the old page already
   had. A page's aliases go with it, or those URLs 404.
3. **Point it at the closest page**: the old Open Source Jira URL goes to the Open Source Jira page,
   not a section index.
4. **Update every link to the old URL**: `git grep '<old path>' -- docs dojo README.md readme-docs`,
   and tell the dojo-pro-docs side if a Pro page links it.
5. **Run the check** (CI runs it too, in "Docs: Dry Run Production Deployment") and paste its
   output into the PR:

```bash
python3 scripts/docs_check_page_urls.py --base origin/dev
```

It fails on a moved page (translations included: `Name.de.md` serves `/de/...`) whose old URL has no
alias, an alias that is another page's URL, an alias two pages list, or a new link to an old URL
(markdown, reference-style or HTML `href`). It warns on a missing `description:` or an `Index` title
on an English page the branch adds or whose front matter it changes. `--all` checks every page. It
sees only this repo's aliases, so a link to a URL only dojo-pro-docs aliases (a Pro page's old URL)
passes here; the full-site audit in dojo-pro-docs catches those. In 2026-12, 125 parser pages linked
the hashcode explanation through `/en/working_with_findings/...`, and 394 pages had no description.
A page that moves to the DefectDojo Pro docs repository (it became Pro-owned) gets its alias there,
which this check cannot see: list its old content path in `docs/.pages-moved-out` and the move only
warns. Links inside fenced code blocks are examples and are not checked.

The docs preview here (`cd docs && npm run dev`) builds the aliases too: open the old URL in it to
see where it lands.

## Titles and descriptions

Search results show the page's `<title>` (`title` + ` | DefectDojo Documentation`, or
`seo.title` in full) and its description (`seo.description`, else `description`, else the site
default "Documentation for DefectDojo").

- **Give every page a `description:`** of 120 to 160 characters saying what the reader can do,
  with the words people search for. Parser pages: name the tool and the format ("Import Trivy JSON
  scan results into DefectDojo").
- **A title that names the topic.** Never `Index` (`supported_tools/_index.md` was titled "Index" while
  Search Console showed the Supported tools page down about 45% in impressions), no emoji.
- **No two English pages share a search title.** The site's title template (in dojo-pro-docs,
  `layouts/_partials/seo/title.html`) already appends " (Pro)" or " (Open Source)" to the `<title>`
  of every page with `audience:` set, and " (File Import)" or " (API Import)" to an English parser
  page whose title another page shares. Never put the edition in `title:` (CI refuses it). For any
  other clash, such as a section `_index.md` and the page inside it with the same title, give one a
  `seo.title`, which is the whole `<title>`:

  ```yaml
  title: "Questionnaires"
  seo:
    title: "Questionnaires Overview (Open Source) | DefectDojo Documentation"
  ```

- **One page per topic.** Before writing a new page, look for an existing one on the topic and
  extend it, or make the new one clearly narrower and link the two.

## Links from the app and the README

The app and the GitHub README send a lot of readers, and search engines, to the docs. Link the
current page path, never `/en/...`, and link the edition's own page: in 2026-12 the README linked
`/en/open_source/api-v2-docs/`, which returned **404**, and the Open-Source import forms
(`dojo/templates/dojo/add_tests.html`, `import_scan_results.html`) linked an old URL that landed on
the **Pro** import page instead of `/import_data/import_scan_files/os__import_scan_ui/`.

"Docs: links from the app" (`docs_links_in_app.yml`) refuses a new one on every pull request.
Find them with `git grep -n 'docs.defectdojo.com/en/' -- . ':!docs' ':!unittests'`. Leave
`dojo/api_v3/errors.py` alone: it builds problem `type` URIs from
`/en/api/api-v3-alpha-docs/#error-`, which API clients may match on, so it changes only with the
API owners.

Check a link with
`curl -s https://docs.defectdojo.com<path> | grep -oE 'http-equiv=refresh[^>]*|<title>[^<]*'`:
a refresh means it is an alias; link its target instead.

## Reviewing a docs PR

Add these to the review-pr attempts when a PR touches `docs/content`: run `scripts/docs_check_page_urls.py`
against the PR head; for every renamed or deleted file confirm the old URL is an alias on the
replacement; confirm each new or retitled page has its own `description:` and a title no other page
uses.
