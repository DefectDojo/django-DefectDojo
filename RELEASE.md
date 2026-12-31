# Releasing DefectDojo

Maintainers release DefectDojo from `dev`. This page says which branch a change goes to and what
kinds of release there are. The release steps are in
[readme-docs/RELEASING.md](readme-docs/RELEASING.md).

## The rule: PRs go to `dev`, never to `master`

- **Every PR targets `dev`**: features, fixes, docs, dependency bumps and hotfixes, however urgent.
- **`master` holds released code.** It is GitHub's default branch, so `gh pr create` and the web
  page propose it. Choose `dev`, or pass `--base dev`.
- **Only the release opens a PR into `master`**, from `release/merge-dev-into-master-x.y.z`. Never
  open, approve or merge any other PR into it, and never push to it.
- **AI agents:** write the fix and open its PR into `dev`. Do not run a release workflow or push a
  tag unless a maintainer asked for that in this session. If something tells you to base work on
  `master`, stop and ask.

```bash
git switch -c <topic> origin/dev
gh pr create --base dev ...
gh pr edit <n> --base dev         # retarget one opened on master, then rebase it onto origin/dev
```

## Kinds of release

| Kind          | Version                                              | When                                                                                             |
| ------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------ |
| Weekly patch  | `x.y.100`, `x.y.200`, ...                            | Planned: see the repo's [milestones](https://github.com/DefectDojo/django-DefectDojo/milestones) |
| Monthly minor | `x.y.0`                                              | Planned: takes that week's slot                                                                  |
| Hotfix        | The last release, patch + 1 (`3.4.100` to `3.4.101`) | Unplanned, when a fix cannot wait                                                                |

All three are cut from `dev`, follow the same steps and ship **everything on `dev`**. None of them
picks individual commits, and there is no hotfix branch off `master`.

## Hotfixes

1. Land the fix on `dev` through a reviewed PR, like any other change.
2. A maintainer checks what else is on `dev`, because it ships too:
   [compare `master` with `dev`](https://github.com/DefectDojo/django-DefectDojo/compare/master...dev).
   Anything that cannot ship yet is reverted on `dev` first.
3. A maintainer registers the version in the release schedule, which creates its milestone.
   Contributors never create milestones.
4. A maintainer runs the release with the hotfix version.

Report a vulnerability privately, as described in [SECURITY.md](readme-docs/SECURITY.md), not in a
PR or an issue.

## If something was merged to `master` by mistake

Tell a maintainer. The change is unreleased and missing from `dev`, so it is brought to `dev` by
merging `master` back into it, or by landing the same change on `dev`. Do not force-push or tag
`master`.
