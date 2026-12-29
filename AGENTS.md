# AGENTS.md

Guidance for AI agents, and the people using them, when contributing to Syft.

## Development environment

You need:

- Go (see `go.mod` for the version), Docker, Python 3.9 or later, and `make`
- Access to GitHub and the internet, to download dependencies, test fixtures and container images, and to read issues and PRs

If your environment doesn't have all of these, talk to the user before you change any code:

- Agree on an environment that does, such as the user's machine or a cloud VM, or on how to allow the network access you need. Don't try to bypass network restrictions yourself.
- If it needs credentials, let the user set them up, for example through the environment's secret settings. Don't ask for tokens in chat, and never put them in code, commits, issues or PRs.
- If Docker can't be made available, stop and tell the user. Only continue if the change can be fully verified without it, such as a documentation fix.

## Before you start

- Check the issue for an open PR that already fixes it. If there is one, don't open a duplicate.
- Discuss breaking changes with the team first. They aren't accepted in Syft 1.x.

## While making changes

- Make the smallest change that fully solves the issue, and keep each PR to one concern.
- Look for existing functions, helpers and patterns first, and reuse them. Add a new function, abstraction or dependency only if nothing existing fits.
- Add unit tests that cover the changed behavior.
- If you add or change a cataloger or binary classifier, run `go generate ./internal/capabilities` and commit any changes. See [internal/capabilities/README.md](internal/capabilities/README.md).
- If you add or change a binary classifier, follow [syft/pkg/cataloger/binary/README.md](syft/pkg/cataloger/binary/README.md) to add test fixtures.
- If you change `pkg.Package` or a package metadata type, run `make generate-json-schema`. See [schema/json/README.md](schema/json/README.md).

## When adding something new

This applies to every layer, such as sources, catalogers, package types, relationships, output formats and CLI options.

- Study the closest existing features in the same layer, and follow their structure, naming, configuration and tests.
- Check whether the new feature overlaps with an existing one, for example when two catalogers find the same package. Handle it the way existing features do, whether that means merging, excluding or relating the results. For overlapping packages, start with [internal/relationship](internal/relationship).
- Find out why similar features work the way they do. Use `git log` or `git blame` to find the PR number in the commit title, then read that PR and its linked issues for the maintainers' decisions.
- Summarize what you followed in the PR, with links. If you need a different design, explain why. If past decisions conflict or don't cover your case, ask in the issue before you implement it.

## Before you open a PR

- Run `make lint-fix` and `make unit` after your last change.
- If you change the CLI or output formats, also run `make cli` or `make integration`, whichever covers the change.
- If `make unit` can't finish, run `go test` on the packages you changed and say so in the PR.
- Sign off every commit with `git commit -s`.

## Writing issues

- Use the matching [issue template](.github/ISSUE_TEMPLATE) and fill in every section.
- For a bug, give steps that anyone can run to reproduce it: the full `syft` command, its output, and a public input. For example, use a public image pinned by digest, or include a small Dockerfile or the file being scanned.
- Use real input. If you only found the bug by reading the code, say so.
- If adding or fixing detection would let Syft find software with known high-risk vulnerabilities, say so. List the published CVE IDs, the affected versions and a source such as NVD, and check each one rather than relying on memory.
- Don't report security issues in Syft itself publicly. Follow [SECURITY.md](SECURITY.md).

## Writing PRs

- Fill in every section of the [PR template](.github/pull_request_template.md), and only tick items you have done.
- Add a `### Verification` section to the description with:
  - **Evidence:** for a bug fix, the issue's steps to reproduce, with the output before and after the change. For a new feature, the commands and output that show it working.
  - **Regression test:** the tests you added or changed, and confirmation that they fail without the change and pass with it.
  - **Checks:** a table of each command and its result: `pass`, `fail` or `not run`. Give the reason for anything other than `pass`. Only call a failure unrelated if it also happens on `main`.
- Documentation-only changes don't need evidence or a regression test.
- Keep the conclusion visible and fold long output, such as results for many versions, into `<details>` with a descriptive `<summary>`. Always show what was covered, what still fails or isn't detected and why, and one representative example. Don't paste full test logs.

  ````markdown
  ### Verification

  Detected 45 of 48 versions on amd64 and arm64. Not detected: 1.0.0, 1.0.1 and 1.0.2 (no version string in the binary).

  <details>
  <summary>Commands and output for all 48 versions</summary>

  ```
  $ syft <public image>@sha256:...
  ```

  </details>

  `Test_Example` fails without this change and passes with it.

  | Check | Result |
  |---|---|
  | `make lint-fix` | pass |
  | `make unit` | fail: `Test_Other` also fails on `main` |
  ````

- Write the title for users, because it becomes the changelog entry.

## More information

- [Contributing to Syft](https://oss.anchore.com/docs/contributing/syft/)
- [Syft architecture](https://oss.anchore.com/docs/architecture/syft/)
- [Pull request guide](https://oss.anchore.com/docs/contributing/pull-requests/)
- [Sign-off requirements](https://oss.anchore.com/docs/contributing/sign-off/)

## Improving this file

If you notice something missing from this file while working, and adding it would help contributions in general, suggest it in a new issue:

- Check that no existing issue covers it, and get the user's approval before you create one.
- Describe what happened, what guidance was missing and the wording you suggest.
- Keep it separate from your current PR, and leave out anything that only applies to your task or environment.
