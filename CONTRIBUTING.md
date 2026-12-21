# Contributing to Watchtower

Fork the project, create a branch, and open a pull request against `main`. A contribution needs no access to AWS, user accounts or a hosted Watchtower deployment.

The repository owner, @rwarren14, reviews changes to every path. Keep your branch up to date with `main`. Push fixes to the same branch when a check fails. New code changes require fresh approval.

GitHub Actions runs **Watchtower tests** on new and updated pull requests. This required check covers the dependency audit, local guard, both test suites, TypeScript, the production build, offline smoke tests and the CloudFormation template. GitHub may ask the owner to authorize a fork's first workflow run before testing begins. This is separate from approving the code.

## Local checks

Use Node.js 24.13 or later in the 24.x series. Use a clean checkout and a shell without cloud credentials. Install the CI linter with `python -m pip install cfn-lint==1.64.0` in a Python 3.12 virtual environment. Run these checks in the project root.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run check
cfn-lint template.yaml
git diff --check
```

Package installation needs a registry or populated cache. Once installed, the test suites and template lint run locally. CI separately runs `npm audit --audit-level=high --ignore-scripts --registry=https://registry.npmjs.org`. This requires registry access. Record an unavailable audit as pending and resolve it before release.

Use [the local previews](README.md#run-in-vs-code) with disposable identities. Use `npm run dev` for account flows, `npm run dev -- --localhost` for administrator passkeys or `npm run demo` for synthetic evidence, exports and keyboard navigation. Keep the printed owner link out of screenshots and logs. Stop the preview with Control-C before changing modes.

## What makes a good change

- Describe one problem, your change, tests run and any remaining limitations. Include redacted screenshots for visual changes. Flag any behavior that needs [AWS verification](docs/operations.md#when-to-use-aws). Maintainers arrange isolated tests separately. Contributors never need to provision resources.
- Keep implementation prompts, private planning notes and deployment records outside the repository. Review the complete file list before opening a pull request.
- Use synthetic fixtures and reserved example addresses. Make tests deterministic and offline. Keep account data, real indicators, personal email addresses and cloud identifiers out of issues, commits and build output.
- For a new source, point to the original publisher and document availability, permitted use and format. Add a fixed HTTPS endpoint, allowed publisher hosts and test cases for malformed responses and false positives. Never fetch links from an untrusted feed, resolve indicators or automate blocking.
- For changes to authentication or IAM, demonstrate denial as well as success. Explain what new privileges, costs or storage changes are required. Include rollback considerations.
- Submit only work you have the right to contribute. Submit original contributions for inclusion under Apache License 2.0. Identify third-party materials and supply their terms and required notices. No separate agreement or sign-off is required. Use fictional data only.

Use public issues for ordinary bugs and feature proposals. For suspected security issues follow [SECURITY.md](SECURITY.md). Maintainers review changes before merging. Pull requests have no deployment credentials.
