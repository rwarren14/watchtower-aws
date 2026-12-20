# Contributing to Watchtower

Fork the project, create a branch, and open a pull request against `main`. A contribution needs no access to AWS, user accounts or a hosted Watchtower deployment.

## Local checks

Use Node.js 24.13 or later in the 24.x series. In the project root run

```sh
npm ci
npm run check
cfn-lint template.yaml
git diff --check
```

Install cfn-lint in a separate Python virtual environment if you modify infrastructure. Use `npm run dev` to check layout and keyboard navigation locally. The printed activation link belongs to the disposable preview. Keep it out of screenshots and logs.

## What makes a good change

- Describe one problem, your change, tests run and any remaining limitations. Include redacted screenshots for visual changes.
- Use synthetic fixtures and reserved example addresses. Make tests deterministic and offline. Keep account data, real indicators, personal email addresses and cloud identifiers out of issues, commits and build output.
- For a new source, point to the original publisher and document availability, permitted use and format. Add a fixed HTTPS endpoint, allowed publisher hosts and test cases for malformed responses and false positives. Never fetch links from an untrusted feed, resolve indicators or automate blocking.
- For changes to authentication or IAM, demonstrate denial as well as success. Explain what new privileges, costs or storage changes are required. Include rollback considerations.
- Submit only work you have the right to contribute. A public repository alone does not grant a general redistribution license.

Use public issues for ordinary bugs and feature proposals. For suspected security issues follow [SECURITY.md](SECURITY.md). Maintainers review changes before merging. Pull requests have no deployment credentials.
