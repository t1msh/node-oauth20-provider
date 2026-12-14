# Releasing oauth20-provider

The current candidate is `1.0.0-rc.1`. Its npm publication tag is `next`.
By default the release workflow builds and tests an archive. Publishing
requires enabling the publish input and approving the `npm` environment.

## Local verification

Use Node.js 24.12+ with npm, Bun 1.3.10+ and disposable PostgreSQL and Redis
instances. Set [both test database URLs](STORAGE.md#integration-tests) to run
the database tests. Unconfigured integrations are skipped locally.

```sh
npm ci --ignore-scripts
npm audit --audit-level=low
npm run check:source
npx playwright install --only-shell chromium
npm run test:browser
mkdir -p release
npm pack --json --pack-destination release > release/pack.json
archive="$(node scripts/check-package.ts release/pack.json)"
npm run test:package -- "$archive"
npm publish "$archive" --dry-run --ignore-scripts --access public --tag next --registry=https://registry.npmjs.org/
```

`npm run check` is the development shortcut that uses a temporary archive.
The commands above retain the checked tarball and npm inventory together.
Use the absolute archive path returned by the checker or a path starting with
`./`. The dry run checks npm packaging behavior. It cannot verify permission
to publish or reserve a version.

## CI and release artifacts

Pushes, pull requests and release verification run [the compatibility workflow](.github/workflows/ci.yml).
The first job verifies the pinned Gitleaks binary and scans the history reachable
from the checked-out commit. Findings block the test matrix and publication.
To reproduce the scan locally with Gitleaks 8.30.1 in a full checkout, run
`gitleaks git --redact=100 --no-banner --ignore-gitleaks-allow --log-opts="--full-history -m HEAD" .`.

The npm archive includes JavaScript, declarations and source maps without
embedded TypeScript. This guide stays in the source repository. The installed
package check rejects embedded source text and a bundled release guide.

[Prepare release candidate](.github/workflows/release.yml) is a manual workflow.
GitHub requires the workflow on the [default branch](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_dispatch)
before it can be dispatched. Select the reviewed ref, enter the exact package
version and leave `publish` off for a rehearsal.

1. The packaging job checks the expected version, installs locked dependencies,
   runs the npm advisory audit and builds one archive with `npm pack`. It checks
   the inventory, public exports, declaration files, source maps and integrity.
2. The archive and `pack.json` are uploaded together for 14 days. The job summary
   records the tarball's SHA-512. An uploaded artifact still needs a successful
   matrix for that run.
3. All four Linux jobs download the same artifact and check its digest. Each
   runs source tests and installs the archive in an isolated application with
   the actual PostgreSQL and Redis services enabled.
4. The Node 26 and latest Bun job also runs the Chromium redirect regression
   against the Express example. It must pass before publishing.

| Node.js | Bun |
| --- | --- |
| 24.12.0 | 1.3.10 and latest stable |
| 26 | 1.3.10 and latest stable |

The application checks the public types and runtimes, runs the examples
against the installed package and verifies that a token issued in Node.js can
be revoked in Bun. Review the run's source SHA, matrix results and package
digest together. A local macOS run cannot establish the Linux result.

## Publishing a prerelease

The protected job targets the public npm registry and the `next` tag.
Stable releases and promotion to `latest` are separate decisions.

- Configure the GitHub environment `npm` with required reviewers and restrict
  deployment to `master`. Configure [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/)
  for `oauth20-provider` with GitHub owner `t1msh`, repository
  `node-oauth20-provider`, workflow filename `release.yml` and environment
  `npm`. Use a GitHub-hosted runner with Node 26 and npm 11.5.1 or later.
- Check `npm view oauth20-provider versions dist-tags --json`. Choose an unused
  prerelease version. Check that `publishConfig.tag` is `next` and that the
  package is publishable. Keep the package and lockfile versions in sync
  and use the reviewed release commit on `master`.
  Repeat verification whenever the package changes.
- Dispatch **Prepare release candidate** on `master` with the exact version and
  `publish` enabled. Review the artifact from **this run** and its SHA-512
  before approving the environment. The job only runs after the full matrix.
  It verifies the tarball again, requests an OIDC identity and publishes that
  archive with provenance, without a checkout, install, rebuild or lifecycle scripts.
  Only this job can request an OIDC token.
- Verify `npm view oauth20-provider@next version dist.integrity --json` against
  the approved `pack.json` and confirm `latest` is unchanged. If a publish
  reports an uncertain result, check the registry before retrying.

The test suite and dependency audit cover the checks described above.
They do not certify OAuth conformance or provide an independent security audit.
