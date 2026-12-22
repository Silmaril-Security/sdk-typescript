# Contributing

This repository is public and source-available for integration transparency.
It is not permissive open source; contributions are accepted only under the
terms in [LICENSE](LICENSE) and the repository's contribution process.

## Development

The installed SDK supports Node 20 or later. For the full development suite,
use Node 22.13.0 or later in the 22.x line, or Node 24 or later. The locked
ESLint toolchain requires these versions alongside the development providers.

CI runs the full suite on Node 22, 24, and 26. Node 20, the supported floor for
core consumers, is checked by building and packing the SDK on Node 22, then
installing the packed tarball with only its own dependencies on Node 20 and
running `scripts/test-core-package.mjs`. Runtime lanes are retired
intentionally when support ends; do not remove a lane only because a newer LTS
line is added.

```sh
npm install
npm run lint
npm run typecheck
npm test
npm run build
npm run test:package
npm pack --dry-run
```

To check the Node 20 core path locally, build and pack on Node 22.13.0 or later
in the 22.x line, then switch to Node 20 and install the tarball into an empty
directory with `npm install --engine-strict <tarball>`, copy
`scripts/test-core-package.mjs` there, and run it with `node`.

## Pull Requests

- Keep changes scoped to the SDK, tests, and public documentation.
- Add or update tests for behavioral changes.
- Update [CHANGELOG.md](CHANGELOG.md) for public API, packaging, or release
  changes.
- Do not add tenant-specific examples, API keys, raw customer prompts, `.env`
  files, generated tarballs, or local test artifacts.
- Optional framework integrations must remain optional for consumers that only
  use the core client.

## Release Notes

Update the version in `package.json`, `package-lock.json`, and `SDK_VERSION` in
`src/firewall.ts` together. Add the matching changelog entry in the same PR.

The release workflow publishes the version in `package.json` from `main`. It
publishes to npm before it pushes the release tag.

If a Git tag exists without a corresponding npm version, recover by bumping to
the next patch version instead of reusing the stuck version.

If the npm version exists but its tag is missing, inspect the original run to
check which job failed. A fresh run stops during planning because it cannot
establish the published artifact's identity.

- If `Publish qualified tarball to npm` failed or was interrupted, rerun failed
  jobs in the original run while its `typescript-dist` artifact is available.
  The publish job accepts a registry version only when its integrity matches
  that tarball. Tagging can continue for the original commit even after
  `latest` advances, without republishing or changing the npm channel.
- If the publish job succeeded, rerun the failed `Create tag` job from the original workflow
  run when GitHub still offers a rerun. It tags the original run's commit, then the GitHub release job runs.
- If the original run is unavailable, first verify the published artifact's
  provenance. Identify the commit that the original workflow run published
  (its `typescript-dist` artifact, while retained, and its commit SHA), and
  confirm that the npm version's recorded source commit matches it. Use the
  version's provenance attestation (`npm audit signatures` in a project that
  installs it) to validate the attestation and compare its source revision with
  the original run. Compare `npm view @silmaril-security/sdk@<version>
  dist.integrity` with the original tarball when it is available. Confirm that
  commit is on `main`. Only then create
  the `v<version>` tag on that exact commit, push it, and create the matching
  GitHub release. Do not tag the current head of `main` unless it is that
  commit.
- If the artifact cannot be tied to a commit, stop and ask a release owner
  rather than guessing.
