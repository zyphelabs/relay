# Releasing zyphe-relay

## Document a change

Run `knope document-change` (Knope 0.22.4) or add a file such as
`.changeset/fix-decoding.md` with the following content.

```markdown
---
default: patch
---

Fix decoding of malformed envelopes.
```

Choose `patch`, `minor` or `major`. CI requires a changeset for changes to
`src/`, `packages/relay/src/` or the published parts of `Cargo.toml` and
`package.json`. Version bumps and development dependencies are exempt. Only
changesets drive version bumps.

The crate and the npm package share one version and one changelog. A breaking
change in either raises both. Never edit the version by hand.

## Release a version

1. Merge changes into `main`. After native and WASM checks pass, [CI](workflows/ci.yml)
   runs `knope prepare-release` when changesets are pending. It opens or updates the
   `release` PR with the changelog, both manifests, their lockfiles and rebuilt WASM artifacts.
2. Review the version and notes. Merging that PR triggers [Publish](workflows/publish.yml)
   on the merge commit. It tests the crate, publishes via OIDC, then runs
   `knope release` to create the GitHub release and tag. Do not push a tag manually.
3. For recovery, rerun failed jobs or dispatch Publish on `main` at the prepared
   revision. Already published versions are skipped. Pending changesets, unreleased
   notes and yanked versions block publication.

## Release the npm package

After the crate is released, dispatch [Publish npm](workflows/publish-npm.yml) on
`main` at the same revision. The `release` PR has already set the version. The
workflow rejects a version that already exists or differs from the crate, tests the
committed artifacts and publishes through OIDC, which attaches a provenance statement.
CI on `main` has already checked that the committed JavaScript and WASM match the sources.

## One-time setup

- Grant the Zyphe release bot access to `zyphelabs/relay` with contents and pull
  requests write permissions. Expose `ZYPHE_RELEASE_BOT_APP_ID` as an Actions
  variable and `ZYPHE_RELEASE_BOT_APP_PRIVATE_KEY` as a secret. The fallback
  GitHub token requires permission to create PRs and may require manually
  triggering checks on the release branch.
- Create the [GitHub environment](https://github.com/zyphelabs/relay/settings/environments)
  `release` and restrict deployments to the `main` branch. Both publishing workflows
  use it. Without this restriction any branch with a modified workflow could publish.
- crates.io only accepts a trusted publisher for an existing crate, so the first
  release, 0.2.0, needs a manual upload. Merge the `release` PR. Its Publish run
  fails at the crates.io authentication step, which is expected. From the merge commit on main, run
  `cargo publish --locked --dry-run`, then `cargo publish --locked` with a
  short-lived local crates.io token authorized for new crates. Revoke it after
  uploading. Do not store it in GitHub.
- In [crate settings](https://crates.io/crates/zyphe-relay/settings), add a GitHub
  [Trusted Publisher](https://crates.io/docs/trusted-publishing) for owner
  `zyphelabs`, repository `relay`, workflow `publish.yml` and environment `release`.
  Dispatch Publish on the same main revision to create the initial GitHub release
  and tag without uploading the crate again.
- npm only accepts a trusted publisher for an existing package. Publish the first
  version, 0.2.0, from the merge commit of the `release` PR with `npm publish` and
  an interactive login. Then add a [trusted publisher](https://docs.npmjs.com/trusted-publishers)
  for repository `zyphelabs/relay`, workflow `publish-npm.yml` and environment
  `release`, and disallow token publishing in the package settings.
