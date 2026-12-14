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
`src/` or the published Cargo manifest, excluding version bumps and development
dependencies. Only changesets drive version bumps. The npm package is independent.

## Release a version

1. Merge changes into `main`. After native and WASM checks pass, [CI](workflows/ci.yml)
   runs `knope prepare-release` when changesets are pending. It opens or updates the
   `release` PR with the changelog, Cargo.toml, all three Cargo lockfiles and rebuilt WASM artifacts.
2. Review the version and notes. Merging that PR triggers [Publish](workflows/publish.yml)
   on the merge commit. It tests the crate, publishes via OIDC, then runs
   `knope release` to create the GitHub release and tag. Do not push a tag manually.
3. For recovery, rerun failed jobs or dispatch Publish on `main` at the prepared
   revision. Already published versions are skipped. Pending changesets, unreleased
   notes and yanked versions block publication.

## One-time setup

- Grant the Zyphe release bot access to `zyphelabs/relay` with contents and pull
  requests write permissions. Expose `ZYPHE_RELEASE_BOT_APP_ID` as an Actions
  variable and `ZYPHE_RELEASE_BOT_APP_PRIVATE_KEY` as a secret. The fallback
  GitHub token requires permission to create PRs and may require manually
  triggering checks on the release branch.
- Create the [GitHub environment](https://github.com/zyphelabs/relay/settings/environments)
  `release` and restrict deployments to the `main` branch.
- For the initial 0.1.0 release, replace the Unreleased heading with
  `## 0.1.0 (YYYY-MM-DD)` using the release date. From that reviewed commit
  on main, run `cargo publish --locked --dry-run`, then `cargo publish --locked`
  with a short-lived local crates.io token authorized for new crates. Revoke it
  after uploading. Do not store it in GitHub.
- In [crate settings](https://crates.io/crates/zyphe-relay/settings), add a GitHub
  [Trusted Publisher](https://crates.io/docs/trusted-publishing) for owner
  `zyphelabs`, repository `relay`, workflow `publish.yml` and environment `release`.
  Dispatch Publish on the same main revision to create the initial GitHub release
  and tag without uploading the crate again.
