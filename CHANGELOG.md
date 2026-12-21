# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). The version is the deployment
contract (template parameters / env vars); a breaking change to it bumps the major.

## [1.1.2] - 2026-12-21

### Fixed

- Profile photos were refused by Identity Center (`photos: The photo file type is not
  supported`), and since the photo is written together with the user, every user with a Google
  photo failed to update, and a new user with one would not have been created. Identity Center
  only accepts a photo URL that ends in `.jpg`, `.jpeg`, `.png` or `.gif`, so `#.png` (the
  type Google serves these photos as) is appended to Google's URL, which ends in a size
  option. The fragment is never sent to the server, so the URL still serves the same image.
- A photo Identity Center refuses no longer blocks the user: the create, update or rename is
  retried without the photo, and a warning is logged.

## [1.1.1] - 2026-12-21

### Added

- Profile photos: each user's Google profile photo URL (`thumbnailPhotoUrl`) is written as their
  primary Identity Center photo (type `google-workspace`, with Google's `thumbnailPhotoEtag` kept
  in its display field). It is rewritten only when the ETag changes, because Google's URL can
  change without the photo changing. Identity Center stores a photo as a URL of at most 1024
  characters, so a longer URL is skipped with a warning. A user without a Google photo keeps
  whatever photo Identity Center has. The first run after upgrading updates every user who has a
  photo.

### Changed

- Dependencies updated: AWS SDK (`aws-sdk-go-v2` 1.50.0, `smithy-go` 1.30.1), Google API client
  0.319.0, `grpc` 1.86.0.

## [1.1.0] - 2026-12-16

### Added

- Session revocation (`EnableRevocation`, off by default). Users who leave the synced
  groups and are deleted, suspended or archived in Google (`REVOKE_ON`) have their live
  AWS sessions denied by a separate revoker Lambda, through a dedicated SCP and/or
  customer managed policy keyed on `identitystore:userId`, before they are pruned. Each
  user is held for `RevokeHoldHours`: by default the longest permission set session
  duration plus 1 hour, or a fixed number of hours. Failed revocations defer the user's
  deletion and are retried from the state file; `REVOKE_MAX_PER_RUN` (default 10) stops a
  run that would revoke more users at once.

### Changed

- Go 1.26.12 and all dependencies updated (AWS SDK, Google API client, `x/net`, `x/text`,
  `grpc`, OpenTelemetry), which clears every finding `govulncheck` reported. CI and release
  builds now take the Go version from `go.mod`.

## [1.0.1] - 2026-06-26

### Fixed

- Grant `s3:ListBucket` on the state bucket. Without it, a first run (no `state.json` yet)
  failed with `403 AccessDenied` instead of reading an empty state — S3 returns 403 rather
  than 404 for a missing object when the caller cannot list the bucket.

## [1.0.0] - 2026-06-26

### Added

- Reconcile Google Workspace groups and their active members into AWS IAM Identity Center
  over the Identity Store API — no SCIM endpoint and no bearer token to rotate.
- Create / update / rename users and groups, reconcile memberships, and (gated) delete
  orphaned groups and prune users.
- Optional S3-backed state file (`STATE_BUCKET`) for in-place rename survival; stateless
  natural-key matching otherwise.
- Startup coherence guard: errors when `MANAGED_GROUP_PREFIX` can never match a synced or
  existing group.
- `DRY_RUN` (default on) and double-gated destructive operations
  (`MANAGED_GROUP_PREFIX` + `PRUNE_USERS`).
- SAM deployment as a scheduled Lambda; published to the AWS Serverless Application
  Repository.

[1.1.2]: https://github.com/kgns/gws-identitycenter-sync/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/kgns/gws-identitycenter-sync/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/kgns/gws-identitycenter-sync/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/kgns/gws-identitycenter-sync/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/kgns/gws-identitycenter-sync/releases/tag/v1.0.0
