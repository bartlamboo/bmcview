# Cutting a release

A release is made by `.github/workflows/release.yml`. Nobody builds release
binaries by hand.

## Once, before the first release

1. On a trusted machine, create the project's signing key with
   [minisign](https://jedisct1.github.io/minisign/):

   ```
   minisign -G -p minisign.pub -s minisign.key
   ```

   Choose a password when asked.
2. Commit the PUBLIC key as `release/minisign.pub`.
3. In the repository settings (Secrets and variables → Actions) create two
   repository secrets:
   - `MINISIGN_SECRET_KEY`: the full contents of `minisign.key` (both lines);
   - `MINISIGN_PASSWORD`: the password of that key.
4. Keep `minisign.key` offline. It is never committed.
5. For the macOS build, with an Apple Developer Program membership: request
   a "Developer ID Application" certificate (G2 Sub-CA) and export it with
   its private key as a `.p12`; create a team key for the App Store Connect
   API (access "Developer"). Six more repository secrets:
   - `MACOS_CERT_P12`: the `.p12`, base64;
   - `MACOS_CERT_PASSWORD`: its password;
   - `MACOS_TEAM_ID`: the team the certificate belongs to;
   - `MACOS_NOTARY_KEY`: the contents of the API key (`AuthKey_<id>.p8`);
   - `MACOS_NOTARY_KEY_ID`: the id of that key;
   - `MACOS_NOTARY_ISSUER`: the issuer id shown with the team keys.

   The certificate must stay the same from release to release: the macOS
   keychain lets a new version read what an older one stored because both
   carry this team's signature. Keep the `.p12` and the key offline too.

## Every release

1. Set the version in `Cargo.toml` (`[workspace.package] version`), run
   `cargo build` so `Cargo.lock` follows, and merge that to `main` with a
   green CI.
2. Tag that commit `v<version>` (for 0.1.0: `v0.1.0`) and push the tag. A
   tag that does not match the version in `Cargo.toml` fails the workflow.
3. The workflow then
   - builds `bmcview` with the release profile for Linux x86_64, macOS arm64,
     macOS x86_64 and Windows x86_64;
   - packs `bmcview-<version>-linux-x86_64.tar.gz`, a disk image
     `-macos-<arch>.dmg` (the application and a link to Applications) for
     each macOS build and
     `-windows-x86_64.zip`;
   - signs each macOS bundle and its disk image with the Developer ID, has
     Apple notarise both
     and staples the answers to them, then opens the image and starts the
     program in it; what Apple does not accept fails the
     run;
   - writes `SHA256SUMS` over these four files and signs it
     (`SHA256SUMS.minisig`);
   - verifies: the checksums, the signature against `release/minisign.pub`,
     and, in a network namespace that has only loopback, that the Linux
     binary from the archive starts and that the headless tests of the
     window pass (the tests that start the program start that binary);
   - creates a DRAFT release for the tag with all six files attached.
4. Read the draft, check the window screenshots of the verify job
   (artefact `release-ui-screenshots`), edit the notes, publish.

A manual run of the workflow (Actions → Release → Run workflow) is a dry
run: it builds and verifies and leaves its files as workflow artefacts, with
no release. Without the signing key it skips the signature, and without the
Apple certificate it signs the macOS bundle ad hoc; a tag never does either.

## What a user checks

```
minisign -V -p minisign.pub -m SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

## Known limits of these builds

- No installer and no package for a distribution.
- macOS: a disk image with the application, no separate archive of the bare
  program (it is inside the bundle, `bmcview.app/Contents/MacOS/bmcview`).
  It has no icon, and the window of the image no background picture.
  Releases up to 0.1.12 were a zip; up to 0.1.11 signed ad hoc and not
  notarised.
- The bundle does not claim `bmcview://` links. Registering them is the
  user's choice: `bmcview link-registration` prints what to add.
- Windows: the program is built as a window application, so a console shows
  the output of `bmcview <verb>` only when it is redirected
  (`bmcview list --json > list.json`, or `| more`).
- The Linux build is made inside Rocky Linux 8 and needs C library 2.28 or
  newer (Rocky/RHEL 8 and 9, Ubuntu 20.04 and later). The workflow fails
  when the binary asks for a newer symbol, and its verify job runs
  `release/el-check.sh` in a Rocky 8 and a Rocky 9 container: the binary
  starts and its window opens on a virtual display. By hand:
  `docker run --rm -v <dir with bmcview>:/b:ro -v $PWD/release/el-check.sh:/el-check.sh:ro quay.io/rockylinux/rockylinux:8 bash /el-check.sh`.
  It is one archive for both, not an RPM. It needs Vulkan or OpenGL drivers (`--software` uses a software
  renderer when one is installed).
