# LinuxMice installer media

Status: planned delivery milestone; no supported LinuxMice ISO is published.

The first customer pilot should use an official Linux Mint or Debian installer
plus the reviewed LinuxMice package/profile procedure. That is easier to
replace, debug, and recover while hardware and application compatibility are
still being discovered. A custom ISO before those checks would only hide
manual steps inside an image.

The current build script is a pre-release contract check and live-build
scaffold. It does not add the first-boot enrollment wizard and its manifest
will say so explicitly:

```sh
bootstrap/iso/build.sh --check
bootstrap/iso/build.sh --build --package-dir ./dist \
  --output-dir ./dist/iso --mirror https://snapshot.debian.org/archive/debian/ \
  --source-date-epoch 1720000000 --signing-key <release-key>
```

Use `--allow-unsigned` only for local dogfood media. The mirror must be a
reviewed, pinned source before reproducibility can be claimed; the script
records the selected mirror but does not certify its contents.

## ISO build contract

When the pilot gates pass, the reproducible image build must consume:

- a pinned, checksum-verified Debian stable + Cinnamon base;
- signed LinuxMice `.deb` packages from the release channel;
- the approved workstation profile schema and default package roles;
- a first-boot enrollment wizard that creates a fresh device key locally;
- no customer identity, password, token, private key, or runtime database; and
- a machine-readable build manifest, SBOM, signature, and recovery notes.

The image must support a safe path for reinstallation without making the
original device identity or user data part of the media. Rebuilding a device
must be a separate enrollment and restore operation.

## Release gates

Do not call the image a LinuxMice OS release until all of the following exist:

1. clean-install evidence on customer-like hardware, including the 8 GiB test
   fixture;
2. signed package/update metadata and a documented rollback path;
3. distinct endpoint enrollment after installation;
4. verified user, policy, update, backup, and recovery workflows;
5. offline and failed-upgrade behavior exercised; and
6. publication review for licenses, private data, security claims, and support
   boundaries.

The ISO is a delivery optimization. It does not replace the managed-workplace
pilot's control-plane, identity, support, or recovery contracts.
