# Desktop distribution builds

The manual **Distribution builds** GitHub Actions workflow builds the desktop app
and CLI from the selected revision. It produces separate macOS Apple Silicon,
macOS Intel and Windows x64 ZIPs, plus a Linux x86_64 `.tar.gz`, each with a
SHA-256 file. It does not publish a release or create a tag. Use the archive
inside the downloaded Actions artifact.
The macOS package requires macOS 12 or later, matching the native adapter's
existing IOKit API use.

macOS releases require a **Developer ID Application** certificate/private key,
hardened runtime, secure timestamps and accepted Apple notarization. The workflow
signs the nested CLI and app, notarizes the app, staples its ticket, then creates
the final ZIP. It extracts that ZIP and repeats signature, ticket, Gatekeeper and
executable checks before uploading. It refuses development/ad-hoc identities and
failed notarization. No sandbox or debug entitlement is added.

Configure these repository secrets before running the workflow:

| Secret                         | Value                                                                         |
| ------------------------------ | ----------------------------------------------------------------------------- |
| `MACOS_CERTIFICATE_P12_BASE64` | Base64 export of the Developer ID Application certificate and its private key |
| `MACOS_CERTIFICATE_PASSWORD`   | Password for that PKCS#12 export                                              |
| `MACOS_SIGNING_IDENTITY`       | Exact `Developer ID Application: Name (TEAMID)` identity                      |
| `APPLE_ID`                     | Apple account authorized for notarization                                     |
| `APPLE_TEAM_ID`                | Team that owns the signing identity                                           |
| `APPLE_APP_PASSWORD`           | App-specific password for notarization                                        |

Credentials go into a temporary runner keychain after compilation. The workflow
deletes the keychain and certificate file even if packaging fails. Signing never
runs on pull requests. Notarization responses/logs are retained as diagnostics.
Use a full Xcode developer directory for `notarytool` and `stapler`; the Nix SDK
alone does not include those tools.

For local builds on nix-darwin, enter this repository's `devenv shell` first (or
run directly when `DEVENV_ROOT` already matches this checkout):

```sh
devenv tasks run dist:macos:smoke
```

`smoke` checks native architecture and system-only linkage, builds a temporary
ad-hoc signed app and runs both packaged help commands. It creates no distributable
ZIP and establishes no Developer ID, notarization or Gatekeeper acceptance.
The build script keeps devenv's Rust toolchain and selects Apple's compiler,
linker and SDK so the executable has no Nix/Homebrew runtime dependencies. Set
`DEVELOPER_DIR_OVERRIDE` if full Xcode is installed at a different location.
The task builds the executables first. `devenv tasks run dist:macos:build` runs
the build alone; `devenv tasks run check:packaging` runs the native Rust packaging
tests. For a signed local release, run `devenv tasks run dist:macos:release` with
`MACOS_SIGNING_IDENTITY`, `APPLE_NOTARY_PROFILE` and optionally
`MACOS_SIGNING_KEYCHAIN` set after storing credentials with
`xcrun notarytool store-credentials`. The bundled CLI is at
`GuliKit Updater.app/Contents/Helpers/gulikit-updater`.

The macOS bundle requires macOS 13 or later. It includes an SMAppService
LaunchDaemon plist for the bundled CLI's private helper entry point. The job
starts on a Mach service request, has no login or boot launch trigger, and exits
after its last client disconnects and the idle interval expires. Packaging and
help checks do not register the service.

The helper currently provides an authenticated Ping channel. Registration and
unregistration are explicit API calls; a registered service may still require
approval in System Settings. The client and helper require the expected code
identifiers and the same Apple-issued signing Team ID, so ad-hoc packaging tests
cannot establish helper acceptance. Firmware operations still use the existing
elevated GUI until the transaction bridge is connected to this helper.

The release task also accepts an existing App Store Connect API key,
including one materialized as a temporary file by SecretSpec. Supply
`--notary-key PATH --notary-key-id ID` and, for a team key, `--notary-issuer ID`
instead of `--notary-profile` when invoking the Rust helper directly with
`cargo run --locked -p gulikit-dist -- release`. For the task, set
`APPLE_NOTARY_KEY_PATH`, `APPLE_NOTARY_KEY_ID` and `APPLE_NOTARY_ISSUER_ID`.
Have the existing secrets loader inject them only into the packaging process;
never export private-key contents to the terminal or copy them into the repository.
This path uses the API key directly for submission and log retrieval without
storing another notarization password/profile. Unset `APPLE_NOTARY_PROFILE` when
using an API key. Developer ID signing still uses
the selected signing identity and optional keychain.

Windows builds use the MSVC x64 target with `RUSTFLAGS=-C target-feature=+crt-static`.
In a Visual Studio developer PowerShell:

```powershell
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --release --workspace --bins --locked --target x86_64-pc-windows-msvc
./scripts/package_windows.ps1 -Binaries target/x86_64-pc-windows-msvc/release
```

The packaging script checks unsigned x64 PE files and DLL imports, rejects Visual
C++ redistributable dependencies, extracts the ZIP, runs both help commands with
a system-only PATH, and opens/closes the demo window. This checks executable launch
without USB access. Native Windows controller access remains tracked in GULI-12.

Unsigned Windows downloads can show **Windows protected your PC** / **Unknown
publisher**. Where permitted, **More info → Run anyway** continues to the app.
Smart App Control and organization policies can block unsigned apps entirely;
packaging cannot guarantee a bypass. See [Microsoft's SmartScreen guidance](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/smartscreen-reputation).
Extract the whole ZIP before launching `gulikit-ui.exe`.

Linux builds link dynamically against system libraries including `fontconfig`
(`libfontconfig1-dev` on Debian and Ubuntu):

```sh
cargo build --release --workspace --bins --locked
bash scripts/package_linux.sh --binaries target/release --arch "$(uname -m)"
```

The Linux packaging script verifies ELF headers and target architecture with
`readelf` or `file`, checks `ldd` output for missing (`not found`) libraries
and rejects `/nix/store` runtime dependencies when packaging outside Nix,
stages `gulikit-ui`, `gulikit-updater`,
`contrib/linux/70-gulikit-updater.rules`, `contrib/linux/gulikit-updater.desktop`
and `README.txt` into `gulikit-updater-<version>-linux-<arch>/`, writes the
`.tar.gz` and `.tar.gz.sha256` files, verifies the checksum and runs `--help`
on both extracted binaries.

`contrib/linux/70-gulikit-updater.rules` grants least-privilege `uaccess`
permissions to the active local desktop session for GuliKit NS39 Main update
mode (`34d3:1100`) and Bluetooth update mode (`8087:1024`), without world-writable
modes or root execution:

```sh
sudo install -Dm644 contrib/linux/70-gulikit-updater.rules /etc/udev/rules.d/70-gulikit-updater.rules
sudo udevadm control --reload-rules && sudo udevadm trigger
```

`contrib/linux/gulikit-updater.desktop` provides a FreeDesktop application entry
for `gulikit-ui`. Native Linux USB update execution is not enabled yet; offline
package inspection and `gulikit-ui --demo` work without controller access.

CI launch checks do not reproduce a browser download's quarantine or Windows
Mark of the Web. Final acceptance still requires downloading the exact ZIP on a
clean target OS, checking its SHA-256 and opening the extracted app through Finder
or Explorer. Record OS version, artifact/hash and observed prompts in GULI-38.
On macOS, also open the notarized app offline to check the stapled ticket. Do not
remove quarantine or disable platform protections to make that check pass.

Apple's [notarization requirements](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
and [custom workflow guide](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)
describe the distribution checks used here.

## Catalog signing key maintenance

The firmware catalog uses the existing archive Git signing key. Its currently
embedded primary key and signing subkey expire on 2027-09-10 at 18:49:59 UTC.
Before expiry, extend the key using its existing OpenPGP owner workflow and
publish the refreshed public key to GitHub so newly signed archive commits
continue to receive a valid verification verdict. Refresh the embedded public
key in the updater as part of the corresponding application release.

For a signing-subkey rotation, first ship the new public subkey and its exact
fingerprint in the catalog admission allowlist, keeping the old subkey during
the transition. Only then switch archive commits to the new signing subkey.
Clients that lack the new key need an application update to refresh the catalog;
previously authenticated cache entries remain usable offline. Never accept a
replacement trust key from the remote catalog or cache. This does not change
manufacturer firmware files or add manufacturer signatures.
