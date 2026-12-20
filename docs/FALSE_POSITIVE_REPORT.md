# Bitdefender False Positive Report — `konshu.Locker`

Use this document when submitting the WinGet validation detections to Bitdefender Labs and Microsoft Defender.

## Detection details (WinGet PR #511956)

Source PR: <https://github.com/microsoft/winget-pkgs/pull/511956>

| Scanned file | SHA-256 | Engine | Detection |
| --- | --- | --- | --- |
| `locker-win-x64.zip` | `d754aa45c726838f0e7544ff8c9cdb53f766ed46c8f4b7d7614109e0c06f4a93` | BITDEFENDER | `Gen:Heur.Ransom.HiddenTears.1` |
| `locker.dll` | `57db7090d9bbc95a4bd8bcd93feea7faefc56727aa9225950534eb995522db4f` | BITDEFENDER | `Gen:Heur.Ransom.HiddenTears.1` |

- Project source: <https://github.com/karan-k-code/locker>
- Release: <https://github.com/karan-k-code/locker/releases/tag/v2.1.1>
- License: MIT (open source)
- Package: `konshu.Locker` (WinGet)

## Why this is a false positive

- `locker` is a legitimate, open-source CLI archive-encryption tool (similar in purpose to 7-Zip/AxCrypt password-protected archives).
- It only runs when the user explicitly executes `locker lock <folder-path>` and types and confirms a password interactively.
- It **refuses** to lock a drive root such as `C:\`, refuses to overwrite an existing `.locked` file, and writes to a unique temporary file before an atomic `File.Move`.
- Encryption is authenticated: AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC), with PBKDF2-SHA256 (600,000 iterations) and random salt/IV per file.
- It has no persistence, no startup/registry modification, no process injection, no networking, no C2 communication, and no self-propagation. Deletion of the original folder happens only after encryption succeeds, as the user requested.
- The binaries are built reproducibly from public source by GitHub Actions (`.github/workflows/release.yml`). The detection is a heuristic match on an **unsigned** .NET assembly performing folder encryption and cleanup.

## Bitdefender Labs submission

Submit at: <https://www.bitdefender.com/consumer/support/answer/29358/> (or the business sample-submission form linked there if the consumer form fails).

- Category: **False Positive**
- Sample type: **File** (if the 34 MB installer zip exceeds the 25 MB upload limit, upload `locker.dll` from the zip, and include the release URL in the URL/Description field)
- Detection name: `Gen:Heur.Ransom.HiddenTears.1`
- Suggested files: `locker.dll` from `locker-win-x64.zip` (SHA-256 above), and/or the full release asset from the URL below
- URL: <https://github.com/karan-k-code/locker/releases/download/v2.1.1/locker-win-x64.zip>

### Suggested description text

```text
False positive: konshu.Locker is an open-source (MIT) CLI folder-encryption tool for
Windows/macOS/Linux. Source code and build workflow:
https://github.com/karan-k-code/locker

The detected file is locker.dll from the official GitHub release:
https://github.com/karan-k-code/locker/releases/download/v2.1.1/locker-win-x64.zip
(SHA-256: d754aa45c726838f0e7544ff8c9cdb53f766ed46c8f4b7d7614109e0c06f4a93)
locker.dll SHA-256: 57db7090d9bbc95a4bd8bcd93feea7faefc56727aa9225950534eb995522db4f

It only runs on explicit user command (`locker lock <folder>`), prompts for and confirms
a password, refuses root drives, writes a temp file then atomically renames it, and uses
authenticated AES-256-CBC + HMAC-SHA256 with PBKDF2-SHA256 (600k iterations). It has no
persistence, networking, or propagation. The unsigned .NET assembly is being matched
heuristically as HiddenTear because it encrypts folders and removes originals after
successful user-requested locking. Please review and remove the detection. The next
release will be Authenticode code-signed.
```

## Microsoft Defender submission

The WinGet validation guide recommends also submitting potential false positives to Microsoft:

- <https://www.microsoft.com/en-us/wdsi/filesubmission>

Submit the same `locker.dll` / installer hash with the same description and the source/release links above.

### v2.1.2 (NativeAOT Windows build)

The Windows build now publishes as a **NativeAOT native executable** (`locker.exe` only) instead of an unsigned managed `locker.dll`, removing the MSIL pattern that matched the HiddenTear heuristic. The v2.1.2 zip has SHA-256 `d3495127990afc5fe5d5a316a4e6c370e6681bd01bf3ceab731e1b4147656621` and contains only `locker.exe` (no `locker.dll`).

WinGet PR for v2.1.2 (PR #511999) was closed because the installer scan job remained in progress for over 4.5 hours.

### v2.1.3 (fresh NativeAOT rebuild)

Rebuilt the NativeAOT Windows executable to get a fresh artifact hash and validation run. The v2.1.3 zip has SHA-256 `14824fadb2548442ab098c27e516fc1d0ead6dd12941fc4e2de228778d8837e1` and contains only `locker.exe` (no `locker.dll`). WinGet PR for v2.1.3: https://github.com/microsoft/winget-pkgs/pull/512205.

## After the vendor clears the detection

1. Configure code signing secrets/variable as described in the README (`WINDOWS_CERT_PFX_BASE64`, `WINDOWS_CERT_PFX_PASSWORD`, `REQUIRE_WINDOWS_SIGNING=true`).
2. Bump the version, tag a new release, and confirm the signed artifacts are published (`locker-win-x64.zip`, `locker-win-x64.exe`, `setup.exe`).
3. Update the WinGet manifest with the new version, URL, and `InstallerSha256` from the signed zip.
4. Ask a WinGet moderator to re-run validation (`@wingetbot run`), or submit a new PR for the signed version, linking this false-positive report and the Bitdefender case/confirmation.
