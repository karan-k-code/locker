# locker

A lightweight .NET 8 CLI tool (`locker`) to compress and encrypt folders into password-protected `.locked` files, and decrypt/extract them back on demand.

## Quick Install (Production)

Run [`setup.exe`](setup.exe) once (or double-click it):

```powershell
.\setup.exe
```

This installs `locker.exe` to `%LOCALAPPDATA%\Programs\locker` and adds it to your User `PATH` environment variable so you can run the short `locker` command from any folder in a new terminal:

```powershell
locker lock <folder-path> [--keep]
locker unlock <file.locked> [--keep]
```

To uninstall later:

```powershell
.\setup.exe --uninstall
```

### macOS & Linux Install (Portable Binaries)

Download `locker-macos-arm64` (Apple Silicon M1–M4), `locker-macos-x64` (Intel Mac), or `locker-linux-x64` from [GitHub Releases](https://github.com/karan-k-code/locker/releases):

```bash
chmod +x locker-macos-arm64
sudo mv locker-macos-arm64 /usr/local/bin/locker
```

*(On macOS, if Gatekeeper blocks the unsigned binary on first run, clear the quarantine attribute: `xattr -d com.apple.quarantine /usr/local/bin/locker`.)*

## Requirements (From Source)

- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

## Build

From the project directory (`C:\projects\locker`):

```powershell
dotnet build
```

For a standalone production `locker.exe` + `setup.exe`:

```powershell
dotnet publish locker.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=true -p:EnableCompressionInSingleFile=true -o Setup\Payload
dotnet publish Setup\Setup.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:DebugSymbols=false -o dist
```

## Usage

After running `setup.exe`, open a new terminal and use `locker` from anywhere (or run via `dotnet run -- ...`).

### Syntax

```text
locker lock <folder-path> [--keep] [--compress <mode>]
locker unlock <file.locked> [--keep]
```

### Options

| Option | Description |
| --- | --- |
| `-k`, `--keep` | Keep the original folder (when locking) or the `.locked` file (when unlocking) instead of deleting it |
| `-c`, `--compress <mode>` | Compression mode for `lock`: `auto` (default — skips deflate on already-compressed media/archives), `fast`, `optimal`, or `none` |
| `-v`, `--version` | Show the installed `locker` version |
| `-h`, `--help`, `/?` | Show usage help |

---

### 1. Lock a Folder

Using the installed `locker` command:

```powershell
locker lock .\my-secret-folder
```

Using `dotnet run`:

```powershell
dotnet run -- lock .\my-secret-folder
```

To lock a folder **without deleting** the original folder:

```powershell
locker lock .\my-secret-folder --keep
```

- You will be prompted to enter and confirm a password (masked with `*`).
- On success, `<folder-path>.locked` is created and the original folder is removed (unless `--keep` is passed).

---

### 2. Unlock a `.locked` File

Using the installed `locker` command:

```powershell
locker unlock .\my-secret-folder.locked
```

Using `dotnet run`:

```powershell
dotnet run -- unlock .\my-secret-folder.locked
```

To unlock **without deleting** the `.locked` file:

```powershell
locker unlock .\my-secret-folder.locked --keep
```

- Enter the password used when locking the folder.
- If the file ends with `.locked`, it extracts into `<name>` (e.g. `my-secret-folder`); otherwise it extracts into `<file>_unlocked`.
- On success, the `.locked` file is removed (unless `--keep` is passed).

---

## How It Works & Security

- **Single-Pass Streaming & Smart Compression:** Streams files directly through ZIP → AES-256-CBC → HMAC-SHA256 with 1 MB sequential buffers without writing an unencrypted temporary `.zip` to disk when locking. In default `auto` mode, already-compressed media/archive files (`.mp4`, `.mkv`, `.webm`, `.jpg`, `.zip`, `.pdf`, etc.) are stored without wasting CPU, while compressible files use `Fastest` compression.
- **Authenticated Encryption (v2):** Uses **AES-256-CBC** (PKCS7 padding) paired with **HMAC-SHA256** (Encrypt-then-MAC) over the file header and ciphertext.
- **Key Derivation:** Derives separate 256-bit encryption and MAC keys from your password using **PBKDF2-SHA256** with **600,000 iterations** and a random 16-byte salt + 16-byte IV per file.
- **Tamper / Wrong Password Detection:** Verifies the HMAC tag in constant time before decrypting any data.
- **Backward Compatibility:** Automatically detects and unlocks legacy v1 `.locked` files (PBKDF2-SHA256 with 100,000 iterations).
- **Safety Guards:**
  - Refuses to lock root drives/directories (e.g. `C:\`).
  - Refuses to overwrite an existing `.locked` file or output folder.
  - Uses unique temporary files and atomic moves (`File.Move` / `Directory.Move`) so failed runs don't leave corrupted outputs behind.
  - Clears `ReadOnly` attributes when cleaning up locked folders (such as `.git` directories).

> **Important:** There is no password recovery mechanism. If you forget the password, the `.locked` file cannot be decrypted.

## License

Licensed under the [MIT License](LICENSE).
Winget manifest files for `konshu.Locker` are available in [`winget/manifests/k/konshu/Locker/2.1.1/`](winget/manifests/k/konshu/Locker/2.1.1/).
