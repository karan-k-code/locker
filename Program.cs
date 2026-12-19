using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// CLI entry point and cryptography/archive engine for locking and unlocking folders.
/// </summary>
class Program
{
    private const string LockedExtension = ".locked";

    // v2 file header signature ("LCKR\0\x02") to distinguish authenticated v2 archives from legacy v1 files.
    private static readonly byte[] MagicV2 = { (byte)'L', (byte)'C', (byte)'K', (byte)'R', 0x00, 0x02 };

    private const int SaltSize = 16;
    private const int IvSize = 16;
    private const int KeySize = 32;             // AES-256
    private const int HmacSize = 32;            // HMAC-SHA256
    private const int BufferSize = 1024 * 1024; // 1 MB sequential I/O buffer for high throughput on large folders

    private const int IterationsV1 = 100_000;
    private const int IterationsV2 = 600_000; // OWASP-recommended PBKDF2-HMAC-SHA256 iteration count

    // Extensions that are already compressed; skipping deflate on these avoids wasting CPU on large media/archives.
    private static readonly HashSet<string> IncompressibleExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".mp4", ".mkv", ".webm", ".avi", ".mov", ".wmv", ".flv", ".m4v",
        ".mp3", ".aac", ".ogg", ".opus", ".flac", ".m4a",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".avif",
        ".zip", ".rar", ".7z", ".gz", ".bz2", ".xz", ".zst", ".tar",
        ".iso", ".dmg", ".apk", ".jar", ".whl",
        ".pdf", ".docx", ".xlsx", ".pptx"
    };

    enum CompressMode
    {
        Auto,
        Fast,
        Optimal,
        None
    }

    /// <summary>
    /// Parses CLI arguments, dispatches lock/unlock commands, and returns a standard process exit code.
    /// </summary>
    static int Main(string[] args)
    {
        if (!TryParseArgs(args, out string command, out string targetPath, out bool keepOriginal, out CompressMode compressMode, out bool showHelp, out bool showVersion))
        {
            ShowHelp();
            return 1;
        }

        if (showVersion)
        {
            Console.WriteLine($"locker {GetVersion()}");
            return 0;
        }

        if (showHelp)
        {
            ShowHelp();
            return 0;
        }

        try
        {
            return command switch
            {
                "lock" => HandleLock(targetPath, keepOriginal, compressMode) ? 0 : 1,
                "unlock" => HandleUnlock(targetPath, keepOriginal) ? 0 : 1,
                _ => InvalidCommand()
            };
        }
        catch (CryptographicException)
        {
            Console.Error.WriteLine("Error: Galat password ya file corrupt/tamper ho chuki hai.");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }

        static int InvalidCommand()
        {
            ShowHelp();
            return 1;
        }
    }

    /// <summary>
    /// Parses CLI flags and expects two positional arguments: &lt;lock|unlock&gt; and &lt;path&gt;.
    /// </summary>
    static bool TryParseArgs(
        string[] args,
        out string command,
        out string targetPath,
        out bool keepOriginal,
        out CompressMode compressMode,
        out bool showHelp,
        out bool showVersion)
    {
        command = string.Empty;
        targetPath = string.Empty;
        keepOriginal = false;
        compressMode = CompressMode.Auto;
        showHelp = false;
        showVersion = false;

        var positional = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (arg is "-v" or "--version")
            {
                showVersion = true;
                return true;
            }

            if (arg is "-h" or "--help" or "/?")
            {
                showHelp = true;
                return true;
            }

            if (arg is "-k" or "--keep")
            {
                keepOriginal = true;
                continue;
            }

            if (arg is "-c" or "--compress")
            {
                if (i + 1 >= args.Length || !TryParseCompressMode(args[++i], out compressMode))
                {
                    Console.Error.WriteLine("Error: --compress value must be one of: auto, fast, optimal, none.");
                    return false;
                }
                continue;
            }

            if (arg.StartsWith("--compress=", StringComparison.OrdinalIgnoreCase))
            {
                string val = arg["--compress=".Length..];
                if (!TryParseCompressMode(val, out compressMode))
                {
                    Console.Error.WriteLine("Error: --compress value must be one of: auto, fast, optimal, none.");
                    return false;
                }
                continue;
            }

            if (arg.StartsWith('-'))
            {
                Console.Error.WriteLine($"Error: Unknown option '{arg}'.");
                return false;
            }

            positional.Add(arg);
        }

        if (positional.Count != 2)
        {
            return false;
        }

        command = positional[0].ToLowerInvariant();
        targetPath = positional[1];
        return command is "lock" or "unlock";
    }

    static bool TryParseCompressMode(string value, out CompressMode mode)
    {
        switch (value.ToLowerInvariant())
        {
            case "auto":
                mode = CompressMode.Auto;
                return true;
            case "fast":
            case "fastest":
                mode = CompressMode.Fast;
                return true;
            case "optimal":
                mode = CompressMode.Optimal;
                return true;
            case "none":
            case "store":
                mode = CompressMode.None;
                return true;
            default:
                mode = CompressMode.Auto;
                return false;
        }
    }

    /// <summary>
    /// Validates the target folder path, prompts for password confirmation, and locks the folder.
    /// </summary>
    static bool HandleLock(string rawPath, bool keepOriginal, CompressMode compressMode)
    {
        string fullPath = Path.GetFullPath(rawPath);
        string folderPath = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        // Guard against locking and deleting a drive or filesystem root (e.g., C:\).
        if (string.Equals(fullPath, Path.GetPathRoot(fullPath), StringComparison.OrdinalIgnoreCase) ||
            Path.GetDirectoryName(folderPath) is null)
        {
            Console.Error.WriteLine("Error: Root drive/directory ko lock nahi kiya ja sakta.");
            return false;
        }

        if (!Directory.Exists(folderPath))
        {
            Console.Error.WriteLine($"Error: Folder '{folderPath}' nahi mila.");
            return false;
        }

        string lockedFile = folderPath + LockedExtension;
        if (File.Exists(lockedFile))
        {
            Console.Error.WriteLine($"Error: '{lockedFile}' pehle se maujood hai.");
            return false;
        }

        Console.Write("Password enter karein: ");
        string password = ReadPassword();
        Console.Write("Password confirm karein: ");
        string confirm = ReadPassword();

        if (string.IsNullOrEmpty(password) || password != confirm)
        {
            Console.Error.WriteLine("Error: Passwords match nahi kiye ya khali hain.");
            return false;
        }

        LockFolder(folderPath, lockedFile, password, keepOriginal, compressMode);
        return true;
    }

    /// <summary>
    /// Validates the locked archive path, prompts for the password, and unlocks it into the output folder.
    /// </summary>
    static bool HandleUnlock(string rawPath, bool keepOriginal)
    {
        string lockedFile = Path.GetFullPath(rawPath);
        if (!File.Exists(lockedFile))
        {
            Console.Error.WriteLine($"Error: Locked file '{lockedFile}' nahi mili.");
            return false;
        }

        string outputFolder = lockedFile.EndsWith(LockedExtension, StringComparison.OrdinalIgnoreCase)
            ? lockedFile[..^LockedExtension.Length]
            : lockedFile + "_unlocked";

        if (Directory.Exists(outputFolder) || File.Exists(outputFolder))
        {
            Console.Error.WriteLine($"Error: '{outputFolder}' pehle se maujood hai.");
            return false;
        }

        Console.Write("Password enter karein: ");
        string password = ReadPassword();
        if (string.IsNullOrEmpty(password))
        {
            Console.Error.WriteLine("Error: Password khali nahi ho sakta.");
            return false;
        }

        UnlockFolder(lockedFile, outputFolder, password, keepOriginal);
        return true;
    }

    /// <summary>
    /// Streams <paramref name="folderPath"/> directly through ZIP -> AES-256-CBC -> HMAC-SHA256 in a single pass
    /// without writing an unencrypted temporary ZIP to disk, then deletes the source folder unless <paramref name="keepOriginal"/> is set.
    /// </summary>
    static void LockFolder(string folderPath, string lockedFile, string password, bool keepOriginal, CompressMode compressMode)
    {
        string parentDir = Path.GetDirectoryName(folderPath)!;
        string folderName = Path.GetFileName(folderPath);
        string token = Guid.NewGuid().ToString("N");
        string tempLocked = Path.Combine(parentDir, $".{folderName}.{token}.tmp.locked");

        var sw = Stopwatch.StartNew();
        try
        {
            Console.WriteLine("Folder ko stream-compress aur encrypt kiya ja raha hai...");
            StreamEncryptFolder(folderPath, tempLocked, password, compressMode);
            // Move atomically only after encryption and HMAC writing succeed.
            File.Move(tempLocked, lockedFile);
        }
        finally
        {
            DeleteFileIfExists(tempLocked);
        }

        if (!keepOriginal)
        {
            try
            {
                DeleteDirectoryForce(folderPath);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Warning: Locked file ban gayi ({lockedFile}), lekin original folder delete nahi ho saka: {ex.Message}");
                return;
            }
        }

        sw.Stop();
        long finalSize = new FileInfo(lockedFile).Length;
        Console.WriteLine($"Success! Folder lock ho gaya: {lockedFile} ({FormatBytes(finalSize)}, {sw.Elapsed.TotalSeconds:F2}s)");
    }

    /// <summary>
    /// Decrypts <paramref name="lockedFile"/> to a temporary ZIP, extracts into a staging directory,
    /// moves it to <paramref name="outputFolder"/> atomically, and optionally deletes the locked file.
    /// </summary>
    static void UnlockFolder(string lockedFile, string outputFolder, string password, bool keepOriginal)
    {
        string parentDir = Path.GetDirectoryName(outputFolder) ?? Directory.GetCurrentDirectory();
        string folderName = Path.GetFileName(outputFolder);
        string token = Guid.NewGuid().ToString("N");
        string tempZip = Path.Combine(parentDir, $".{folderName}.{token}.tmp.zip");
        string tempExtractDir = Path.Combine(parentDir, $".{folderName}.{token}.tmp.dir");

        var sw = Stopwatch.StartNew();
        try
        {
            Console.WriteLine("File ko verify, decrypt aur extract kiya ja raha hai...");
            DecryptFile(lockedFile, tempZip, password);
            Directory.CreateDirectory(tempExtractDir);
            ZipFile.ExtractToDirectory(tempZip, tempExtractDir);
            // Move staging directory only after full extraction succeeds to avoid leaving partial output folders.
            Directory.Move(tempExtractDir, outputFolder);
        }
        finally
        {
            DeleteFileIfExists(tempZip);
            DeleteDirectoryForce(tempExtractDir);
        }

        if (!keepOriginal)
        {
            try
            {
                File.Delete(lockedFile);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Warning: Folder unlock ho gaya ({outputFolder}), lekin locked file delete nahi ho saki: {ex.Message}");
                return;
            }
        }

        sw.Stop();
        Console.WriteLine($"Success! Folder unlock ho gaya: {outputFolder} ({sw.Elapsed.TotalSeconds:F2}s)");
    }

    /// <summary>
    /// Encrypts a folder in a single streaming pass using v2 Encrypt-then-MAC format:
    /// [MagicV2 (6B)] [Salt (16B)] [IV (16B)] [AES-256-CBC(ZIP)] [HMAC-SHA256 Tag (32B)].
    /// </summary>
    static void StreamEncryptFolder(string folderPath, string outputFile, string password, CompressMode compressMode)
    {
        var files = new List<string>();
        var emptyDirs = new List<string>();
        long totalBytes = CollectFolderEntries(folderPath, folderPath, files, emptyDirs);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] iv = RandomNumberGenerator.GetBytes(IvSize);
        // Derive 64 bytes: first 32 bytes for AES-256 encryption, next 32 bytes for HMAC-SHA256 authentication.
        byte[] keyMaterial = Rfc2898DeriveBytes.Pbkdf2(password, salt, IterationsV2, HashAlgorithmName.SHA256, KeySize * 2);

        try
        {
            byte[] aesKey = keyMaterial.AsSpan(0, KeySize).ToArray();
            byte[] macKey = keyMaterial.AsSpan(KeySize, KeySize).ToArray();

            try
            {
                using var aes = CreateAes(aesKey, iv);
                using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
                using var outputStream = new FileStream(outputFile, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    BufferSize = BufferSize,
                    Options = FileOptions.SequentialScan
                });

                outputStream.Write(MagicV2);
                outputStream.Write(salt);
                outputStream.Write(iv);
                hmac.AppendData(MagicV2);
                hmac.AppendData(salt);
                hmac.AppendData(iv);

                // Stream ciphertext directly to outputStream while feeding those exact bytes into HMAC in memory.
                using (var hmacStream = new HmacWriteStream(outputStream, hmac))
                using (var cryptoStream = new CryptoStream(hmacStream, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true))
                {
                    using (var archive = new ZipArchive(cryptoStream, ZipArchiveMode.Create, leaveOpen: true))
                    {
                        foreach (string emptyDir in emptyDirs)
                        {
                            string dirEntryName = Path.GetRelativePath(folderPath, emptyDir).Replace('\\', '/').TrimEnd('/') + "/";
                            archive.CreateEntry(dirEntryName);
                        }

                        var progress = new ProgressReporter("Locking", totalBytes);
                        byte[] buffer = new byte[BufferSize];
                        long processedBytes = 0;

                        foreach (string filePath in files)
                        {
                            string entryName = Path.GetRelativePath(folderPath, filePath).Replace('\\', '/');
                            CompressionLevel level = GetCompressionLevel(filePath, compressMode);
                            ZipArchiveEntry entry = archive.CreateEntry(entryName, level);

                            DateTime lastWrite = File.GetLastWriteTime(filePath);
                            if (lastWrite.Year >= 1980 && lastWrite.Year <= 2107)
                            {
                                entry.LastWriteTime = lastWrite;
                            }

                            using Stream entryStream = entry.Open();
                            using var inputStream = new FileStream(filePath, new FileStreamOptions
                            {
                                Mode = FileMode.Open,
                                Access = FileAccess.Read,
                                Share = FileShare.Read,
                                BufferSize = BufferSize,
                                Options = FileOptions.SequentialScan
                            });

                            int read;
                            while ((read = inputStream.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                entryStream.Write(buffer, 0, read);
                                processedBytes += read;
                                progress.Report(processedBytes);
                            }
                        }

                        progress.Finish();
                    }

                    cryptoStream.FlushFinalBlock();
                }

                byte[] tag = hmac.GetHashAndReset();
                outputStream.Write(tag);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
                CryptographicOperations.ZeroMemory(macKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
        }
    }

    /// <summary>
    /// Recursively collects files and empty directories while skipping reparse points/symlinks.
    /// </summary>
    static long CollectFolderEntries(string rootPath, string currentDir, List<string> files, List<string> emptyDirs)
    {
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        var dirInfo = new DirectoryInfo(currentDir);
        long totalBytes = 0;
        bool hasChild = false;

        foreach (FileSystemInfo item in dirInfo.EnumerateFileSystemInfos("*", options))
        {
            hasChild = true;
            if (item is DirectoryInfo subDir)
            {
                totalBytes += CollectFolderEntries(rootPath, subDir.FullName, files, emptyDirs);
            }
            else if (item is FileInfo file)
            {
                files.Add(file.FullName);
                totalBytes += file.Length;
            }
        }

        if (!hasChild && !string.Equals(currentDir, rootPath, StringComparison.OrdinalIgnoreCase))
        {
            emptyDirs.Add(currentDir);
        }

        return totalBytes;
    }

    /// <summary>
    /// Chooses per-file compression level based on <paramref name="mode"/> and file extension.
    /// </summary>
    static CompressionLevel GetCompressionLevel(string filePath, CompressMode mode) => mode switch
    {
        CompressMode.None => CompressionLevel.NoCompression,
        CompressMode.Fast => CompressionLevel.Fastest,
        CompressMode.Optimal => CompressionLevel.Optimal,
        _ => IncompressibleExtensions.Contains(Path.GetExtension(filePath))
            ? CompressionLevel.NoCompression
            : CompressionLevel.Fastest
    };

    /// <summary>
    /// Detects the file format by checking the v2 magic header and dispatches to v2 or legacy v1 decryption.
    /// </summary>
    static void DecryptFile(string inputFile, string outputFile, string password)
    {
        using var inputStream = new FileStream(inputFile, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            BufferSize = BufferSize,
            Options = FileOptions.SequentialScan
        });

        if (inputStream.Length >= MagicV2.Length + SaltSize + IvSize + 16 + HmacSize)
        {
            Span<byte> headerMagic = stackalloc byte[MagicV2.Length];
            inputStream.ReadExactly(headerMagic);
            if (headerMagic.SequenceEqual(MagicV2))
            {
                DecryptV2(inputStream, outputFile, password);
                return;
            }
        }

        // Legacy v1 fallback (salt + iv + AES-256-CBC ciphertext, 100k iterations)
        inputStream.Position = 0;
        DecryptV1(inputStream, outputFile, password);
    }

    /// <summary>
    /// Verifies the trailing HMAC-SHA256 tag in constant time before decrypting v2 ciphertext.
    /// </summary>
    static void DecryptV2(FileStream inputStream, string outputFile, string password)
    {
        int headerSize = MagicV2.Length + SaltSize + IvSize;
        long ciphertextLength = inputStream.Length - headerSize - HmacSize;
        // AES-CBC ciphertext with PKCS7 padding must always be a positive multiple of the 16-byte block size.
        if (ciphertextLength <= 0 || ciphertextLength % 16 != 0)
        {
            throw new CryptographicException("Invalid file format or corrupted data.");
        }

        byte[] salt = new byte[SaltSize];
        byte[] iv = new byte[IvSize];
        inputStream.ReadExactly(salt);
        inputStream.ReadExactly(iv);

        byte[] keyMaterial = Rfc2898DeriveBytes.Pbkdf2(password, salt, IterationsV2, HashAlgorithmName.SHA256, KeySize * 2);
        try
        {
            byte[] aesKey = keyMaterial.AsSpan(0, KeySize).ToArray();
            byte[] macKey = keyMaterial.AsSpan(KeySize, KeySize).ToArray();

            try
            {
                // Verify HMAC before decrypting any bytes
                inputStream.Position = 0;
                var verifyProgress = new ProgressReporter("Verifying", headerSize + ciphertextLength);
                byte[] computedTag = ComputeHmac(inputStream, headerSize + ciphertextLength, macKey, verifyProgress);
                verifyProgress.Finish();

                byte[] expectedTag = new byte[HmacSize];
                inputStream.ReadExactly(expectedTag);

                if (!CryptographicOperations.FixedTimeEquals(computedTag, expectedTag))
                {
                    throw new CryptographicException("Authentication failed.");
                }

                inputStream.Position = headerSize;
                using var aes = CreateAes(aesKey, iv);
                using var outputStream = new FileStream(outputFile, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    BufferSize = BufferSize,
                    Options = FileOptions.SequentialScan
                });
                // Write-mode CryptoStream + CopyExactBytes ensures the trailing 32-byte HMAC is never fed into AES as ciphertext.
                using var cryptoStream = new CryptoStream(outputStream, aes.CreateDecryptor(), CryptoStreamMode.Write, leaveOpen: true);

                var decryptProgress = new ProgressReporter("Decrypting", ciphertextLength);
                CopyExactBytes(inputStream, cryptoStream, ciphertextLength, decryptProgress);
                decryptProgress.Finish();

                cryptoStream.FlushFinalBlock();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
                CryptographicOperations.ZeroMemory(macKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
        }
    }

    /// <summary>
    /// Backward-compatible decryption for legacy v1 archives (raw salt + IV + AES-256-CBC, 100k PBKDF2 iterations).
    /// </summary>
    static void DecryptV1(FileStream inputStream, string outputFile, string password)
    {
        if (inputStream.Length < SaltSize + IvSize + 16)
        {
            throw new CryptographicException("Invalid file format or corrupted data.");
        }

        byte[] salt = new byte[SaltSize];
        byte[] iv = new byte[IvSize];
        inputStream.ReadExactly(salt);
        inputStream.ReadExactly(iv);

        byte[] key = Rfc2898DeriveBytes.Pbkdf2(password, salt, IterationsV1, HashAlgorithmName.SHA256, KeySize);
        try
        {
            using var aes = CreateAes(key, iv);
            using var cryptoStream = new CryptoStream(inputStream, aes.CreateDecryptor(), CryptoStreamMode.Read);
            using var outputStream = new FileStream(outputFile, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = BufferSize,
                Options = FileOptions.SequentialScan
            });
            cryptoStream.CopyTo(outputStream, BufferSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Creates an AES-256-CBC cipher configured with PKCS7 padding.
    /// </summary>
    static Aes CreateAes(byte[] key, byte[] iv)
    {
        var aes = Aes.Create();
        aes.KeySize = KeySize * 8;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = key;
        aes.IV = iv;
        return aes;
    }

    /// <summary>
    /// Streams <paramref name="bytesToHash"/> from <paramref name="stream"/> into an incremental HMAC-SHA256 tag.
    /// </summary>
    static byte[] ComputeHmac(Stream stream, long bytesToHash, byte[] macKey, ProgressReporter? progress = null)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
        ReadExactChunked(
            stream,
            bytesToHash,
            (buffer, count) => hmac.AppendData(buffer, 0, count),
            "Unexpected end of stream while verifying integrity.",
            progress);
        return hmac.GetHashAndReset();
    }

    /// <summary>
    /// Copies an exact byte count from <paramref name="source"/> to <paramref name="destination"/> without reading past the boundary.
    /// </summary>
    static void CopyExactBytes(Stream source, Stream destination, long bytesToCopy, ProgressReporter? progress = null)
    {
        ReadExactChunked(
            source,
            bytesToCopy,
            (buffer, count) => destination.Write(buffer, 0, count),
            "Unexpected end of stream while decrypting.",
            progress);
    }

    /// <summary>
    /// Shared constant-memory chunk reader that throws if EOF is reached before <paramref name="totalBytes"/> are read.
    /// </summary>
    static void ReadExactChunked(Stream stream, long totalBytes, Action<byte[], int> onChunk, string eofMessage, ProgressReporter? progress = null)
    {
        byte[] buffer = new byte[BufferSize];
        long remaining = totalBytes;
        long processed = 0;

        while (remaining > 0)
        {
            int toRead = (int)Math.Min(buffer.Length, remaining);
            int read = stream.Read(buffer, 0, toRead);
            if (read == 0)
            {
                throw new EndOfStreamException(eofMessage);
            }

            onChunk(buffer, read);
            remaining -= read;
            processed += read;
            progress?.Report(processed);
        }
    }

    /// <summary>
    /// Deletes a file if present; used inside cleanup finally blocks.
    /// </summary>
    static void DeleteFileIfExists(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// Recursively deletes a directory after clearing ReadOnly attributes (e.g., .git objects on Windows).
    /// </summary>
    static void DeleteDirectoryForce(string path)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

        // Skip reparse points/symlinks so we don't traverse outside the target folder.
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        var rootInfo = new DirectoryInfo(path);
        foreach (FileSystemInfo entry in rootInfo.EnumerateFileSystemInfos("*", options))
        {
            if ((entry.Attributes & FileAttributes.ReadOnly) != 0)
            {
                entry.Attributes &= ~FileAttributes.ReadOnly;
            }
        }

        if ((rootInfo.Attributes & FileAttributes.ReadOnly) != 0)
        {
            rootInfo.Attributes &= ~FileAttributes.ReadOnly;
        }

        Directory.Delete(path, recursive: true);
    }

    /// <summary>
    /// Formats a byte count into a human-readable size string (B, KB, MB, GB, TB).
    /// </summary>
    static string FormatBytes(long bytes)
    {
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        double value = bytes;
        int unitIndex = 0;
        while (value >= 1024 && unitIndex < units.Length - 1)
        {
            value /= 1024;
            unitIndex++;
        }
        return $"{value:0.##} {units[unitIndex]}";
    }

    /// <summary>
    /// Reads a password from stdin (when redirected) or masks interactive console keystrokes with '*'.
    /// </summary>
    static string ReadPassword()
    {
        if (Console.IsInputRedirected)
        {
            return Console.ReadLine() ?? string.Empty;
        }

        var sb = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                break;
            }

            if (key.Key == ConsoleKey.Backspace && sb.Length > 0)
            {
                sb.Length--;
                Console.Write("\b \b");
            }
            else if (!char.IsControl(key.KeyChar))
            {
                sb.Append(key.KeyChar);
                Console.Write('*');
            }
        }

        return sb.ToString();
    }

    /// <summary>
    /// Returns the assembly informational version (set via &lt;Version&gt; in locker.csproj).
    /// </summary>
    static string GetVersion()
    {
        var assembly = Assembly.GetExecutingAssembly();
        string? infoVersion = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVersion))
        {
            return infoVersion;
        }

        return assembly.GetName().Version?.ToString(3) ?? "0.0.0";
    }

    /// <summary>
    /// Prints CLI usage instructions and available flags.
    /// </summary>
    static void ShowHelp()
    {
        Console.WriteLine($"locker {GetVersion()}");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  locker lock <folder-path> [--keep] [--compress <mode>]");
        Console.WriteLine("  locker unlock <file.locked> [--keep]");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  -k, --keep               Original folder ya .locked file ko delete na karein");
        Console.WriteLine("  -c, --compress <mode>    auto (default), fast, optimal, none");
        Console.WriteLine("  -v, --version            Version dikhayein");
        Console.WriteLine("  -h, --help               Usage help dikhayein");
    }

    /// <summary>
    /// Write-through stream wrapper that mirrors every written ciphertext byte into an IncrementalHash HMAC.
    /// </summary>
    sealed class HmacWriteStream : Stream
    {
        private readonly Stream _inner;
        private readonly IncrementalHash _hmac;

        public HmacWriteStream(Stream inner, IncrementalHash hmac)
        {
            _inner = inner;
            _hmac = hmac;
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => _inner.Flush();

        public override void Write(byte[] buffer, int offset, int count)
        {
            _inner.Write(buffer, offset, count);
            _hmac.AppendData(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            _inner.Write(buffer);
            _hmac.AppendData(buffer);
        }

        public override void WriteByte(byte value)
        {
            _inner.WriteByte(value);
            Span<byte> one = stackalloc byte[1];
            one[0] = value;
            _hmac.AppendData(one);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    /// <summary>
    /// Throttled single-line console progress indicator for interactive terminals.
    /// </summary>
    sealed class ProgressReporter
    {
        private readonly string _label;
        private readonly long _totalBytes;
        private readonly bool _enabled;
        private readonly Stopwatch _timer = Stopwatch.StartNew();
        private long _lastReportMs = -250;
        private int _lastLineLength;

        public ProgressReporter(string label, long totalBytes)
        {
            _label = label;
            _totalBytes = totalBytes;
            _enabled = !Console.IsOutputRedirected && totalBytes > 0;
        }

        public void Report(long processedBytes)
        {
            if (!_enabled) return;
            long now = _timer.ElapsedMilliseconds;
            if (now - _lastReportMs < 250 && processedBytes < _totalBytes) return;

            _lastReportMs = now;
            double pct = Math.Min(100.0, processedBytes * 100.0 / _totalBytes);
            string text = $"  {_label}: {pct:0.0}% ({FormatBytes(processedBytes)} / {FormatBytes(_totalBytes)})";
            int pad = Math.Max(0, _lastLineLength - text.Length);
            Console.Write($"\r{text}{new string(' ', pad)}");
            _lastLineLength = text.Length;
        }

        public void Finish()
        {
            if (!_enabled || _lastLineLength == 0) return;
            Console.Write($"\r{new string(' ', _lastLineLength)}\r");
            _lastLineLength = 0;
        }
    }
}
