using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

class Program
{
    private const string LockedExtension = ".locked";
    private static readonly byte[] MagicV2 = { (byte)'L', (byte)'C', (byte)'K', (byte)'R', 0x00, 0x02 };

    private const int SaltSize = 16;
    private const int IvSize = 16;
    private const int KeySize = 32;     // AES-256
    private const int HmacSize = 32;    // HMAC-SHA256
    private const int BufferSize = 64 * 1024;

    private const int IterationsV1 = 100_000;
    private const int IterationsV2 = 600_000;

    static int Main(string[] args)
    {
        if (!TryParseArgs(args, out string command, out string targetPath, out bool keepOriginal, out bool showHelp, out bool showVersion))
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
                "lock" => HandleLock(targetPath, keepOriginal) ? 0 : 1,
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

    static bool TryParseArgs(string[] args, out string command, out string targetPath, out bool keepOriginal, out bool showHelp, out bool showVersion)
    {
        command = string.Empty;
        targetPath = string.Empty;
        keepOriginal = false;
        showHelp = false;
        showVersion = false;

        var positional = new List<string>();
        foreach (string arg in args)
        {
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

    static bool HandleLock(string rawPath, bool keepOriginal)
    {
        string fullPath = Path.GetFullPath(rawPath);
        string folderPath = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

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

        LockFolder(folderPath, lockedFile, password, keepOriginal);
        return true;
    }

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

    static void LockFolder(string folderPath, string lockedFile, string password, bool keepOriginal)
    {
        string parentDir = Path.GetDirectoryName(folderPath)!;
        string folderName = Path.GetFileName(folderPath);
        string token = Guid.NewGuid().ToString("N");
        string tempZip = Path.Combine(parentDir, $".{folderName}.{token}.tmp.zip");
        string tempLocked = Path.Combine(parentDir, $".{folderName}.{token}.tmp.locked");

        var sw = Stopwatch.StartNew();
        try
        {
            Console.WriteLine("Folder ko compress aur encrypt kiya ja raha hai...");
            ZipFile.CreateFromDirectory(folderPath, tempZip, CompressionLevel.Optimal, includeBaseDirectory: false);
            EncryptFile(tempZip, tempLocked, password);
            File.Move(tempLocked, lockedFile);
        }
        finally
        {
            DeleteFileIfExists(tempZip);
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

    static void EncryptFile(string inputFile, string outputFile, string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] iv = RandomNumberGenerator.GetBytes(IvSize);
        byte[] keyMaterial = Rfc2898DeriveBytes.Pbkdf2(password, salt, IterationsV2, HashAlgorithmName.SHA256, KeySize * 2);

        try
        {
            byte[] aesKey = keyMaterial.AsSpan(0, KeySize).ToArray();
            byte[] macKey = keyMaterial.AsSpan(KeySize, KeySize).ToArray();

            try
            {
                using var aes = CreateAes(aesKey, iv);
                using var outputStream = new FileStream(outputFile, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);

                outputStream.Write(MagicV2);
                outputStream.Write(salt);
                outputStream.Write(iv);

                using (var cryptoStream = new CryptoStream(outputStream, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true))
                using (var inputStream = new FileStream(inputFile, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    inputStream.CopyTo(cryptoStream, BufferSize);
                    cryptoStream.FlushFinalBlock();
                }

                // Authenticate entire header + ciphertext (Encrypt-then-MAC)
                outputStream.Position = 0;
                byte[] tag = ComputeHmac(outputStream, outputStream.Length, macKey);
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

    static void DecryptFile(string inputFile, string outputFile, string password)
    {
        using var inputStream = new FileStream(inputFile, FileMode.Open, FileAccess.Read, FileShare.Read);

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

    static void DecryptV2(FileStream inputStream, string outputFile, string password)
    {
        int headerSize = MagicV2.Length + SaltSize + IvSize;
        long ciphertextLength = inputStream.Length - headerSize - HmacSize;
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
                byte[] computedTag = ComputeHmac(inputStream, headerSize + ciphertextLength, macKey);
                byte[] expectedTag = new byte[HmacSize];
                inputStream.ReadExactly(expectedTag);

                if (!CryptographicOperations.FixedTimeEquals(computedTag, expectedTag))
                {
                    throw new CryptographicException("Authentication failed.");
                }

                inputStream.Position = headerSize;
                using var aes = CreateAes(aesKey, iv);
                using var outputStream = new FileStream(outputFile, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                using var cryptoStream = new CryptoStream(outputStream, aes.CreateDecryptor(), CryptoStreamMode.Write, leaveOpen: true);

                CopyExactBytes(inputStream, cryptoStream, ciphertextLength);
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
            using var outputStream = new FileStream(outputFile, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            cryptoStream.CopyTo(outputStream, BufferSize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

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

    static byte[] ComputeHmac(Stream stream, long bytesToHash, byte[] macKey)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
        ReadExactChunked(
            stream,
            bytesToHash,
            (buffer, count) => hmac.AppendData(buffer, 0, count),
            "Unexpected end of stream while verifying integrity.");
        return hmac.GetHashAndReset();
    }

    static void CopyExactBytes(Stream source, Stream destination, long bytesToCopy)
    {
        ReadExactChunked(
            source,
            bytesToCopy,
            (buffer, count) => destination.Write(buffer, 0, count),
            "Unexpected end of stream while decrypting.");
    }

    static void ReadExactChunked(Stream stream, long totalBytes, Action<byte[], int> onChunk, string eofMessage)
    {
        byte[] buffer = new byte[BufferSize];
        long remaining = totalBytes;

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
        }
    }

    static void DeleteFileIfExists(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    static void DeleteDirectoryForce(string path)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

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

    static void ShowHelp()
    {
        Console.WriteLine($"locker {GetVersion()}");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  locker lock <folder-path> [--keep]");
        Console.WriteLine("  locker unlock <file.locked> [--keep]");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  -k, --keep     Original folder ya .locked file ko delete na karein");
        Console.WriteLine("  -v, --version  Version dikhayein");
        Console.WriteLine("  -h, --help     Usage help dikhayein");
    }
}
