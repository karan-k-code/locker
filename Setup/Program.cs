using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

/// <summary>
/// Standalone Windows installer/uninstaller for locker.
/// Extracts the embedded locker.exe payload to %LOCALAPPDATA%\Programs\locker and manages the User PATH entry.
/// </summary>
class Program
{
    private const string ResourceName = "locker.exe";
    private const string ExeName = "locker.exe";
    private const uint WmSettingChange = 0x001A;
    private const uint SmtoAbortIfHung = 0x0002;
    private static readonly IntPtr HwndBroadcast = new(0xffff);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr SendMessageTimeout(
        IntPtr hWnd,
        uint msg,
        IntPtr wParam,
        string lParam,
        uint fuFlags,
        uint uTimeout,
        out IntPtr lpdwResult);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetConsoleProcessList(uint[] processList, uint processCount);

    /// <summary>
    /// Parses installer CLI flags (--uninstall, --version, --help) and executes install or uninstall.
    /// </summary>
    static int Main(string[] args)
    {
        bool uninstall = false;
        foreach (string arg in args)
        {
            if (arg is "-u" or "--uninstall")
            {
                uninstall = true;
            }
            else if (arg is "-v" or "--version")
            {
                Console.WriteLine($"locker setup {GetVersion()}");
                return 0;
            }
            else if (arg is "-h" or "--help" or "/?")
            {
                ShowHelp();
                return 0;
            }
            else
            {
                Console.Error.WriteLine($"Unknown option: {arg}");
                ShowHelp();
                return 1;
            }
        }

        string installDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Programs",
            "locker");
        string targetExe = Path.Combine(installDir, ExeName);

        int exitCode = 0;
        try
        {
            if (uninstall)
            {
                Uninstall(installDir, targetExe);
            }
            else
            {
                Install(installDir, targetExe);
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Setup failed: {ex.Message}");
            exitCode = 1;
        }

        PauseIfDoubleClicked();
        return exitCode;
    }

    /// <summary>
    /// Extracts the embedded locker.exe resource atomically into <paramref name="targetExe"/>
    /// and registers <paramref name="installDir"/> in the User PATH environment variable.
    /// </summary>
    static void Install(string installDir, string targetExe)
    {
        Console.WriteLine($"Installing locker {GetVersion()}...");
        Directory.CreateDirectory(installDir);

        using Stream? payload = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName);
        if (payload is null)
        {
            throw new InvalidOperationException($"Embedded resource '{ResourceName}' not found.");
        }

        string tempExe = Path.Combine(installDir, $".{ExeName}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var fs = new FileStream(tempExe, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                payload.CopyTo(fs);
            }

            File.Move(tempExe, targetExe, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempExe))
            {
                File.Delete(tempExe);
            }
        }

        bool pathUpdated = EnsureUserPathContains(installDir);
        if (pathUpdated)
        {
            BroadcastEnvironmentChange();
        }

        Console.WriteLine($"Installed: {targetExe}");
        Console.WriteLine(pathUpdated
            ? $"Added to User PATH: {installDir}"
            : $"Already in User PATH: {installDir}");
        Console.WriteLine();
        Console.WriteLine("Setup complete! Naye terminal me ab short command use karein:");
        Console.WriteLine("  locker lock <folder-path> [--keep]");
        Console.WriteLine("  locker unlock <file.locked> [--keep]");
    }

    /// <summary>
    /// Removes locker.exe, cleans up an empty install directory, and strips the entry from User PATH.
    /// </summary>
    static void Uninstall(string installDir, string targetExe)
    {
        Console.WriteLine("Uninstalling locker...");

        if (File.Exists(targetExe))
        {
            File.Delete(targetExe);
            Console.WriteLine($"Removed: {targetExe}");
        }

        if (Directory.Exists(installDir) && Directory.GetFileSystemEntries(installDir).Length == 0)
        {
            Directory.Delete(installDir);
        }

        if (RemoveFromUserPath(installDir))
        {
            BroadcastEnvironmentChange();
            Console.WriteLine($"Removed from User PATH: {installDir}");
        }

        Console.WriteLine("Uninstall complete.");
    }

    /// <summary>
    /// Adds <paramref name="dir"/> to the User PATH variable if not already present (case-insensitive).
    /// </summary>
    static bool EnsureUserPathContains(string dir)
    {
        string normalizedTarget = NormalizeDir(dir);
        string current = Environment.GetEnvironmentVariable("Path", EnvironmentVariableTarget.User) ?? string.Empty;

        var entries = new List<string>();
        bool exists = false;
        foreach (string raw in current.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = raw.Trim();
            if (trimmed.Length == 0) continue;
            entries.Add(trimmed);
            if (string.Equals(NormalizeDir(trimmed), normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                exists = true;
            }
        }

        if (exists)
        {
            return false;
        }

        entries.Add(dir);
        Environment.SetEnvironmentVariable("Path", string.Join(';', entries), EnvironmentVariableTarget.User);
        return true;
    }

    /// <summary>
    /// Removes <paramref name="dir"/> from the User PATH variable if present.
    /// </summary>
    static bool RemoveFromUserPath(string dir)
    {
        string normalizedTarget = NormalizeDir(dir);
        string current = Environment.GetEnvironmentVariable("Path", EnvironmentVariableTarget.User) ?? string.Empty;

        var kept = new List<string>();
        bool removed = false;
        foreach (string raw in current.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = raw.Trim();
            if (trimmed.Length == 0) continue;
            if (string.Equals(NormalizeDir(trimmed), normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                removed = true;
                continue;
            }
            kept.Add(trimmed);
        }

        if (!removed)
        {
            return false;
        }

        Environment.SetEnvironmentVariable("Path", string.Join(';', kept), EnvironmentVariableTarget.User);
        return true;
    }

    static string NormalizeDir(string path) =>
        path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    /// <summary>
    /// Notifies Explorer and new processes that environment variables changed.
    /// </summary>
    static void BroadcastEnvironmentChange()
    {
        SendMessageTimeout(HwndBroadcast, WmSettingChange, IntPtr.Zero, "Environment", SmtoAbortIfHung, 1000, out _);
    }

    /// <summary>
    /// Keeps the console window open when launched by double-clicking in Explorer (console process count == 1),
    /// while exiting immediately when run from an existing terminal or automated script.
    /// </summary>
    static void PauseIfDoubleClicked()
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
        {
            return;
        }

        uint[] list = new uint[2];
        if (GetConsoleProcessList(list, 2) == 1)
        {
            Console.WriteLine();
            Console.Write("Press any key to exit...");
            Console.ReadKey(intercept: true);
        }
    }

    /// <summary>
    /// Returns the installer informational version (set via &lt;Version&gt; in Setup.csproj).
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
    /// Prints installer usage options.
    /// </summary>
    static void ShowHelp()
    {
        Console.WriteLine($"locker setup {GetVersion()}");
        Console.WriteLine();
        Console.WriteLine("Usage:");
        Console.WriteLine("  setup.exe              Install locker and add to User PATH");
        Console.WriteLine("  setup.exe --uninstall  Remove locker and clean User PATH");
        Console.WriteLine("  setup.exe --version    Show installer version");
    }
}
