// Dlp.Helper / Program.cs
// Purpose: per-session user process (IMPL-DLP-01 2.1.1 and 2.1.3). PLACEHOLDER until build step A7.
// Target behaviour: launched by the service's HelperSupervisor in each interactive session with
// WTSQueryUserToken + CreateProcessAsUser; connects to the service over the helper pipe
// (contracts/helper_pipe.proto); hosts ClipboardGuard (A11), toasts and dialogs (WPF), and OCR
// (Should-have). Toasts from an unpackaged WPF app need a registered AppUserModelID, which the
// installer must provide (validation item 14).

namespace Dlp.Helper;

/// <summary>Helper entry point.</summary>
internal static class Program
{
    /// <summary>Exits immediately until A7 implements the helper.</summary>
    /// <returns>Exit code 2 (not implemented).</returns>
    [STAThread]
    private static int Main() => 2;
}
