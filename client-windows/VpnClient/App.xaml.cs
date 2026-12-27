using System.Windows;
using VpnClient.Services;

namespace VpnClient;

public partial class App : Application
{
    private readonly Mutex _instance = new(false, @"Local\WgVpnClient.Desktop");
    internal const string ResumeFlag = "--resume-connection";
    internal static string? ResumeNodeId { get; private set; }

    internal static bool IsAdministrator()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(identity)
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += (_, a) => ClientLog.Write("crash.dispatcher", a.Exception, level: "FATAL");
        AppDomain.CurrentDomain.UnhandledException += (_, a) =>
            ClientLog.Write("crash.domain", a.ExceptionObject as Exception, level: "FATAL");
        TaskScheduler.UnobservedTaskException += (_, a) => ClientLog.Write("task.unobserved", a.Exception);
        Exit += (_, a) => ClientLog.Write("app.exit", exit: a.ApplicationExitCode);
        ClientLog.Write("app.start", detail: $"build={typeof(App).Module.ModuleVersionId} admin={IsAdministrator()} resume={e.Args is [ResumeFlag, _]}");
        if (e.Args is [ResumeFlag, var nodeId] && IsAdministrator())
            ResumeNodeId = nodeId;
        try
        {
            if (!_instance.WaitOne(ResumeNodeId == null ? 0 : 10000))
            {
                ClientLog.Write("app.duplicate", level: "WARN");
                MessageBox.Show("客户端已经运行，请使用已打开的窗口。");
                Shutdown();
                return;
            }
        }
        catch (AbandonedMutexException) { /* Previous instance exited unexpectedly. */ }
        base.OnStartup(e);
    }
}
