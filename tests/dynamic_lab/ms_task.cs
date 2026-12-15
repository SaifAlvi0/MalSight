// MalSight scheduled-task test programs (harmless). They use the Task Scheduler
// interface directly, so no "schtasks" command line gives them away: MalSight
// has to notice from the task itself.
//
//   ms_task_new.exe       registers a new task (as malware does to survive a restart)
//   ms_task_command.exe   changes the command of a task that already existed
//   ms_task_date.exe      changes only the date of that task (as Windows does)
//
// "ms_task_*.exe setup" registers that existing task before the baseline.
// The commands only echo a word, and their dates are years away, so no task runs.
using System;
using System.IO;
using System.Reflection;

static class MalSightTask
{
    const string Name = "MalSightLabTask";

    static object Call(object o, string name, BindingFlags kind, params object[] args)
    {
        return o.GetType().InvokeMember(name, kind, null, o, args);
    }
    static object Run(object o, string name, params object[] args) { return Call(o, name, BindingFlags.InvokeMethod, args); }

    static void Register(string name, string word, int year)
    {
        string xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
            + "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            + "<Triggers><TimeTrigger><StartBoundary>" + year + "-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>"
            + "<Settings><Enabled>true</Enabled></Settings>"
            + "<Actions Context=\"Author\"><Exec><Command>cmd.exe</Command><Arguments>/c echo " + word + "</Arguments></Exec></Actions></Task>";
        object service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
        Run(service, "Connect", Type.Missing, Type.Missing, Type.Missing, Type.Missing);
        object folder = Run(service, "GetFolder", "\\");
        // 6 = create or update, 3 = run only as the logged-on user
        Run(folder, "RegisterTask", name, xml, 6, null, null, 3, null);
    }

    static int Main(string[] args)
    {
        try
        {
            if (args.Length > 0 && args[0] == "setup") { Register(Name, "MALSIGHT", 2040); return 0; }
#if MODE_NEW
            Register("MalSightLabNew", "MALSIGHT_NEW", 2040);
#elif MODE_COMMAND
            Register(Name, "MALSIGHT_CHANGED", 2040);
#else
            Register(Name, "MALSIGHT", 2041);
#endif
            return 0;
        }
        catch (Exception ex)
        {
            File.WriteAllText(Path.Combine(Path.GetTempPath(), "ms_task_error.txt"), ex.ToString());
            return 2;
        }
    }
}
