// MalSight collector test: 1,000 known file operations (200 each of create,
// write, read, rename, delete), logged by the program itself, so the ETW
// collector can be checked against the truth. Touches only its own folder
// %USERPROFILE%\Documents\MalSightOps.
using System;
using System.Diagnostics;
using System.IO;

static class MalSightFileOps
{
    static int Main()
    {
        string root = Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), "Documents", "MalSightOps");
        Directory.CreateDirectory(root);
        int pid = Process.GetCurrentProcess().Id;
        using (StreamWriter log = new StreamWriter(@"C:\malsight\fileops.log"))
        {
            for (int i = 0; i < 200; i++)
            {
                string a = Path.Combine(root, "f" + i.ToString("000") + ".txt"), b = a + ".new";
                using (FileStream s = new FileStream(a, FileMode.CreateNew)) { }
                log.WriteLine(pid + "\tcreate\t" + a);
                using (FileStream s = new FileStream(a, FileMode.Open, FileAccess.Write)) s.Write(new byte[1000 + i], 0, 1000 + i);
                log.WriteLine(pid + "\twrite\t" + a);
                File.ReadAllBytes(a);
                log.WriteLine(pid + "\tread\t" + a);
                File.Move(a, b);
                log.WriteLine(pid + "\trename\t" + a);
                File.Delete(b);
                log.WriteLine(pid + "\tdelete\t" + b);
            }
        }
        return 0;
    }
}
