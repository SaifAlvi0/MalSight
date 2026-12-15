// MalSight benign control - copies 1,000 files into a new folder as fast as it
// can: the highest write rate in the test set, with nothing destroyed.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Threading;

static class Program
{
    static int Main()
    {
        string profile = Environment.GetEnvironmentVariable("USERPROFILE");
        string lab = Path.Combine(profile, "Documents", "MalSightLab");
        if (!File.Exists(Path.Combine(lab, "MALSIGHT_LAB.txt"))) return 1;
        List<string> files = new List<string>();
        foreach (string f in Directory.GetFiles(lab, "*", SearchOption.AllDirectories))
        {
            string n = Path.GetFileName(f);
            if (!n.StartsWith("!000_") && !n.StartsWith("zz_") && f.IndexOf("\\.vault\\") < 0 && n != "MALSIGHT_LAB.txt") files.Add(f);
        }
        string target = Path.Combine(lab, "Export"); Directory.CreateDirectory(target);
        for (int i = 0; i < 1000; i++)
            File.Copy(files[i % files.Count], Path.Combine(target, i.ToString("0000") + "_" + Path.GetFileName(files[i % files.Count])));
        return 0;
    }
}
