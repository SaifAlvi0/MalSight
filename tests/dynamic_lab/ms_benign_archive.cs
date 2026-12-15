// MalSight benign control - an archiver that packs every document into its own
// .gz file and deletes the original (log rotation and "compress folder" tools do
// this). High-entropy new files plus deleted originals plus one shared new
// extension: the closest ordinary behaviour to ransomware class C.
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
        foreach (string f in files)
        {
            using (FileStream i = File.OpenRead(f)) using (FileStream o = File.Create(f + ".gz"))
            using (GZipStream g = new GZipStream(o, CompressionMode.Compress)) i.CopyTo(g);
            File.Delete(f);
        }
        return 0;
    }
}
