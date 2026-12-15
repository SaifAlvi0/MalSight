// MalSight benign control - saves every Office and text document the way Word
// does: write a temporary file, move the original aside, move the new file into
// place, delete the old one. Creates, renames and deletes in bulk, which is
// close to ransomware class B, but the documents stay valid documents.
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
        for (int round = 0; round < 2; round++)
            foreach (string f in files)
            {
                string ext = Path.GetExtension(f).ToLowerInvariant();
                if (ext != ".docx" && ext != ".xlsx" && ext != ".txt") continue;
                string fresh = Path.Combine(Path.GetDirectoryName(f), "~WRD" + round + Guid.NewGuid().ToString("N").Substring(0, 4) + ".tmp");
                string old = Path.Combine(Path.GetDirectoryName(f), "~WRL" + Guid.NewGuid().ToString("N").Substring(0, 4) + ".tmp");
                if (ext == ".txt") File.WriteAllText(fresh, File.ReadAllText(f) + "\r\nEdited " + DateTime.Now + "\r\n");
                else
                    using (ZipArchive a = ZipFile.OpenRead(f)) using (ZipArchive b = ZipFile.Open(fresh, ZipArchiveMode.Create))
                        foreach (ZipArchiveEntry e in a.Entries)
                            using (Stream i = e.Open()) using (Stream o = b.CreateEntry(e.FullName).Open()) i.CopyTo(o);
                File.Move(f, old); File.Move(fresh, f); File.Delete(old);
                Thread.Sleep(20);
            }
        return 0;
    }
}
