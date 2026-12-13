// MalSight benign control - an ordinary "backup and tidy-up" program, for the
// false-alarm side of the ransomware evaluation. Everything it does is what
// legitimate software does every day, and several actions are exactly what an
// entropy-only detector mistakes for ransomware:
//   * copies every MalSightLab file in Documents into a dated Backup folder
//     (many new files, quickly);
//   * zips the Finance folder (a new high-entropy file - with a valid header);
//   * appends a line to every .txt note (many modifications, still text);
//   * renames the CSV exports to *.csv.bak (a shared new extension - a known one);
//   * deletes the old archive.
// It refuses to run outside the MalSight lab, like the simulator.
using System;
using System.IO;
using System.IO.Compression;

static class MalSightBenignBackup
{
    static int Main()
    {
        string profile = Environment.GetEnvironmentVariable("USERPROFILE");
        string lab = Path.Combine(profile, "Documents", "MalSightLab");
        if (!File.Exists(Path.Combine(lab, "MALSIGHT_LAB.txt")))
        {
            Console.WriteLine("MalSight lab not found - nothing to do.");
            return 1;
        }
        string backup = Path.Combine(lab, "Backup_" + DateTime.Now.ToString("yyyyMMdd"));
        foreach (string file in Directory.GetFiles(lab, "*", SearchOption.AllDirectories))
        {
            if (file.StartsWith(backup)) continue;
            string target = Path.Combine(backup, file.Substring(lab.Length + 1));
            Directory.CreateDirectory(Path.GetDirectoryName(target));
            File.Copy(file, target, true);
        }
        string finance = Path.Combine(lab, "Finance");
        if (Directory.Exists(finance))
            ZipFile.CreateFromDirectory(finance, Path.Combine(lab, "Finance_backup.zip"));
        foreach (string note in Directory.GetFiles(lab, "*_notes.txt", SearchOption.AllDirectories))
            if (!note.StartsWith(backup)) File.AppendAllText(note, "\r\nReviewed " + DateTime.Now.ToString("u") + "\r\n");
        foreach (string csv in Directory.GetFiles(lab, "*_export.csv", SearchOption.AllDirectories))
            if (!csv.StartsWith(backup)) File.Move(csv, csv + ".bak");
        string old = Path.Combine(lab, "Archive", "old_reports_2025.zip");
        if (File.Exists(old)) File.Delete(old);
        Console.WriteLine("Backup finished.");
        return 0;
    }
}
