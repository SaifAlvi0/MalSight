// MalSight guest collector: file, process and registry telemetry from Windows'
// own kernel event tracing (ETW), with the process that did each thing.
//
//   malsight_etw.exe <output.jsonl> <stop-file> <max-seconds>
//
// Written for MalSight, no third-party library: it talks to ETW through the
// Windows API (advapi32). It only measures. Nothing here decides whether
// something is ransomware - that is the host's behaviour engine, which the
// sample cannot reach.
//
//   * Microsoft-Windows-Kernel-File: create, read, write, rename, delete,
//     directory listing. Writes on one handle are coalesced into one "write"
//     record when the handle is cleaned up (bytes, first/last offset).
//   * After each such record a worker re-opens the file and measures it:
//     Shannon entropy (whole file, first 4 KB), chi-square, share of random
//     4 KB blocks, size and first bytes. "Measure on close, not on write".
//   * Microsoft-Windows-Kernel-Process: start, stop, cryptography DLL loads.
//   * Microsoft-Windows-Kernel-Registry: a few named values (wallpaper,
//     Defender switches). Run keys and command lines come from Sysmon.
//   * Microsoft-Windows-DNS-Client: names a process asks for, seen even when
//     the guest has no network and the question never leaves the machine.
//
// Scope: user folders (C:\Users, without AppData) in full. Built in the guest
// with the C# compiler that ships with Windows (C# 5 syntax).
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

unsafe static class MalSightEtw
{
    const string Session = "MalSightETW";
    static readonly Guid FileProvider = new Guid("edd08927-9cc4-4e65-b970-c2560fb5c289");
    static readonly Guid ProcessProvider = new Guid("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
    static readonly Guid RegistryProvider = new Guid("70eb4f03-c1de-4f73-a051-33d13d5413bd");
    static readonly Guid DnsProvider = new Guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
    const long Epoch = 116444736000000000L;          // 1970-01-01 as FILETIME

    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern uint StartTraceW(out ulong handle, string name, IntPtr properties);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern uint ControlTraceW(ulong handle, string name, IntPtr properties, uint code);
    [DllImport("advapi32")]
    static extern uint EnableTraceEx2(ulong handle, ref Guid provider, uint code, byte level,
                                      ulong any, ulong all, uint timeout, IntPtr parameters);
    [DllImport("advapi32", SetLastError = true)]
    static extern ulong OpenTraceW(IntPtr logfile);
    [DllImport("advapi32")]
    static extern uint ProcessTrace(ulong[] handles, uint count, IntPtr start, IntPtr end);
    [DllImport("advapi32")]
    static extern uint CloseTrace(ulong handle);
    [DllImport("kernel32", CharSet = CharSet.Unicode)]
    static extern uint QueryDosDeviceW(string device, StringBuilder target, int max);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate void RecordCallback(byte* record);

    sealed class Handle
    {
        public string Path; public int Pid; public bool Created, DeleteOnClose;
        public long Written, Read, First = -1, Last = -1; public int Writes;
    }
    sealed class Measure { public string Path; public int Pid; public long Ts; public long Id; }

    static readonly Dictionary<ulong, Handle> handles = new Dictionary<ulong, Handle>();
    static readonly Dictionary<string, string> devices = new Dictionary<string, string>();
    static readonly ConcurrentDictionary<string, string> renamed =
        new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    static readonly HashSet<string> seenOnce = new HashSet<string>();
    static readonly BlockingCollection<Measure> queue = new BlockingCollection<Measure>();
    static StreamWriter output;
    static readonly object gate = new object();
    static long nextId, events;
    static int self;
    static RecordCallback keepAlive;

    static int Main(string[] args)
    {
        if (args.Length < 3) return 2;
        self = Process.GetCurrentProcess().Id;
        output = new StreamWriter(new FileStream(args[0], FileMode.Create, FileAccess.Write,
                                  FileShare.ReadWrite), new UTF8Encoding(false), 1 << 16);
        for (char c = 'A'; c <= 'Z'; c++)
        {
            StringBuilder sb = new StringBuilder(512);
            if (QueryDosDeviceW(c + ":", sb, 512) != 0) devices[sb.ToString()] = c + ":";
        }
        Stop();                                        // a session left by an earlier run
        IntPtr props = Properties();
        ulong session;
        uint rc = StartTraceW(out session, Session, props);
        if (rc != 0) { Line("{\"op\":\"error\",\"what\":\"StartTrace\",\"code\":" + rc + "}"); output.Flush(); return 3; }
        Enable(session, FileProvider, 0x10 | 0x20 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000);
        Enable(session, ProcessProvider, 0x10 | 0x40);
        Enable(session, RegistryProvider, 0x100);
        Enable(session, DnsProvider, 0);

        keepAlive = new RecordCallback(OnRecord);
        IntPtr log = Marshal.AllocHGlobal(448);
        for (int i = 0; i < 448; i++) Marshal.WriteByte(log, i, 0);
        Marshal.WriteIntPtr(log, 8, Marshal.StringToHGlobalUni(Session));
        Marshal.WriteInt32(log, 28, 0x100 | 0x10000000);   // real time, event records
        Marshal.WriteIntPtr(log, 424, Marshal.GetFunctionPointerForDelegate(keepAlive));
        ulong trace = OpenTraceW(log);
        if (trace == ulong.MaxValue) { Line("{\"op\":\"error\",\"what\":\"OpenTrace\",\"code\":" + Marshal.GetLastWin32Error() + "}"); output.Flush(); Stop(); return 4; }

        Thread consumer = new Thread(delegate() { ProcessTrace(new ulong[] { trace }, 1, IntPtr.Zero, IntPtr.Zero); });
        consumer.IsBackground = true; consumer.Priority = ThreadPriority.AboveNormal; consumer.Start();
        Thread[] workers = new Thread[2];
        for (int i = 0; i < workers.Length; i++)
        {
            workers[i] = new Thread(Worker); workers[i].IsBackground = true; workers[i].Start();
        }
        Line("{\"op\":\"start\",\"ts\":" + Num(Now()) + ",\"pid\":" + self + "}");
        lock (gate) output.Flush();
        File.WriteAllText(args[0] + ".ready", "ready");

        Stopwatch clock = Stopwatch.StartNew();
        int limit = int.Parse(args[2], CultureInfo.InvariantCulture);
        while (clock.Elapsed.TotalSeconds < limit && !File.Exists(args[1]))
        {
            Thread.Sleep(100);
            ControlTraceW(session, null, Properties(), 3);   // flush: low latency
            lock (gate) output.Flush();
        }
        ControlTraceW(session, null, Properties(), 3);
        Thread.Sleep(700);
        IntPtr last = Properties();
        ControlTraceW(session, null, last, 1);               // stop
        uint lost = (uint)Marshal.ReadInt32(last, 88) + (uint)Marshal.ReadInt32(last, 100);
        CloseTrace(trace);
        consumer.Join(5000);
        queue.CompleteAdding();
        foreach (Thread w in workers) w.Join(15000);
        Line("{\"op\":\"end\",\"ts\":" + Num(Now()) + ",\"events\":" + events + ",\"lost\":" + lost
             + ",\"cpu_s\":" + Process.GetCurrentProcess().TotalProcessorTime.TotalSeconds.ToString("F2", CultureInfo.InvariantCulture)
             + ",\"wall_s\":" + clock.Elapsed.TotalSeconds.ToString("F1", CultureInfo.InvariantCulture) + "}");
        lock (gate) { output.Flush(); output.Close(); }
        File.WriteAllText(args[0] + ".done", "done");
        return 0;
    }

    static IntPtr Properties()
    {
        IntPtr p = Marshal.AllocHGlobal(1024);
        for (int i = 0; i < 1024; i++) Marshal.WriteByte(p, i, 0);
        Marshal.WriteInt32(p, 0, 1024); Marshal.WriteInt32(p, 40, 1); Marshal.WriteInt32(p, 44, 0x20000);
        Marshal.WriteInt32(p, 48, 256); Marshal.WriteInt32(p, 52, 64); Marshal.WriteInt32(p, 56, 512);
        Marshal.WriteInt32(p, 64, 0x100); Marshal.WriteInt32(p, 68, 1); Marshal.WriteInt32(p, 116, 120);
        return p;
    }
    static void Stop() { ControlTraceW(0, Session, Properties(), 1); }
    static void Enable(ulong session, Guid provider, ulong keywords)
    {
        uint rc = EnableTraceEx2(session, ref provider, 1, 5, keywords, 0, 0, IntPtr.Zero);
        if (rc != 0) Line("{\"op\":\"error\",\"what\":\"enable " + provider + "\",\"code\":" + rc + "}");
    }

    // ---------------------------------------------------------------- events
    static void OnRecord(byte* r)
    {
        try { Record(r); } catch (Exception) { }
    }

    static void Record(byte* r)
    {
        Guid provider = *(Guid*)(r + 24);
        int id = *(ushort*)(r + 40); int version = r[42];
        int pid = *(int*)(r + 12); long ts = *(long*)(r + 16);
        int length = *(ushort*)(r + 86); byte* d = *(byte**)(r + 96);
        events++;
        if (provider == FileProvider) { if (pid != self && pid != 4) OnFile(id, version, pid, ts, d, length); }
        else if (provider == ProcessProvider) OnProcess(id, version, ts, d, length);
        else if (provider == DnsProvider && id == 3006)   // a name is about to be looked up
        {
            string host = Text(d, length);
            if (host.Length > 0 && seenOnce.Add("q" + pid + host)) Emit("dns", pid, ts, host, null, null);
        }
        else if (provider == RegistryProvider && id == 5 && pid != self) OnRegistry(pid, ts, d, length);
    }

    static void OnFile(int id, int v, int pid, long ts, byte* d, int n)
    {
        ulong fo; Handle h;
        switch (id)
        {
            case 12: case 30:                          // open / create a new file
            {
                int head = v == 0 ? 36 : 32;
                fo = *(ulong*)(d + (v == 0 ? 16 : 8));
                uint options = *(uint*)(d + (v == 0 ? 24 : 20));
                string path = PathOf(d + head, n - head);
                if (id == 30)
                {
                    if (!InScope(path)) return;
                    if (handles.TryGetValue(fo, out h)) h.Created = true;
                    else handles[fo] = h = new Handle { Path = path, Pid = pid, Created = true };
                    Emit("create", pid, ts, path, null, null);
                    return;
                }
                if (!InScope(path)) { handles.Remove(fo); return; }
                handles[fo] = new Handle { Path = path, Pid = pid, DeleteOnClose = (options & 0x1000) != 0 };
                return;
            }
            case 15: case 16:                          // read / write
            {
                fo = *(ulong*)(d + (v == 0 ? 24 : 16));
                if (!handles.TryGetValue(fo, out h)) return;
                long offset = *(long*)d; long size = *(uint*)(d + (v == 0 ? 40 : 36));
                if (id == 15) { h.Read += size; return; }
                h.Pid = pid; h.Written += size; h.Writes++;
                if (h.First < 0 || offset < h.First) h.First = offset;
                if (offset + size > h.Last) h.Last = offset + size;
                return;
            }
            case 13: case 14:                          // cleanup / close
            {
                fo = *(ulong*)(d + (v == 0 ? 16 : 8));
                if (!handles.TryGetValue(fo, out h)) return;
                if (h.Written > 0 || h.Created)
                {
                    if (h.Written > 0)
                    {
                        long evid = Emit("write", h.Pid, ts, h.Path, null, ",\"bytes\":" + h.Written
                             + ",\"read\":" + h.Read + ",\"writes\":" + h.Writes + ",\"first\":" + h.First
                             + ",\"last\":" + h.Last + ",\"new\":" + (h.Created ? "true" : "false"));
                        queue.Add(new Measure { Path = h.Path, Pid = h.Pid, Ts = ts, Id = evid });
                    }
                    h.Written = 0; h.Created = false;
                }
                else if (h.Read > 0)
                    Emit("read", h.Pid, ts, h.Path, null, ",\"bytes\":" + h.Read);
                h.Read = 0; h.Writes = 0; h.First = h.Last = -1;
                if (id == 14) handles.Remove(fo);
                return;
            }
            case 27:                                   // rename: FilePath is the new name
            {
                fo = *(ulong*)(d + (v == 0 ? 16 : 8));
                string to = PathOf(d + 40, n - 40);
                string from = handles.TryGetValue(fo, out h) ? h.Path : null;
                if (!InScope(to) && (from == null || !InScope(from))) return;
                if (from != null) { renamed[from] = to; h.Path = to; }
                Emit("rename", pid, ts, from ?? "", to, null);
                return;
            }
            case 26:                                   // delete
            {
                string path = PathOf(d + 40, n - 40);
                if (InScope(path)) Emit("delete", pid, ts, path, null, null);
                return;
            }
            case 20:                                   // directory listing
            {
                fo = *(ulong*)(d + (v == 0 ? 16 : 8));
                if (handles.TryGetValue(fo, out h) && seenOnce.Add("d" + pid + "|" + h.Path))
                    Emit("list", pid, ts, h.Path, null, null);
                return;
            }
        }
    }

    static void OnProcess(int id, int v, long ts, byte* d, int n)
    {
        int pid = *(int*)d;
        if (id == 1)
        {
            int ppid; int at;
            if (v >= 3) { ppid = *(int*)(d + 20); at = 48; int sid = 8 + 4 * d[at + 1]; at += sid; }
            else { ppid = *(int*)(d + 12); at = v == 0 ? 20 : 24; }
            string image = Device(Text(d + at, n - at));
            Write("{\"id\":" + Interlocked.Increment(ref nextId) + ",\"op\":\"start_process\",\"ts\":" + Num(ts)
                 + ",\"pid\":" + pid + ",\"ppid\":" + ppid + ",\"image\":" + Json(image) + "}");
        }
        else if (id == 2)
            Write("{\"id\":" + Interlocked.Increment(ref nextId) + ",\"op\":\"stop_process\",\"ts\":" + Num(ts) + ",\"pid\":" + pid + "}");
        else if (id == 5)
        {
            pid = *(int*)(d + 16);
            string dll = Text(d + 36, n - 36); int cut = dll.LastIndexOf('\\');
            string name = (cut >= 0 ? dll.Substring(cut + 1) : dll).ToLowerInvariant();
            if ((name == "bcrypt.dll" || name == "ncrypt.dll" || name == "rsaenh.dll" || name == "cryptsp.dll"
                 || name == "bcryptprimitives.dll") && pid != self && seenOnce.Add("i" + pid + name))
                Emit("crypto_dll", pid, ts, name, null, null);
        }
    }

    static void OnRegistry(int pid, long ts, byte* d, int n)
    {
        string key = Text(d + 20, n - 20); int at = 20 + 2 * (key.Length + 1);
        string value = Text(d + at, n - at);
        switch (value.ToLowerInvariant())
        {
            case "wallpaper": case "disableantispyware": case "disablerealtimemonitoring":
                Emit("registry", pid, ts, key + "\\" + value, null, null); break;
        }
    }

    // --------------------------------------------------------------- measure
    static void Worker()
    {
        byte[] buffer = new byte[8 << 20];
        foreach (Measure m in queue.GetConsumingEnumerable())
        {
            string path = m.Path, final;
            for (int hop = 0; hop < 4 && !File.Exists(path) && renamed.TryGetValue(path, out final); hop++) path = final;
            try
            {
                int n = 0; long size;
                using (FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read,
                                                     FileShare.ReadWrite | FileShare.Delete))
                {
                    size = s.Length; int r;
                    while (n < buffer.Length && (r = s.Read(buffer, n, buffer.Length - n)) > 0) n += r;
                }
                int blocks = 0, random = 0;
                for (int at = 0; at + 4096 <= n; at += 4096) { blocks++; if (Entropy(buffer, at, 4096) >= 7.9) random++; }
                Write("{\"id\":" + Interlocked.Increment(ref nextId) + ",\"op\":\"measure\",\"of\":" + m.Id
                    + ",\"ts\":" + Num(m.Ts) + ",\"at\":" + Num(Now()) + ",\"pid\":" + m.Pid + ",\"path\":" + Json(path)
                    + ",\"size\":" + size + ",\"entropy\":" + F(Entropy(buffer, 0, n)) + ",\"head\":" + F(Entropy(buffer, 0, Math.Min(n, 4096)))
                    + ",\"chi2\":" + F(Chi(buffer, n)) + ",\"blocks\":" + blocks + ",\"random_blocks\":" + random
                    + ",\"magic\":\"" + BitConverter.ToString(buffer, 0, Math.Min(n, 16)).Replace("-", "").ToLowerInvariant() + "\"}");
            }
            catch (Exception) { }                      // gone or locked: the host counts it as unmeasured
        }
    }

    static double Entropy(byte[] b, int start, int n)
    {
        if (n <= 0) return 0; int[] c = new int[256]; double e = 0;
        for (int i = start; i < start + n; i++) c[b[i]]++;
        foreach (int k in c) if (k != 0) { double p = (double)k / n; e -= p * Math.Log(p, 2); }
        return e;
    }
    static double Chi(byte[] b, int n)
    {
        if (n <= 0) return 0; int[] c = new int[256]; double x = 0, ex = n / 256.0;
        for (int i = 0; i < n; i++) c[b[i]]++;
        foreach (int k in c) x += (k - ex) * (k - ex) / ex;
        return x;
    }

    // --------------------------------------------------------------- helpers
    static bool InScope(string p)
    {
        return p.Length > 9 && p.StartsWith("C:\\Users\\", StringComparison.OrdinalIgnoreCase)
            && p.IndexOf("\\AppData\\", StringComparison.OrdinalIgnoreCase) < 0
            && p.IndexOf("\\ntuser.", StringComparison.OrdinalIgnoreCase) < 0;
    }
    static string PathOf(byte* p, int n) { return Device(Text(p, n)); }
    static string Text(byte* p, int n)
    {
        int c = 0; char* s = (char*)p;
        while (c < n / 2 && s[c] != '\0') c++;
        return c > 0 ? new string(s, 0, c) : "";
    }
    static string Device(string p)
    {
        foreach (KeyValuePair<string, string> d in devices)
            if (p.Length > d.Key.Length && p[d.Key.Length] == '\\' && p.StartsWith(d.Key, StringComparison.OrdinalIgnoreCase))
                return d.Value + p.Substring(d.Key.Length);
        return p;
    }
    static long Emit(string op, int pid, long ts, string path, string to, string extra)
    {
        long id = Interlocked.Increment(ref nextId);
        Write("{\"id\":" + id + ",\"op\":\"" + op + "\",\"ts\":" + Num(ts) + ",\"pid\":" + pid + ",\"path\":" + Json(path)
             + (to != null ? ",\"to\":" + Json(to) : "") + (extra ?? "") + "}");
        return id;
    }
    static void Line(string s) { Write(s); }
    static void Write(string s) { lock (gate) output.WriteLine(s); }
    static long Now() { return DateTime.UtcNow.ToFileTimeUtc(); }
    static string Num(long filetime) { return ((filetime - Epoch) / 1e7).ToString("F4", CultureInfo.InvariantCulture); }
    static string F(double x) { return x.ToString("F4", CultureInfo.InvariantCulture); }
    static string Json(string s)
    {
        StringBuilder b = new StringBuilder("\"");
        foreach (char c in s)
            if (c == '"' || c == '\\') b.Append('\\').Append(c);
            else if (c < ' ') b.Append("\\u").Append(((int)c).ToString("x4"));
            else b.Append(c);
        return b.Append('"').ToString();
    }
}
