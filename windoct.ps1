#Requires -Version 5.1
<#
.SYNOPSIS
    WinDoct - system information and PC health tool written in PowerShell
    (CPU-Z style). Developed by Sarathlal SRL.

.DESCRIPTION
    Shows processor, cache, mainboard, memory, memory module (SPD), graphics and
    operating system, Windows licence / activation and security status
    (Defender, other antivirus, firewall, UAC, BitLocker), local users and
    groups, storage and disk health, network (with live traffic and quick
    connection tests), and Windows Update / crash history in a tabbed
    Windows Forms window. It uses only what
    Windows already provides: CIM/WMI, the registry, performance counters and a few
    kernel32 APIs. No drivers, no modules, no admin rights needed.

    Live values (core clock, multiplier, CPU load, memory use, uptime) refresh
    every second.

    What it cannot show (CPU-Z gets these through its own kernel driver):
    live core VID, memory timings (CL-tRCD-tRP), raw SPD EEPROM data, temperatures.
    TDP and process node are looked up / estimated from the CPU model.

.PARAMETER Report
    Print a plain-text report to the console instead of opening the window.

.PARAMETER ReportPath
    Save the plain-text report to this file instead of opening the window.

.EXAMPLE
    .\WinDoct.ps1
    Opens the window.

.EXAMPLE
    .\WinDoct.ps1 -Report
    Prints the report in the console (handy over a remote session).

.EXAMPLE
    .\WinDoct.ps1 -ReportPath C:\Temp\pc-info.txt

.NOTES
    Author : Sarathlal SRL
    Works in Windows PowerShell 5.1 and PowerShell 7+ on Windows 10 / 11.
    In PowerShell 7 more instruction sets are detected (AES, FMA3, AVX-VNNI, BMI).
#>
[CmdletBinding()]
param(
    [switch]$Report,
    [string]$ReportPath
)

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    Write-Error 'WinDoct needs Windows (it reads WMI, the registry and Windows APIs).'
    return
}

$script:ToolName      = 'WinDoct'
$script:ToolShortName = 'WinDoct'
$script:ToolTagline   = 'System information and PC health tool'
$script:ToolVersion   = '2.0'
$script:ToolCredit    = 'Developed by Sarathlal SRL'

#region ---------- Native helpers (kernel32) ----------
$nativeSource = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class PcInfoNative
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetLogicalProcessorInformationEx(int relationshipType, IntPtr buffer, ref uint returnedLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemCpuSetInformation(IntPtr information, uint bufferLength, ref uint returnedLength, IntPtr process, uint flags);

    [DllImport("kernel32.dll")]
    public static extern bool IsProcessorFeaturePresent(uint processorFeature);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx([In, Out] MemoryStatus buffer);

    public class CacheEntry
    {
        public int Level;
        public int Type;          // 0 Unified, 1 Instruction, 2 Data, 3 Trace
        public long Size;
        public int Associativity;
        public int LineSize;
    }

    public class CpuSetEntry
    {
        public int ProcessorGroup;
        public int LogicalIndex;
        public int CoreIndex;
        public int EfficiencyClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public class MemoryStatus
    {
        public uint Length;
        public uint MemoryLoad;
        public ulong TotalPhys;
        public ulong AvailPhys;
        public ulong TotalPageFile;
        public ulong AvailPageFile;
        public ulong TotalVirtual;
        public ulong AvailVirtual;
        public ulong AvailExtendedVirtual;
        public MemoryStatus() { Length = (uint)Marshal.SizeOf(typeof(MemoryStatus)); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private class PERFORMANCE_INFORMATION
    {
        public uint cb;
        public UIntPtr CommitTotal;
        public UIntPtr CommitLimit;
        public UIntPtr CommitPeak;
        public UIntPtr PhysicalTotal;
        public UIntPtr PhysicalAvailable;
        public UIntPtr SystemCache;
        public UIntPtr KernelTotal;
        public UIntPtr KernelPaged;
        public UIntPtr KernelNonpaged;
        public UIntPtr PageSize;
        public uint HandleCount;
        public uint ProcessCount;
        public uint ThreadCount;
    }

    [DllImport("kernel32.dll", EntryPoint = "K32GetPerformanceInfo", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool K32GetPerformanceInfo([In, Out] PERFORMANCE_INFORMATION info, uint size);

    public class PerfSnapshot
    {
        public ulong CommitTotal;
        public ulong CommitLimit;
        public ulong CommitPeak;
        public ulong SystemCache;
        public ulong KernelPaged;
        public ulong KernelNonpaged;
        public uint HandleCount;
        public uint ProcessCount;
        public uint ThreadCount;
    }

    // Commit charge, kernel pools, process/thread/handle counts (values in bytes)
    public static PerfSnapshot GetPerformance()
    {
        PERFORMANCE_INFORMATION pi = new PERFORMANCE_INFORMATION();
        uint size = (uint)Marshal.SizeOf(typeof(PERFORMANCE_INFORMATION));
        pi.cb = size;
        if (!K32GetPerformanceInfo(pi, size)) return null;
        ulong page = pi.PageSize.ToUInt64();
        PerfSnapshot s = new PerfSnapshot();
        s.CommitTotal = pi.CommitTotal.ToUInt64() * page;
        s.CommitLimit = pi.CommitLimit.ToUInt64() * page;
        s.CommitPeak = pi.CommitPeak.ToUInt64() * page;
        s.SystemCache = pi.SystemCache.ToUInt64() * page;
        s.KernelPaged = pi.KernelPaged.ToUInt64() * page;
        s.KernelNonpaged = pi.KernelNonpaged.ToUInt64() * page;
        s.HandleCount = pi.HandleCount;
        s.ProcessCount = pi.ProcessCount;
        s.ThreadCount = pi.ThreadCount;
        return s;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, IntPtr info, int length, out int returnLength);

    // Per logical processor: idle, kernel (includes idle), user time in 100 ns units,
    // flattened as [idle0, kernel0, user0, idle1, ...]. Used for per-core usage.
    public static long[] GetProcessorTimes()
    {
        const int entrySize = 48;          // SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION
        const int maxCpus = 64;            // one processor group
        IntPtr buffer = Marshal.AllocHGlobal(entrySize * maxCpus);
        try
        {
            int returned;
            if (NtQuerySystemInformation(8, buffer, entrySize * maxCpus, out returned) != 0) return new long[0];
            int count = returned / entrySize;
            long[] result = new long[count * 3];
            for (int i = 0; i < count; i++)
            {
                IntPtr item = new IntPtr(buffer.ToInt64() + (long)i * entrySize);
                result[i * 3]     = Marshal.ReadInt64(item, 0);
                result[i * 3 + 1] = Marshal.ReadInt64(item, 8);
                result[i * 3 + 2] = Marshal.ReadInt64(item, 16);
            }
            return result;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public static MemoryStatus GetMemoryStatus()
    {
        MemoryStatus status = new MemoryStatus();
        GlobalMemoryStatusEx(status);
        return status;
    }

    // One entry per cache instance (RelationCache = 2).
    public static List<CacheEntry> GetCaches()
    {
        List<CacheEntry> result = new List<CacheEntry>();
        uint length = 0;
        GetLogicalProcessorInformationEx(2, IntPtr.Zero, ref length);
        if (length == 0) return result;
        IntPtr buffer = Marshal.AllocHGlobal((int)length);
        try
        {
            if (!GetLogicalProcessorInformationEx(2, buffer, ref length)) return result;
            long offset = 0;
            while (offset < length)
            {
                IntPtr item = new IntPtr(buffer.ToInt64() + offset);
                int relationship = Marshal.ReadInt32(item, 0);
                int size = Marshal.ReadInt32(item, 4);
                if (size <= 0) break;
                if (relationship == 2)
                {
                    CacheEntry c = new CacheEntry();
                    c.Level = Marshal.ReadByte(item, 8);
                    c.Associativity = Marshal.ReadByte(item, 9);
                    c.LineSize = (ushort)Marshal.ReadInt16(item, 10);
                    c.Size = (uint)Marshal.ReadInt32(item, 12);
                    c.Type = Marshal.ReadInt32(item, 16);
                    result.Add(c);
                }
                offset += size;
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
        return result;
    }

    // One entry per logical processor, with its core and efficiency class
    // (used to tell Performance cores from Efficient cores on hybrid CPUs).
    public static List<CpuSetEntry> GetCpuSets()
    {
        List<CpuSetEntry> result = new List<CpuSetEntry>();
        uint length = 0;
        try { GetSystemCpuSetInformation(IntPtr.Zero, 0, ref length, IntPtr.Zero, 0); }
        catch (EntryPointNotFoundException) { return result; }
        if (length == 0) return result;
        IntPtr buffer = Marshal.AllocHGlobal((int)length);
        try
        {
            if (!GetSystemCpuSetInformation(buffer, length, ref length, IntPtr.Zero, 0)) return result;
            long offset = 0;
            while (offset < length)
            {
                IntPtr item = new IntPtr(buffer.ToInt64() + offset);
                int size = Marshal.ReadInt32(item, 0);
                int type = Marshal.ReadInt32(item, 4);
                if (size <= 0) break;
                if (type == 0)
                {
                    CpuSetEntry e = new CpuSetEntry();
                    e.ProcessorGroup = (ushort)Marshal.ReadInt16(item, 12);
                    e.LogicalIndex = Marshal.ReadByte(item, 14);
                    e.CoreIndex = Marshal.ReadByte(item, 15);
                    e.EfficiencyClass = Marshal.ReadByte(item, 18);
                    result.Add(e);
                }
                offset += size;
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
        return result;
    }
}
'@
if (-not ('PcInfoNative' -as [type])) {
    Add-Type -TypeDefinition $nativeSource -Language CSharp
}
#endregion

#region ---------- Audio helpers (winmm: test tones, microphone level and recording) ----------
$audioSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

public static class PcInfoAudio
{
    [StructLayout(LayoutKind.Sequential)]
    private struct WAVEFORMATEX { public short wFormatTag, nChannels; public int nSamplesPerSec, nAvgBytesPerSec; public short nBlockAlign, wBitsPerSample, cbSize; }

    [StructLayout(LayoutKind.Sequential)]
    private struct WAVEHDR { public IntPtr lpData; public int dwBufferLength, dwBytesRecorded; public IntPtr dwUser; public int dwFlags, dwLoops; public IntPtr lpNext, reserved; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WAVEINCAPS { public short wMid, wPid; public int vDriverVersion; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string szPname; public int dwFormats; public short wChannels, wReserved1; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WAVEOUTCAPS { public short wMid, wPid; public int vDriverVersion; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string szPname; public int dwFormats; public short wChannels, wReserved1; public int dwSupport; }

    [DllImport("winmm.dll")] private static extern int waveInGetNumDevs();
    [DllImport("winmm.dll")] private static extern int waveOutGetNumDevs();
    [DllImport("winmm.dll", CharSet = CharSet.Unicode, EntryPoint = "waveInGetDevCapsW")] private static extern int waveInGetDevCaps(IntPtr id, ref WAVEINCAPS caps, int size);
    [DllImport("winmm.dll", CharSet = CharSet.Unicode, EntryPoint = "waveOutGetDevCapsW")] private static extern int waveOutGetDevCaps(IntPtr id, ref WAVEOUTCAPS caps, int size);
    [DllImport("winmm.dll")] private static extern int waveInOpen(out IntPtr h, IntPtr device, ref WAVEFORMATEX fmt, IntPtr callback, IntPtr instance, int flags);
    [DllImport("winmm.dll")] private static extern int waveInPrepareHeader(IntPtr h, IntPtr hdr, int size);
    [DllImport("winmm.dll")] private static extern int waveInUnprepareHeader(IntPtr h, IntPtr hdr, int size);
    [DllImport("winmm.dll")] private static extern int waveInAddBuffer(IntPtr h, IntPtr hdr, int size);
    [DllImport("winmm.dll")] private static extern int waveInStart(IntPtr h);
    [DllImport("winmm.dll")] private static extern int waveInReset(IntPtr h);
    [DllImport("winmm.dll")] private static extern int waveInClose(IntPtr h);

    public const int Rate = 44100;
    private const int BufferCount = 4, BufferBytes = 4410;      // 50 ms of 16-bit mono each
    private static readonly int HdrSize = Marshal.SizeOf(typeof(WAVEHDR));
    private static readonly int OffBytes = (int)Marshal.OffsetOf(typeof(WAVEHDR), "dwBytesRecorded");
    private static readonly int OffFlags = (int)Marshal.OffsetOf(typeof(WAVEHDR), "dwFlags");

    private static IntPtr handle = IntPtr.Zero;
    private static IntPtr[] headers, buffers;
    private static Thread worker;
    private static volatile bool running;
    private static volatile float level;
    private static readonly object recLock = new object();
    private static MemoryStream recording;
    private static int recordTarget;

    public static bool IsRunning { get { return running; } }
    public static float Level { get { return level; } }            // 0..1 peak of the last 50 ms
    public static bool IsRecording { get { lock (recLock) { return recording != null && recording.Length < recordTarget; } } }
    public static double RecordProgress { get { lock (recLock) { return (recording == null || recordTarget == 0) ? 0 : Math.Min(1.0, (double)recording.Length / recordTarget); } } }

    public static string[] InputDevices()
    {
        var list = new List<string>();
        int n = waveInGetNumDevs();
        for (int i = 0; i < n; i++) { var c = new WAVEINCAPS(); if (waveInGetDevCaps((IntPtr)i, ref c, Marshal.SizeOf(c)) == 0) list.Add(c.szPname); }
        return list.ToArray();
    }

    public static string[] OutputDevices()
    {
        var list = new List<string>();
        int n = waveOutGetNumDevs();
        for (int i = 0; i < n; i++) { var c = new WAVEOUTCAPS(); if (waveOutGetDevCaps((IntPtr)i, ref c, Marshal.SizeOf(c)) == 0) list.Add(c.szPname); }
        return list.ToArray();
    }

    // Opens the default recording device; returns "" or an error message
    public static string Start()
    {
        if (running) return "";
        var fmt = new WAVEFORMATEX { wFormatTag = 1, nChannels = 1, nSamplesPerSec = Rate, wBitsPerSample = 16, nBlockAlign = 2, nAvgBytesPerSec = Rate * 2 };
        int r = waveInOpen(out handle, new IntPtr(-1), ref fmt, IntPtr.Zero, IntPtr.Zero, 0);
        if (r != 0) { handle = IntPtr.Zero; return "Could not open the microphone (winmm error " + r + "). Is a microphone connected and allowed in Privacy settings?"; }
        headers = new IntPtr[BufferCount]; buffers = new IntPtr[BufferCount];
        for (int i = 0; i < BufferCount; i++)
        {
            buffers[i] = Marshal.AllocHGlobal(BufferBytes);
            headers[i] = Marshal.AllocHGlobal(HdrSize);
            var h = new WAVEHDR { lpData = buffers[i], dwBufferLength = BufferBytes };
            Marshal.StructureToPtr(h, headers[i], false);
            waveInPrepareHeader(handle, headers[i], HdrSize);
            waveInAddBuffer(handle, headers[i], HdrSize);
        }
        running = true;
        waveInStart(handle);
        worker = new Thread(Loop) { IsBackground = true, Name = "PcInfoMic" };
        worker.Start();
        return "";
    }

    private static void Loop()
    {
        var data = new byte[BufferBytes];
        while (running)
        {
            bool any = false;
            for (int i = 0; i < BufferCount && running; i++)
            {
                int flags = Marshal.ReadInt32(headers[i], OffFlags);
                if ((flags & 1) == 0) continue;           // WHDR_DONE
                any = true;
                int bytes = Marshal.ReadInt32(headers[i], OffBytes);
                if (bytes > 0)
                {
                    Marshal.Copy(buffers[i], data, 0, bytes);
                    int peak = 0;
                    for (int j = 0; j + 1 < bytes; j += 2) { int s = Math.Abs((int)BitConverter.ToInt16(data, j)); if (s > peak) peak = s; }
                    level = Math.Min(1f, peak / 32768f);
                    lock (recLock)
                    {
                        if (recording != null && recording.Length < recordTarget)
                            recording.Write(data, 0, (int)Math.Min(bytes, recordTarget - recording.Length));
                    }
                }
                Marshal.WriteInt32(headers[i], OffBytes, 0);
                Marshal.WriteInt32(headers[i], OffFlags, flags & ~1);
                waveInAddBuffer(handle, headers[i], HdrSize);
            }
            if (!any) Thread.Sleep(10);
        }
    }

    public static void Stop()
    {
        if (!running && handle == IntPtr.Zero) return;
        running = false;
        if (worker != null) { worker.Join(500); worker = null; }
        if (handle != IntPtr.Zero)
        {
            waveInReset(handle);
            for (int i = 0; i < BufferCount; i++) { waveInUnprepareHeader(handle, headers[i], HdrSize); Marshal.FreeHGlobal(headers[i]); Marshal.FreeHGlobal(buffers[i]); }
            waveInClose(handle);
            handle = IntPtr.Zero;
        }
        level = 0;
    }

    public static void StartRecording(double seconds)
    {
        lock (recLock) { recording = new MemoryStream(); recordTarget = (int)(seconds * Rate) * 2; }
    }

    public static double LastPeak { get; private set; }      // 0..1, before boosting
    public static double LastGain { get; private set; }
    public static double LastSeconds { get; private set; }

    // Laptop mic arrays record quietly: boost so the loudest part is near full scale (max 30x)
    public static byte[] GetRecordingWav()
    {
        byte[] pcm;
        lock (recLock) { if (recording == null || recording.Length == 0) return null; pcm = recording.ToArray(); }
        int peak = 0;
        for (int j = 0; j + 1 < pcm.Length; j += 2) { int s = Math.Abs((int)BitConverter.ToInt16(pcm, j)); if (s > peak) peak = s; }
        LastPeak = peak / 32768.0;
        LastSeconds = pcm.Length / 2.0 / Rate;
        double gain = peak > 0 ? Math.Min(30.0, 29000.0 / peak) : 1.0;
        if (gain < 1.0) gain = 1.0;
        LastGain = gain;
        if (gain > 1.0)
        {
            for (int j = 0; j + 1 < pcm.Length; j += 2)
            {
                int v = (int)(BitConverter.ToInt16(pcm, j) * gain);
                if (v > short.MaxValue) v = short.MaxValue; else if (v < short.MinValue) v = short.MinValue;
                pcm[j] = (byte)v; pcm[j + 1] = (byte)(v >> 8);
            }
        }
        return ToWav(pcm, 1);
    }

    // channel: 0 = both, 1 = left, 2 = right. Short fade in/out so there is no click.
    public static byte[] MakeTone(double freq, double seconds, int channel)
    {
        int n = (int)(seconds * Rate), fade = Rate / 50;
        var pcm = new byte[n * 4];
        for (int i = 0; i < n; i++)
        {
            double env = Math.Min(1.0, Math.Min(i, n - 1 - i) / (double)fade);
            short v = (short)(Math.Sin(2 * Math.PI * freq * i / Rate) * 0.5 * env * short.MaxValue);
            short l = channel == 2 ? (short)0 : v, r = channel == 1 ? (short)0 : v;
            pcm[i * 4] = (byte)l; pcm[i * 4 + 1] = (byte)(l >> 8);
            pcm[i * 4 + 2] = (byte)r; pcm[i * 4 + 3] = (byte)(r >> 8);
        }
        return ToWav(pcm, 2);
    }

    private static byte[] ToWav(byte[] pcm, short channels)
    {
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        w.Write(new[] { 'R', 'I', 'F', 'F' }); w.Write(36 + pcm.Length); w.Write(new[] { 'W', 'A', 'V', 'E' });
        w.Write(new[] { 'f', 'm', 't', ' ' }); w.Write(16); w.Write((short)1); w.Write(channels); w.Write(Rate);
        w.Write(Rate * channels * 2); w.Write((short)(channels * 2)); w.Write((short)16);
        w.Write(new[] { 'd', 'a', 't', 'a' }); w.Write(pcm.Length); w.Write(pcm);
        w.Flush();
        return ms.ToArray();
    }
}
'@
#region ---------- Network tool helpers (ping / traceroute probes, speed test) ----------
$netToolsSource = @'
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

public class WdProbeResult
{
    public string Status = "";     // Success, TtlExpired, TimedOut, ... or Error
    public string Address = "";
    public double Ms;
    public int Ttl;
}

public static class WdNetProbe
{
    static WdNetProbe() { int w, c; ThreadPool.GetMinThreads(out w, out c); ThreadPool.SetMinThreads(Math.Max(w, 64), c); }

    // Resolve a name to its first IPv4 address (or IPv6 if that is all there is)
    public static string Resolve(string host)
    {
        IPAddress ip;
        if (IPAddress.TryParse(host, out ip)) return ip.ToString();
        IPAddress[] all = Dns.GetHostAddresses(host);
        foreach (IPAddress a in all) if (a.AddressFamily == AddressFamily.InterNetwork) return a.ToString();
        if (all.Length > 0) return all[0].ToString();
        throw new Exception("No address found for " + host);
    }

    // One ICMP echo with the given TTL, run on the thread pool
    public static Task<WdProbeResult> Probe(string ip, int ttl, int timeoutMs)
    {
        return Task.Run(() =>
        {
            var r = new WdProbeResult { Ttl = ttl };
            try
            {
                using (var p = new Ping())
                {
                    var sw = Stopwatch.StartNew();
                    PingReply rep = p.Send(ip, timeoutMs, new byte[32], new PingOptions(ttl, true));
                    sw.Stop();
                    r.Status = rep.Status.ToString();
                    r.Address = rep.Address != null ? rep.Address.ToString() : "";
                    r.Ms = (rep.Status == IPStatus.Success && rep.RoundtripTime > 0) ? rep.RoundtripTime : Math.Round(sw.Elapsed.TotalMilliseconds, 1);
                }
            }
            catch (Exception ex) { r.Status = "Error: " + (ex.InnerException ?? ex).Message; }
            return r;
        });
    }

    public static Task<string> ReverseDns(string ip)
    {
        return Task.Run(() => { try { return Dns.GetHostEntry(ip).HostName; } catch { return ""; } });
    }
}

public static class WdSpeedTest
{
    static long bytes;
    static volatile bool cancel;
    static Stopwatch phaseClock = new Stopwatch();
    public static volatile bool Running;
    public static volatile string Phase = "";
    public static double LatencyMs, DownMbps, UpMbps;
    public static string Error = "";
    public static long Bytes { get { return Interlocked.Read(ref bytes); } }
    public static double PhaseSeconds { get { return phaseClock.Elapsed.TotalSeconds; } }

    public static void Start(string downUrl, string upUrl, int seconds)
    {
        if (Running) return;
        Running = true; cancel = false; Error = ""; LatencyMs = DownMbps = UpMbps = 0; Phase = "Starting";
        var t = new Thread(() => Run(downUrl, upUrl, seconds)) { IsBackground = true, Name = "WdSpeedTest" };
        t.Start();
    }

    public static void Stop() { cancel = true; }

    static string Url(string template, long size) { return template.Replace("{bytes}", size.ToString()); }

    static void Run(string downUrl, string upUrl, int seconds)
    {
        try
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            ServicePointManager.DefaultConnectionLimit = Math.Max(ServicePointManager.DefaultConnectionLimit, 32);
            ServicePointManager.Expect100Continue = false;

            // Latency: best of 5 small HTTP requests
            Phase = "Latency";
            double best = double.MaxValue;
            for (int i = 0; i < 5 && !cancel; i++)
            {
                var sw = Stopwatch.StartNew();
                var req = (HttpWebRequest)WebRequest.Create(Url(downUrl, 0));
                req.Timeout = 5000;
                if (!downUrl.Contains("{bytes}")) req.Method = "HEAD";
                using (var resp = req.GetResponse()) { }
                sw.Stop();
                if (i > 0) best = Math.Min(best, sw.Elapsed.TotalMilliseconds);   // first one includes TLS setup
            }
            LatencyMs = best == double.MaxValue ? 0 : Math.Round(best, 1);

            DownMbps = RunPhase("Download", 4, seconds, () =>
            {
                var req = (HttpWebRequest)WebRequest.Create(Url(downUrl, 25000000));
                req.Timeout = 15000; req.ReadWriteTimeout = 15000;
                using (var resp = req.GetResponse())
                using (var s = resp.GetResponseStream())
                {
                    var buf = new byte[65536];
                    int n;
                    while (!cancel && phaseClock.Elapsed.TotalSeconds < seconds && (n = s.Read(buf, 0, buf.Length)) > 0)
                        Interlocked.Add(ref bytes, n);
                }
            });

            if (!string.IsNullOrEmpty(upUrl) && !cancel)
            {
                UpMbps = RunPhase("Upload", 3, seconds, () =>
                {
                    const int size = 8000000;
                    var req = (HttpWebRequest)WebRequest.Create(upUrl);
                    req.Method = "POST";
                    req.ContentType = "application/octet-stream";
                    req.ContentLength = size;
                    req.AllowWriteStreamBuffering = false;
                    req.Timeout = 15000; req.ReadWriteTimeout = 15000;
                    var buf = new byte[65536];
                    new Random().NextBytes(buf);
                    using (var s = req.GetRequestStream())
                    {
                        int sent = 0;
                        while (sent < size)
                        {
                            int n = Math.Min(buf.Length, size - sent);
                            s.Write(buf, 0, n);
                            sent += n;
                            Interlocked.Add(ref bytes, n);
                            if (cancel || phaseClock.Elapsed.TotalSeconds >= seconds) { req.Abort(); return; }
                        }
                    }
                    using (var resp = req.GetResponse()) { }
                });
            }
        }
        catch (Exception ex) { Error = (ex.InnerException ?? ex).Message; }
        finally { Phase = cancel ? "Stopped" : "Done"; phaseClock.Stop(); Running = false; }
    }

    // Runs `streams` parallel workers that repeat `work` until the time is up; returns Mbps
    static double RunPhase(string name, int streams, int seconds, Action work)
    {
        Interlocked.Exchange(ref bytes, 0);
        phaseClock.Restart();
        Phase = name;
        string firstError = null;
        var threads = new Thread[streams];
        for (int i = 0; i < streams; i++)
        {
            threads[i] = new Thread(() =>
            {
                while (!cancel && phaseClock.Elapsed.TotalSeconds < seconds)
                {
                    try { work(); }
                    catch (Exception ex)
                    {
                        if (cancel || phaseClock.Elapsed.TotalSeconds >= seconds) break;
                        if (firstError == null) firstError = (ex.InnerException ?? ex).Message;
                        Thread.Sleep(300);
                    }
                }
            }) { IsBackground = true };
            threads[i].Start();
        }
        // Skip the first second (TCP ramp-up, and upload data that only filled the send buffer)
        while (phaseClock.Elapsed.TotalSeconds < 1.0 && !cancel) Thread.Sleep(20);
        long warmBytes = Bytes;
        double warmSecs = phaseClock.Elapsed.TotalSeconds;
        foreach (var t in threads) t.Join(TimeSpan.FromSeconds(seconds + 20));
        double secs = Math.Min(phaseClock.Elapsed.TotalSeconds, seconds) - warmSecs;
        if (Bytes == 0 && firstError != null) throw new Exception(name + " failed: " + firstError);
        return secs > 0.5 ? Math.Round((Bytes - warmBytes) * 8 / secs / 1e6, 1) : 0;
    }
}
'@
$script:NetToolsAvailable = $true
if (-not ('WdNetProbe' -as [type])) {
    try { Add-Type -TypeDefinition $netToolsSource -Language CSharp -ErrorAction Stop } catch { $script:NetToolsAvailable = $false; $script:NetToolsError = $_.Exception.Message }
}
#endregion

$script:AudioAvailable = $true
if (-not ('PcInfoAudio' -as [type])) {
    try { Add-Type -TypeDefinition $audioSource -Language CSharp -ErrorAction Stop } catch { $script:AudioAvailable = $false }
}
#endregion

#region ---------- Lookup tables ----------
# "Vendor-Family-Model" (decimal, from the CPU identifier) -> "Code name|Process".
# Best effort: models not listed show n/a.
$script:CpuCodeNames = @{
    'GenuineIntel-6-42'  = 'Sandy Bridge|32 nm'
    'GenuineIntel-6-45'  = 'Sandy Bridge-E|32 nm'
    'GenuineIntel-6-58'  = 'Ivy Bridge|22 nm'
    'GenuineIntel-6-62'  = 'Ivy Bridge-E|22 nm'
    'GenuineIntel-6-60'  = 'Haswell|22 nm'
    'GenuineIntel-6-69'  = 'Haswell|22 nm'
    'GenuineIntel-6-70'  = 'Haswell|22 nm'
    'GenuineIntel-6-63'  = 'Haswell-E|22 nm'
    'GenuineIntel-6-61'  = 'Broadwell|14 nm'
    'GenuineIntel-6-71'  = 'Broadwell|14 nm'
    'GenuineIntel-6-79'  = 'Broadwell-E|14 nm'
    'GenuineIntel-6-78'  = 'Skylake|14 nm'
    'GenuineIntel-6-94'  = 'Skylake|14 nm'
    'GenuineIntel-6-85'  = 'Skylake-SP / Cascade Lake|14 nm'
    'GenuineIntel-6-142' = 'Kaby / Whiskey / Comet Lake|14 nm'
    'GenuineIntel-6-158' = 'Kaby Lake / Coffee Lake|14 nm'
    'GenuineIntel-6-165' = 'Comet Lake|14 nm'
    'GenuineIntel-6-166' = 'Comet Lake|14 nm'
    'GenuineIntel-6-167' = 'Rocket Lake|14 nm'
    'GenuineIntel-6-92'  = 'Apollo Lake|14 nm'
    'GenuineIntel-6-122' = 'Gemini Lake|14 nm'
    'GenuineIntel-6-125' = 'Ice Lake|10 nm'
    'GenuineIntel-6-126' = 'Ice Lake|10 nm'
    'GenuineIntel-6-106' = 'Ice Lake-SP|10 nm'
    'GenuineIntel-6-140' = 'Tiger Lake|10 nm'
    'GenuineIntel-6-141' = 'Tiger Lake|10 nm'
    'GenuineIntel-6-150' = 'Elkhart Lake|10 nm'
    'GenuineIntel-6-156' = 'Jasper Lake|10 nm'
    'GenuineIntel-6-151' = 'Alder Lake|10 nm (Intel 7)'
    'GenuineIntel-6-154' = 'Alder Lake|10 nm (Intel 7)'
    'GenuineIntel-6-190' = 'Alder Lake-N|10 nm (Intel 7)'
    'GenuineIntel-6-183' = 'Raptor Lake|10 nm (Intel 7)'
    'GenuineIntel-6-186' = 'Raptor Lake|10 nm (Intel 7)'
    'GenuineIntel-6-191' = 'Raptor Lake|10 nm (Intel 7)'
    'GenuineIntel-6-143' = 'Sapphire Rapids|10 nm (Intel 7)'
    'GenuineIntel-6-207' = 'Emerald Rapids|10 nm (Intel 7)'
    'GenuineIntel-6-170' = 'Meteor Lake|Intel 4'
    'GenuineIntel-6-172' = 'Meteor Lake|Intel 4'
    'GenuineIntel-6-181' = 'Arrow Lake-U|Intel 3'
    'GenuineIntel-6-189' = 'Lunar Lake|3 nm (TSMC N3B)'
    'GenuineIntel-6-197' = 'Arrow Lake|3 nm (TSMC N3B)'
    'GenuineIntel-6-198' = 'Arrow Lake|3 nm (TSMC N3B)'
    'GenuineIntel-6-204' = 'Panther Lake|Intel 18A'
    'AuthenticAMD-23-1'   = 'Summit Ridge|14 nm'
    'AuthenticAMD-23-8'   = 'Pinnacle Ridge|12 nm'
    'AuthenticAMD-23-17'  = 'Raven Ridge|14 nm'
    'AuthenticAMD-23-24'  = 'Picasso|12 nm'
    'AuthenticAMD-23-49'  = 'Rome / Castle Peak|7 nm'
    'AuthenticAMD-23-96'  = 'Renoir|7 nm'
    'AuthenticAMD-23-104' = 'Lucienne|7 nm'
    'AuthenticAMD-23-113' = 'Matisse|7 nm'
    'AuthenticAMD-23-144' = 'Van Gogh|7 nm'
    'AuthenticAMD-23-160' = 'Mendocino|6 nm'
    'AuthenticAMD-25-1'   = 'Milan|7 nm'
    'AuthenticAMD-25-8'   = 'Chagall|7 nm'
    'AuthenticAMD-25-17'  = 'Genoa|5 nm'
    'AuthenticAMD-25-33'  = 'Vermeer|7 nm'
    'AuthenticAMD-25-64'  = 'Rembrandt|6 nm'
    'AuthenticAMD-25-68'  = 'Rembrandt-R|6 nm'
    'AuthenticAMD-25-80'  = 'Cezanne / Barcelo|7 nm'
    'AuthenticAMD-25-97'  = 'Raphael|5 nm'
    'AuthenticAMD-25-116' = 'Phoenix|4 nm'
    'AuthenticAMD-25-117' = 'Phoenix / Hawk Point|4 nm'
    'AuthenticAMD-25-120' = 'Phoenix 2|4 nm'
    'AuthenticAMD-26-36'  = 'Strix Point|4 nm'
    'AuthenticAMD-26-68'  = 'Granite Ridge|4 nm'
    'AuthenticAMD-26-112' = 'Strix Halo|4 nm'
}

# SMBIOS memory type codes (Win32_PhysicalMemory.SMBIOSMemoryType)
$script:MemoryTypes = @{
    18 = 'DDR'; 19 = 'DDR2'; 20 = 'DDR2 FB-DIMM'; 24 = 'DDR3'; 26 = 'DDR4'
    27 = 'LPDDR'; 28 = 'LPDDR2'; 29 = 'LPDDR3'; 30 = 'LPDDR4'; 32 = 'HBM'; 33 = 'HBM2'
    34 = 'DDR5'; 35 = 'LPDDR5'; 36 = 'HBM3'
}

$script:FormFactors = @{
    0 = 'Unknown'; 1 = 'Other'; 7 = 'SIMM'; 8 = 'DIMM'; 11 = 'RIMM'; 12 = 'SO-DIMM'
    13 = 'SRIMM'; 21 = 'BGA (on-board)'; 22 = 'FPBGA (on-board)'; 23 = 'LGA'
}

# SoftwareLicensingProduct.LicenseStatus
$script:LicenceStatus = @{
    0 = 'Unlicensed'; 1 = 'Licensed'; 2 = 'Initial grace period'; 3 = 'Additional grace period'
    4 = 'Non-genuine grace period'; 5 = 'Notification (not activated)'; 6 = 'Extended grace period'
}

# JEDEC manufacturer codes as some BIOSes report them (first 4 hex digits)
$script:JedecVendors = @{
    '80CE' = 'Samsung';  '00CE' = 'Samsung';  'CE00' = 'Samsung'
    '80AD' = 'SK hynix'; '00AD' = 'SK hynix'; 'AD00' = 'SK hynix'
    '802C' = 'Micron';   '002C' = 'Micron';   '2C00' = 'Micron'
    '859B' = 'Crucial';  '9B85' = 'Crucial'
    '0198' = 'Kingston'; '9801' = 'Kingston'
    '04CB' = 'ADATA';    'CB04' = 'ADATA'
    '029E' = 'Corsair';  '9E02' = 'Corsair'
    '04CD' = 'G.Skill';  'CD04' = 'G.Skill'
}
#endregion

#region ---------- Small helpers ----------
function Get-CimSafe([string]$ClassName) {
    try { @(Get-CimInstance -ClassName $ClassName -ErrorAction Stop) } catch { @() }
}

function Format-Inv([string]$Format, [object[]]$Values) {
    [string]::Format([cultureinfo]::InvariantCulture, $Format, $Values)
}

function Format-Bytes([double]$Bytes) {
    if ($Bytes -ge 1TB) { return Format-Inv '{0:0.##} TB' ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return Format-Inv '{0:0.##} GB' ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return Format-Inv '{0:0.##} MB' ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return Format-Inv '{0:0} KB' ($Bytes / 1KB) }
    return "$Bytes B"
}

function Format-Value($Value) {
    $s = "$Value".Trim()
    if (-not $s -or $s -match '^(To be filled by O\.E\.M\.|Default string|Not Specified|None|N/A|Unknown|0+)$') { return 'n/a' }
    return $s
}

function Format-Date($Value) {
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd') }
    return 'n/a'
}
#endregion

#region ---------- Data collection ----------
function Get-CleanCpuName([string]$Name) {
    $n = $Name -replace '\((R|TM)\)', '' -replace '[\u00AE\u2122]', ''
    $n = $n -replace '^\d+(st|nd|rd|th) Gen\s+', ''
    $n = $n -replace '\s+@.*$', '' -replace '\s+CPU\b', '' -replace '\s+\d+-Core Processor', ''
    $n = $n -replace '\s+Processor\b', '' -replace '\s+with Radeon.*$', ''
    return ($n -replace '\s{2,}', ' ').Trim()
}

function Get-CpuBrand([string]$Name) {
    switch -Regex ($Name) {
        'Core\(TM\) (i[3579])'   { return "Core $($matches[1])" }
        'Core\(TM\) Ultra (\d)'  { return "Core Ultra $($matches[1])" }
        'Core\(TM\) (\d) '       { return "Core $($matches[1])" }
        'Ryzen (AI )?(\d)'       { return "Ryzen $($matches[1])$($matches[2])" }
        '(Xeon|Celeron|Pentium|Atom|EPYC|Athlon|Threadripper)' { return $matches[1] }
    }
    return ''
}

# Typical TDP for the model suffix (U = 15 W, H = 45 W, K = 125 W ...). An estimate only.
function Get-TdpEstimate([string]$Name) {
    if ($Name -notmatch '(?:i[3579]-|Ultra \d+ |Core\(TM\) \d |Ryzen (?:\d|Threadripper)(?: PRO)? )(\d{3,5})([A-Z0-9]*)') { return 'n/a' }
    $suffix = $matches[2]
    switch -Regex ($suffix) {
        '^X3D$'    { return '~120 W' }
        '^HX'      { return '~55 W' }
        '^HS$'     { return '~35 W' }
        '^H'       { return '~45 W' }
        '^P$'      { return '~28 W' }
        '^U$'      { return '~15 W' }
        '^V$'      { return '~17 W' }
        '^Y$'      { return '~9 W' }
        '^K'       { return '~125 W' }
        '^T$'      { return '~35 W' }
        '^X$'      { return '~105 W' }
        '^(F|G)?$' { return '~65 W' }
    }
    return 'n/a'
}

function Get-InstructionSets([string]$Vendor, $Processor, $ComputerSystem) {
    $has = @{}
    # IsProcessorFeaturePresent flags (SSSE3+ need Windows 10 2004 or later)
    $pf = [ordered]@{ MMX = 3; SSE = 6; SSE2 = 10; SSE3 = 13; SSSE3 = 36; 'SSE4.1' = 37; 'SSE4.2' = 38; AVX = 39; AVX2 = 40; AVX512F = 41; VT = 21 }
    foreach ($name in $pf.Keys) {
        try { if ([PcInfoNative]::IsProcessorFeaturePresent([uint32]$pf[$name])) { $has[$name] = $true } } catch { }
    }
    # PowerShell 7 (.NET) can query the CPU directly for more extensions
    $intrinsics = [ordered]@{
        SSE = 'Sse'; SSE2 = 'Sse2'; SSE3 = 'Sse3'; SSSE3 = 'Ssse3'; 'SSE4.1' = 'Sse41'; 'SSE4.2' = 'Sse42'
        AVX = 'Avx'; AVX2 = 'Avx2'; FMA3 = 'Fma'; AES = 'Aes'; 'AVX-VNNI' = 'AvxVnni'; AVX512F = 'Avx512F'
        BMI1 = 'Bmi1'; BMI2 = 'Bmi2'
    }
    $script:IntrinsicsAvailable = $false
    foreach ($name in $intrinsics.Keys) {
        $type = ('System.Runtime.Intrinsics.X86.' + $intrinsics[$name]) -as [type]
        if ($type) {
            $script:IntrinsicsAvailable = $true
            try { if ($type::IsSupported) { $has[$name] = $true } } catch { }
        }
    }
    if ($Processor.VirtualizationFirmwareEnabled -or $ComputerSystem.HypervisorPresent) { $has['VT'] = $true }

    $list = New-Object System.Collections.Generic.List[string]
    if ($has['MMX']) { $list.Add('MMX') }
    $sse = @()
    if ($has['SSE'])    { $sse += '1' }
    if ($has['SSE2'])   { $sse += '2' }
    if ($has['SSE3'])   { $sse += '3' }
    if ($has['SSE4.1']) { $sse += '4.1' }
    if ($has['SSE4.2']) { $sse += '4.2' }
    if ($sse.Count) { $list.Add('SSE (' + ($sse -join ', ') + ')') }
    if ($has['SSSE3']) { $list.Add('SSSE3') }
    if ([Environment]::Is64BitOperatingSystem) { $list.Add($(if ($Vendor -eq 'AMD') { 'x86-64' } else { 'EM64T' })) }
    if ($has['VT']) { $list.Add($(if ($Vendor -eq 'AMD') { 'AMD-V' } else { 'VT-x' })) }
    foreach ($name in 'AES', 'AVX', 'AVX2', 'AVX-VNNI', 'AVX512F', 'FMA3', 'BMI1', 'BMI2') {
        if ($has[$name]) { $list.Add($name) }
    }
    return ($list -join ', ')
}

# "2P + 8E" on hybrid CPUs, otherwise the plain core count
function Get-CoreLayout([int]$TotalCores) {
    try {
        $sets = @([PcInfoNative]::GetCpuSets())
        if ($sets.Count -eq 0) { return "$TotalCores" }
        $cores = @($sets | Group-Object { '{0}:{1}' -f $_.ProcessorGroup, $_.CoreIndex })
        $classes = @($cores | ForEach-Object { $_.Group[0].EfficiencyClass } | Sort-Object -Unique)
        if ($classes.Count -le 1) { return "$($cores.Count)" }
        $count = { param($cls) @($cores | Where-Object { $_.Group[0].EfficiencyClass -eq $cls }).Count }
        $pCores = & $count $classes[-1]
        $lowest = & $count $classes[0]
        if ($classes.Count -eq 2) { return '{0}P + {1}E' -f $pCores, $lowest }
        return '{0}P + {1}E + {2}LP-E' -f $pCores, ($cores.Count - $pCores - $lowest), $lowest
    }
    catch { return "$TotalCores" }
}

function Get-CpuData {
    $procs = @(Get-CimSafe Win32_Processor)
    $p     = $procs | Select-Object -First 1
    $cs    = Get-CimSafe Win32_ComputerSystem | Select-Object -First 1
    $reg   = Get-ItemProperty 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction SilentlyContinue

    $raw = "$($reg.ProcessorNameString)".Trim()
    if (-not $raw) { $raw = "$($p.Name)".Trim() }
    $mfr = "$($p.Manufacturer)".Trim()
    if (-not $mfr) { $mfr = "$($reg.VendorIdentifier)".Trim() }
    $vendor = if ($mfr -match 'Intel') { 'Intel' } elseif ($mfr -match 'AMD') { 'AMD' } else { $mfr }

    # "Intel64 Family 6 Model 186 Stepping 3"
    $ident = "$($reg.Identifier)"
    if (-not $ident) { $ident = "$($p.Caption)" }
    $family = $null; $model = $null; $stepping = $null
    if ($ident -match 'Family\s+(\d+)\s+Model\s+(\d+)\s+Stepping\s+(\d+)') {
        $family = [int]$matches[1]; $model = [int]$matches[2]; $stepping = [int]$matches[3]
    }

    $codeName = 'n/a'; $tech = 'n/a'
    $entry = $script:CpuCodeNames["$mfr-$family-$model"]
    if ($entry) { $codeName, $tech = $entry -split '\|', 2 }

    # Loaded microcode revision
    $micro = 'n/a'
    $ur = $reg.'Update Revision'
    if ($ur -is [byte[]] -and $ur.Length -ge 8) {
        $rev = [BitConverter]::ToUInt32($ur, 4)
        if ($rev -eq 0) { $rev = [BitConverter]::ToUInt32($ur, 0) }
        if ($rev) { $micro = '0x{0:X}' -f $rev }
    }

    $volt = 'n/a'
    if ($p.CurrentVoltage) { $volt = Format-Inv '{0:0.0#} V' ($p.CurrentVoltage / 10) }

    $script:BaseMHz     = [double]$p.MaxClockSpeed
    $script:BusMHz      = if ($p.ExtClock) { [double]$p.ExtClock } else { 100.0 }
    $script:FallbackMHz = [double]$p.CurrentClockSpeed

    $coresTotal = [int](($procs | Measure-Object -Property NumberOfCores -Sum).Sum)
    $threads    = [int](($procs | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum)

    $hex = { param($v) if ($null -eq $v) { 'n/a' } else { '{0:X}' -f $v } }

    [ordered]@{
        'Name'          = Get-CleanCpuName $raw
        'Code Name'     = $codeName
        'TDP'           = Get-TdpEstimate $raw
        'Package'       = Format-Value $p.SocketDesignation
        'Technology'    = $tech
        'Voltage'       = $volt
        'Specification' = $raw
        'Family'        = if ($null -eq $family) { 'n/a' } elseif ($family -ge 15) { 'F' } else { & $hex $family }
        'Model'         = if ($null -eq $model) { 'n/a' } else { & $hex ($model -band 0xF) }
        'Stepping'      = if ($null -eq $stepping) { 'n/a' } else { "$stepping" }
        'Ext. Family'   = & $hex $family
        'Ext. Model'    = & $hex $model
        'Microcode'     = $micro
        'Instructions'  = Get-InstructionSets $vendor $p $cs
        'Base Speed'    = if ($script:BaseMHz) { Format-Inv '{0:0} MHz (x{1:0.#})' @($script:BaseMHz, ($script:BaseMHz / $script:BusMHz)) } else { 'n/a' }
        'Bus Speed'     = Format-Inv '{0:0.00} MHz' $script:BusMHz
        'Sockets'       = "$($procs.Count)"
        'Cores'         = Get-CoreLayout $coresTotal
        'Threads'       = "$threads"
        'Vendor'        = $vendor
        'Brand'         = Get-CpuBrand $raw
    }
}

function Get-CacheData {
    $summary = [ordered]@{ 'L1 Data' = 'n/a'; 'L1 Inst.' = 'n/a'; 'Level 2' = 'n/a'; 'Level 3' = 'n/a' }
    $detail  = [ordered]@{}
    $caches = @()
    try { $caches = @([PcInfoNative]::GetCaches()) } catch { }

    if ($caches.Count -gt 0) {
        $specs = @(
            @{ Key = 'L1 Data';  Level = 1; Type = 2 },
            @{ Key = 'L1 Inst.'; Level = 1; Type = 1 },
            @{ Key = 'Level 2';  Level = 2; Type = -1 },
            @{ Key = 'Level 3';  Level = 3; Type = -1 }
        )
        foreach ($s in $specs) {
            $items = @($caches | Where-Object { $_.Level -eq $s.Level -and ($s.Type -lt 0 -or $_.Type -eq $s.Type) })
            if ($items.Count -eq 0) { continue }
            # Group by size in order of first appearance (P-core caches come first, like CPU-Z)
            $bySize = [ordered]@{}
            foreach ($it in $items) {
                $sizeKey = [string]$it.Size
                if (-not $bySize.Contains($sizeKey)) { $bySize[$sizeKey] = New-Object System.Collections.ArrayList }
                [void]$bySize[$sizeKey].Add($it)
            }
            $short = @(); $long = @()
            foreach ($sizeKey in $bySize.Keys) {
                $grp  = $bySize[$sizeKey]
                $size = Format-Bytes ([double]$sizeKey)
                $ways = $grp[0].Associativity
                $waysText = if ($ways -eq 255) { 'fully assoc.' } else { "$ways-way" }
                $text = if ($grp.Count -gt 1) { '{0} x {1}' -f $grp.Count, $size } else { $size }
                $short += $text
                $long  += '{0} ({1}, {2}-byte line)' -f $text, $waysText, $grp[0].LineSize
            }
            $summary[$s.Key] = $short -join ' + '
            $detail[$s.Key]  = $long -join ' + '
        }
    }
    else {
        $p = Get-CimSafe Win32_Processor | Select-Object -First 1
        if ($p.L2CacheSize) { $summary['Level 2'] = Format-Bytes ([double]$p.L2CacheSize * 1KB) }
        if ($p.L3CacheSize) { $summary['Level 3'] = Format-Bytes ([double]$p.L3CacheSize * 1KB) }
        foreach ($k in $summary.Keys) { $detail[$k] = $summary[$k] }
    }
    @{ Summary = $summary; Detail = $detail }
}

function Get-MainboardData {
    $bb   = Get-CimSafe Win32_BaseBoard | Select-Object -First 1
    $bios = Get-CimSafe Win32_BIOS | Select-Object -First 1
    $cs   = Get-CimSafe Win32_ComputerSystem | Select-Object -First 1
    $csp  = Get-CimSafe Win32_ComputerSystemProduct | Select-Object -First 1
    $sbState = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled
    $secureBoot = if ($sbState -eq 1) { 'Enabled' } elseif ($sbState -eq 0) { 'Disabled' } else { 'n/a' }
    $fw = if ($env:firmware_type) { $env:firmware_type } else { 'n/a' }

    @{
        Board  = [ordered]@{
            'Manufacturer'  = Format-Value $bb.Manufacturer
            'Model'         = Format-Value $bb.Product
            'Version'       = Format-Value $bb.Version
            'Serial Number' = Format-Value $bb.SerialNumber
        }
        System = [ordered]@{
            'Manufacturer' = Format-Value $cs.Manufacturer
            'Model'        = Format-Value $cs.Model
            'SKU'          = Format-Value $cs.SystemSKUNumber
            'UUID'         = Format-Value $csp.UUID
        }
        Bios   = [ordered]@{
            'Brand'          = Format-Value $bios.Manufacturer
            'Version'        = Format-Value $bios.SMBIOSBIOSVersion
            'Date'           = Format-Date $bios.ReleaseDate
            'SMBIOS Version' = if ($bios) { '{0}.{1}' -f $bios.SMBIOSMajorVersion, $bios.SMBIOSMinorVersion } else { 'n/a' }
            'Firmware Mode'  = $fw
            'Secure Boot'    = $secureBoot
        }
    }
}

function Get-MemoryTypeName($Module) {
    $code = [int]$Module.SMBIOSMemoryType
    if ($script:MemoryTypes.ContainsKey($code)) { return $script:MemoryTypes[$code] }
    $legacy = @{ 20 = 'DDR'; 21 = 'DDR2'; 24 = 'DDR3' }
    $code2 = [int]$Module.MemoryType
    if ($legacy.ContainsKey($code2)) { return $legacy[$code2] }
    if ($code) { return "Type $code" }
    return 'n/a'
}

function Get-ModuleVendor([string]$Raw) {
    $r = "$Raw".Trim()
    if (-not $r) { return 'n/a' }
    if ($r -match '^(?:0x)?([0-9A-Fa-f]{4})') {
        $code = $matches[1].ToUpper()
        if ($script:JedecVendors.ContainsKey($code)) { return "$($script:JedecVendors[$code]) ($r)" }
    }
    return $r
}

function Get-MemoryData {
    $mods = @(Get-CimSafe Win32_PhysicalMemory)
    $arrays = @(Get-CimSafe Win32_PhysicalMemoryArray | Where-Object { $_.Use -eq 3 })
    if ($arrays.Count -eq 0) { $arrays = @(Get-CimSafe Win32_PhysicalMemoryArray) }

    $total = [double](($mods | Measure-Object -Property Capacity -Sum).Sum)
    $slots = [int](($arrays | Measure-Object -Property MemoryDevices -Sum).Sum)
    $maxKB = [double](($arrays | ForEach-Object { if ($_.MaxCapacityEx) { $_.MaxCapacityEx } else { $_.MaxCapacity } } | Measure-Object -Sum).Sum)
    $first = $mods | Select-Object -First 1
    $cfg   = ($mods | Where-Object { $_.ConfiguredClockSpeed } | Select-Object -First 1).ConfiguredClockSpeed
    $rated = ($mods | Where-Object { $_.Speed } | Select-Object -First 1).Speed
    $mv    = ($mods | Where-Object { $_.ConfiguredVoltage } | Select-Object -First 1).ConfiguredVoltage
    $status = [PcInfoNative]::GetMemoryStatus()

    @{
        General = [ordered]@{
            'Type'         = if ($first) { Get-MemoryTypeName $first } else { 'n/a' }
            'Total Size'   = if ($total) { Format-Bytes $total } else { 'n/a' }
            'Modules'      = "$($mods.Count)"
            'Slots'        = if ($slots) { '{0} of {1} used' -f $mods.Count, $slots } else { 'n/a' }
            'Max Capacity' = if ($maxKB) { Format-Bytes ($maxKB * 1KB) } else { 'n/a' }
        }
        Speed   = [ordered]@{
            'Configured Speed' = if ($cfg) { "$cfg MT/s" } else { 'n/a' }
            'DRAM Frequency'   = if ($cfg) { Format-Inv '{0:0.0} MHz' ($cfg / 2) } else { 'n/a' }
            'Rated Speed'      = if ($rated) { "$rated MT/s" } else { 'n/a' }
            'Voltage'          = if ($mv) { Format-Inv '{0:0.00} V' ($mv / 1000) } else { 'n/a' }
        }
        Usage   = [ordered]@{
            'Total Visible' = Format-Bytes ([double]$status.TotalPhys)
        }
    }
}

function Get-ModuleData {
    foreach ($m in @(Get-CimSafe Win32_PhysicalMemory)) {
        $ffCode = [int]$m.FormFactor
        $ff = if ($script:FormFactors.ContainsKey($ffCode)) { $script:FormFactors[$ffCode] } else { 'Other' }
        $rank = switch ([int]$m.Attributes) { 1 { 'Single' } 2 { 'Dual' } 4 { 'Quad' } 8 { 'Octal' } default { 'n/a' } }
        $speed = if ($m.ConfiguredClockSpeed) { '{0} MT/s (rated {1})' -f $m.ConfiguredClockSpeed, $m.Speed }
                 elseif ($m.Speed) { "$($m.Speed) MT/s" } else { 'n/a' }
        [ordered]@{
            'Slot'          = Format-Value $m.DeviceLocator
            'Bank'          = Format-Value $m.BankLabel
            'Size'          = Format-Bytes ([double]$m.Capacity)
            'Type'          = Get-MemoryTypeName $m
            'Speed'         = $speed
            'Manufacturer'  = Get-ModuleVendor $m.Manufacturer
            'Part Number'   = Format-Value $m.PartNumber
            'Serial Number' = Format-Value $m.SerialNumber
            'Form Factor'   = $ff
            'Rank'          = $rank
            'Data Width'    = if ($m.DataWidth) { "$($m.DataWidth)-bit" } else { 'n/a' }
            'Voltage'       = if ($m.ConfiguredVoltage) { Format-Inv '{0:0.00} V' ($m.ConfiguredVoltage / 1000) } else { 'n/a' }
        }
    }
}

function Get-GpuData {
    $classKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
    $regs = @(Get-ChildItem -LiteralPath $classKey -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^\d{4}$' } |
        ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue })

    foreach ($v in @(Get-CimSafe Win32_VideoController)) {
        $r = $regs | Where-Object { $_.DriverDesc -eq $v.Name } | Select-Object -First 1
        $mem = [double]0
        $chip = ''
        if ($r) {
            # The registry has the real VRAM size; WMI AdapterRAM stops at 4 GB
            $q = $r.'HardwareInformation.qwMemorySize'
            $m = $r.'HardwareInformation.MemorySize'
            if ($q) { $mem = [double]$q }
            elseif ($m -is [byte[]] -and $m.Length -ge 4) { $mem = [double][BitConverter]::ToUInt32($m, 0) }
            elseif ($m) { $mem = [double]([int64]$m -band 4294967295) }
            $ct = $r.'HardwareInformation.ChipType'
            if ($ct -is [byte[]]) { $chip = [Text.Encoding]::Unicode.GetString($ct).TrimEnd([char]0) }
            elseif ($ct) { $chip = "$ct" }
        }
        if (-not $mem -and $v.AdapterRAM) { $mem = [double]$v.AdapterRAM }

        $pci = 'n/a'
        if ($v.PNPDeviceID -match 'VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})') { $pci = '{0}:{1}' -f $matches[1], $matches[2] }
        $res = if ($v.CurrentHorizontalResolution) { '{0} x {1}' -f $v.CurrentHorizontalResolution, $v.CurrentVerticalResolution } else { 'n/a (no display)' }

        [ordered]@{
            'Name'           = Format-Value $v.Name
            'Vendor'         = Format-Value $v.AdapterCompatibility
            'Chip'           = Format-Value $(if ($chip) { $chip } else { $v.VideoProcessor })
            'Memory'         = if ($mem) { Format-Bytes $mem } else { 'n/a' }
            'Driver Version' = Format-Value $v.DriverVersion
            'Driver Date'    = Format-Date $v.DriverDate
            'Resolution'     = $res
            'Refresh Rate'   = if ($v.CurrentRefreshRate) { "$($v.CurrentRefreshRate) Hz" } else { 'n/a' }
            'Color Depth'    = if ($v.CurrentBitsPerPixel) { "$($v.CurrentBitsPerPixel)-bit" } else { 'n/a' }
            'PCI ID'         = $pci
            'Status'         = Format-Value $v.Status
        }
    }
}

function Get-OsData {
    $os = Get-CimSafe Win32_OperatingSystem | Select-Object -First 1
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $script:BootTime = if ($os.LastBootUpTime) { $os.LastBootUpTime } else { Get-Date }
    $build = "$($os.BuildNumber)"
    if ($null -ne $cv.UBR) { $build = "$build.$($cv.UBR)" }
    $ver = if ($cv.DisplayVersion) { $cv.DisplayVersion } elseif ($cv.ReleaseId) { $cv.ReleaseId } else { $os.Version }

    [ordered]@{
        'Edition'       = Format-Value $os.Caption
        'Version'       = "$ver"
        'Build'         = $build
        'Architecture'  = Format-Value $os.OSArchitecture
        'Installed'     = Format-Date $os.InstallDate
        'Last Boot'     = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm') } else { 'n/a' }
        'Computer Name' = $env:COMPUTERNAME
        'User'          = "$env:USERDOMAIN\$env:USERNAME"
        'Registered To' = Format-Value $cv.RegisteredOwner
        'Language'      = Format-Value ([Globalization.CultureInfo]::InstalledUICulture.DisplayName)
        'Time Zone'     = Format-Value ([TimeZoneInfo]::Local.DisplayName)
        'Windows Folder' = Format-Value $env:SystemRoot
    }
}

function Get-LicenceFriendlyChannel([string]$Channel) {
    switch -Regex ($Channel) {
        'EVAL'           { return 'Evaluation' }
        'GVLK|KMSCLIENT' { return 'Volume licence - KMS client' }
        'MAK'            { return 'Volume licence - MAK' }
        '^OEM'           { return 'OEM - pre-installed by the PC maker' }
        '^Retail'        { return 'Retail - bought separately' }
    }
    return ''
}

function Get-LicenceData {
    $winAppId = '55c92734-d682-4d71-983e-d6ec3f16059f'   # Windows (not Office) licences
    $products = @()
    try {
        $products = @(Get-CimInstance -ClassName SoftwareLicensingProduct -ErrorAction Stop `
            -Filter "ApplicationID='$winAppId' AND PartialProductKey IS NOT NULL")
    } catch { }
    # Prefer the licence that is actually activated, then Windows editions over add-ons (ESU etc.)
    $lic = $products | Sort-Object @{ Expression = { [int]$_.LicenseStatus -eq 1 }; Descending = $true },
                                   @{ Expression = { "$($_.Name)" -match 'edition' }; Descending = $true } |
           Select-Object -First 1
    $svc = Get-CimSafe SoftwareLicensingService | Select-Object -First 1
    $os  = Get-CimSafe Win32_OperatingSystem | Select-Object -First 1
    $cv  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue

    # Channel: Retail / OEM / Volume (MAK or KMS) / Evaluation
    $rawChannel = ''
    if ($lic.ProductKeyChannel) { $rawChannel = "$($lic.ProductKeyChannel)" }
    elseif ("$($lic.Description)" -match '(\w+) channel') { $rawChannel = $matches[1] }
    $friendly = Get-LicenceFriendlyChannel $rawChannel
    $channel = if (-not $rawChannel) { 'n/a' } elseif ($friendly) { "$rawChannel ($friendly)" } else { $rawChannel }

    $statusCode = if ($lic) { [int]$lic.LicenseStatus } else { -1 }
    $status = if ($script:LicenceStatus.ContainsKey($statusCode)) { $script:LicenceStatus[$statusCode] } else { 'n/a' }

    $graceMin = [double]$lic.GracePeriodRemaining
    $activation = if (-not $lic) { 'No Windows product key installed' }
        elseif ($statusCode -eq 1 -and $graceMin -le 0) { 'Permanently activated' }
        elseif ($statusCode -eq 1) { 'Activated - renews in {0} days' -f [math]::Ceiling($graceMin / 1440) }
        elseif ($graceMin -gt 0) { 'Not activated - {0} days left' -f [math]::Ceiling($graceMin / 1440) }
        else { 'Not activated' }

    # Key stored in the BIOS/UEFI by the PC maker (OA3). Shown masked.
    $oem = "$($svc.OA3xOriginalProductKey)".Trim()
    $partial = "$($lic.PartialProductKey)".Trim()
    $oemText = if ($oem -match '([A-Z0-9]{5})$') { 'XXXXX-XXXXX-XXXXX-XXXXX-' + $matches[1] } else { 'None in firmware' }
    $usesOem = if ($oem -and $partial) { if ($oem.EndsWith($partial)) { 'Yes' } else { 'No - a different key is installed' } } else { 'n/a' }

    $kms = 'n/a (not a KMS licence)'
    if ($rawChannel -match 'GVLK|KMS') {
        $host_ = if ($lic.KeyManagementServiceMachine) { $lic.KeyManagementServiceMachine } else { $lic.DiscoveredKeyManagementServiceMachineName }
        $port  = if ($lic.KeyManagementServicePort) { $lic.KeyManagementServicePort } else { $lic.DiscoveredKeyManagementServiceMachinePort }
        $kms = if ($host_) { '{0}:{1}' -f $host_, $(if ($port) { $port } else { 1688 }) } else { 'Found through DNS (none cached)' }
    }

    $evalEnd = $lic.EvaluationEndDate
    $evalText = if ($evalEnd -is [datetime] -and $evalEnd.Year -gt 1601) { $evalEnd.ToString('yyyy-MM-dd') } else { 'Not an evaluation copy' }

    [ordered]@{
        'Windows'         = Format-Value $os.Caption
        'Edition ID'      = Format-Value $cv.EditionID
        'Licence Name'    = Format-Value $lic.Name
        'Channel'         = $channel
        'Status'          = $status
        'Activation'      = $activation
        'Partial Key'     = if ($partial) { 'XXXXX-XXXXX-XXXXX-XXXXX-' + $partial } else { 'n/a' }
        'Firmware Key'    = $oemText
        'Uses OEM Key'    = $usesOem
        'Product ID'      = Format-Value $cv.ProductId
        'KMS Server'      = $kms
        'Evaluation Ends' = $evalText
    }
}

function Get-DefenderData {
    $keys = 'Antivirus', 'Real-time Protection', 'Running Mode', 'Tamper Protection', 'Engine / Client',
            'Signatures', 'Signatures Updated', 'Last Quick Scan', 'Last Full Scan'
    $info = [ordered]@{}
    foreach ($key in $keys) { $info[$key] = 'n/a' }
    $mp = $null
    try { $mp = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpComputerStatus -ErrorAction Stop | Select-Object -First 1 } catch { }
    if (-not $mp) {
        $info['Antivirus'] = 'Not available (removed or replaced)'
        return $info
    }
    $onOff = { param($v) if ($null -eq $v) { 'n/a' } elseif ($v) { 'On' } else { 'Off' } }
    $when  = { param($t) if ($t -is [datetime] -and $t.Year -gt 2000) { '{0} ({1} days ago)' -f $t.ToString('yyyy-MM-dd HH:mm'), [math]::Floor(((Get-Date) - $t).TotalDays) } else { 'Never' } }

    $info['Antivirus']            = if ($mp.AntivirusEnabled) { 'Enabled' } else { 'Disabled' }
    $info['Real-time Protection'] = & $onOff $mp.RealTimeProtectionEnabled
    # Normal / Passive Mode (another AV is primary) / EDR Block Mode
    $info['Running Mode']         = if ($mp.AMRunningMode) { "$($mp.AMRunningMode)" } elseif ($mp.AMServiceEnabled) { 'Normal' } else { 'Service not running' }
    $info['Tamper Protection']    = & $onOff $mp.IsTamperProtected
    $info['Engine / Client']      = '{0} / {1}' -f $mp.AMEngineVersion, $mp.AMProductVersion
    $info['Signatures']           = (Format-Value $mp.AntivirusSignatureVersion) + $(if ($mp.DefenderSignaturesOutOfDate) { '  (OUT OF DATE)' } else { '' })
    $info['Signatures Updated']   = & $when $mp.AntivirusSignatureLastUpdated
    $info['Last Quick Scan']      = & $when $mp.QuickScanEndTime
    $info['Last Full Scan']       = & $when $mp.FullScanEndTime
    return $info
}

# Antivirus / firewall products registered with Windows Security Center (client Windows only)
function Get-SecurityCenterProducts([string]$ClassName, [string]$Type) {
    try { $items = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName $ClassName -ErrorAction Stop) }
    catch { $script:SecurityCenterAvailable = $false; return }
    foreach ($p in $items) {
        # productState, e.g. 0x061100: middle byte = on/off, last byte = definitions up to date / out of date
        $hex = '{0:X6}' -f [int]$p.productState
        $state = switch ($hex.Substring(2, 2)) { '10' { 'On' } '11' { 'On' } '00' { 'Off' } '01' { 'Off' } default { 'Unknown' } }
        $defs = if ($Type -ne 'Antivirus') { '-' } elseif ($hex.Substring(4, 2) -eq '00') { 'Up to date' } else { 'Out of date' }
        [ordered]@{ 'Type' = $Type; 'Product' = Format-Value $p.displayName; 'State' = $state; 'Definitions' = $defs }
    }
}

function Get-FirewallStatus {
    $result = [ordered]@{ 'Domain Profile' = 'n/a'; 'Private Profile' = 'n/a'; 'Public Profile' = 'n/a' }
    try {
        # ActiveStore = effective settings, including Group Policy
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            $result["$($p.Name) Profile"] = if ("$($p.Enabled)" -eq 'True') { 'On' } else { 'Off' }
        }
    }
    catch {
        $map = @{ 'Domain Profile' = 'DomainProfile'; 'Private Profile' = 'StandardProfile'; 'Public Profile' = 'PublicProfile' }
        foreach ($key in $map.Keys) {
            $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($map[$key])" -ErrorAction SilentlyContinue).EnableFirewall
            if ($null -ne $v) { $result[$key] = if ($v -eq 1) { 'On' } else { 'Off' } }
        }
    }
    return $result
}

function Get-BitLockerData([bool]$IsAdmin) {
    $methods = @{ 0 = 'None'; 1 = 'AES-128 + Diffuser'; 2 = 'AES-256 + Diffuser'; 3 = 'AES-128'; 4 = 'AES-256'; 5 = 'Hardware'; 6 = 'XTS-AES-128'; 7 = 'XTS-AES-256' }
    $drives = @(Get-CimSafe Win32_LogicalDisk | Where-Object { ($_.DriveType -eq 3 -or $_.DriveType -eq 2) -and $_.Size })

    # Full details need admin; otherwise use the same status Explorer shows on the drive icon
    $volumes = @()
    if ($IsAdmin) {
        try { $volumes = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction Stop) } catch { }
    }
    $shell = $null
    if ($volumes.Count -eq 0) { try { $shell = New-Object -ComObject Shell.Application } catch { } }

    foreach ($d in $drives) {
        $letter = "$($d.DeviceID)"
        $row = [ordered]@{ 'Drive' = $letter; 'Size' = Format-Bytes ([double]$d.Size); 'Protection' = 'n/a'; 'Encryption' = 'n/a'; 'Method' = 'n/a' }
        $vol = $volumes | Where-Object { $_.DriveLetter -eq $letter } | Select-Object -First 1
        if ($vol) {
            $conv = $null
            try { $conv = Invoke-CimMethod -InputObject $vol -MethodName GetConversionStatus -ErrorAction Stop } catch { }
            $pct = if ($conv) { [int]$conv.EncryptionPercentage } else { 0 }
            $row['Encryption'] = if (-not $conv) { 'Unknown' } else { switch ([int]$conv.ConversionStatus) {
                0 { 'Not encrypted' } 1 { 'Encrypted' } 2 { "Encrypting ($pct%)" } 3 { "Decrypting ($pct%)" }
                4 { "Paused ($pct%)" } 5 { "Decrypt paused ($pct%)" } default { 'Unknown' }
            } }
            $row['Protection'] = switch ([int]$vol.ProtectionStatus) {
                1 { 'On' }
                0 { if ([int]$conv.ConversionStatus -eq 1) { 'Suspended' } else { 'Off' } }
                default { 'Unknown' }
            }
            try {
                $em = Invoke-CimMethod -InputObject $vol -MethodName GetEncryptionMethod -ErrorAction Stop
                $code = [int]$em.EncryptionMethod
                $row['Method'] = if ($methods.ContainsKey($code)) { $methods[$code] } else { "Type $code" }
            } catch { }
        }
        elseif ($shell) {
            $v = $null
            try { $v = $shell.NameSpace("$letter\").Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { }
            $prot, $enc = switch ([int]$v) {
                1 { 'On', 'Encrypted' }
                2 { 'Off', 'Not encrypted' }
                3 { 'On', 'Encrypting' }
                4 { 'Off', 'Decrypting' }
                5 { 'Suspended', 'Encrypted' }
                6 { 'On (locked)', 'Encrypted' }
                8 { 'Off', 'Waiting for activation' }
                default { 'Not supported', '-' }
            }
            $row['Protection'] = $prot
            $row['Encryption'] = $enc
            $row['Method']     = 'Run as admin'
        }
        $row
    }
}

function Get-SecurityWarnings($Sec) {
    $w = New-Object System.Collections.Generic.List[string]
    if ($script:SecurityCenterAvailable) {
        $avOn = @($Sec.Products | Where-Object { $_['Type'] -eq 'Antivirus' -and $_['State'] -eq 'On' })
        if ($avOn.Count -eq 0) { $w.Add('No antivirus is turned on') }
        foreach ($p in $avOn) { if ($p['Definitions'] -ne 'Up to date') { $w.Add("$($p['Product']) definitions are out of date") } }
    }
    elseif ($Sec.Defender['Real-time Protection'] -ne 'On') { $w.Add('Defender real-time protection is off') }

    # A third-party firewall normally switches Windows Firewall off - that is fine
    $otherFw = @($Sec.Products | Where-Object { $_['Type'] -eq 'Firewall' -and $_['State'] -eq 'On' })
    if ($otherFw.Count -eq 0) {
        $off = @('Domain', 'Private', 'Public' | Where-Object { $Sec.System["$_ Profile"] -eq 'Off' })
        if ($off.Count) { $w.Add('Windows Firewall is off (' + ($off -join ', ') + ')') }
    }
    if ($Sec.System['UAC'] -eq 'Off') { $w.Add('UAC is turned off') }
    $sysDrive = $Sec.BitLocker | Where-Object { $_['Drive'] -eq $env:SystemDrive } | Select-Object -First 1
    if ($sysDrive -and $sysDrive['Protection'] -match '^(Off|Suspended)') { $w.Add("BitLocker is not protecting $env:SystemDrive") }
    return $w
}

function Get-SecurityData {
    $isAdmin = $false
    try {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }

    $system = Get-FirewallStatus
    $uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA
    $system['UAC'] = if ($uac -eq 0) { 'Off' } elseif ($null -ne $uac) { 'On' } else { 'n/a' }
    $sb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled
    $system['Secure Boot'] = if ($sb -eq 1) { 'On' } elseif ($sb -eq 0) { 'Off' } else { 'n/a' }
    # Smart App Control (Windows 11 22H2+): 0 = Off, 1 = On (enforced), 2 = Evaluation
    $sac = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
    $system['Smart App Control'] = switch ($sac) { 0 { 'Off' } 1 { 'On' } 2 { 'Evaluation' } default { 'n/a' } }

    $script:SecurityCenterAvailable = $true
    $products = @(Get-SecurityCenterProducts 'AntiVirusProduct' 'Antivirus') + @(Get-SecurityCenterProducts 'FirewallProduct' 'Firewall')

    $sec = @{
        Defender  = Get-DefenderData
        System    = $system
        Products  = $products
        BitLocker = @(Get-BitLockerData $isAdmin)
        IsAdmin   = $isAdmin
    }
    $sec.Warnings = @(Get-SecurityWarnings $sec)
    return $sec
}

#region ---------- Users and groups ----------
# "WinNT://WORKGROUP/PC/srl" -> "PC\srl"
function ConvertFrom-AdsPath([string]$Path) {
    $p = $Path -replace '^WinNT://', ''
    $parts = $p.Split('/')
    if ($parts.Count -ge 2) { return '{0}\{1}' -f $parts[-2], $parts[-1] }
    return $p      # a bare SID = account that no longer exists
}

function Get-LocalGroupData {
    $groups = @()
    try {
        $computer = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
        $kids = $computer.Children
        [void]$kids.SchemaFilter.Add('group')
        foreach ($g in $kids) {
            $members = @()
            try {
                $members = @($g.psbase.Invoke('Members') | ForEach-Object {
                    ConvertFrom-AdsPath ($_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null))
                })
            } catch { }
            $groups += [ordered]@{
                'Group'       = "$($g.Name)"
                'Count'       = "$($members.Count)"
                'Members'     = if ($members.Count) { $members -join ', ' } else { '-' }
                'Description' = Format-Value "$($g.Description)"
            }
        }
    } catch { }
    # Groups that have members first, then by name
    $groups | Sort-Object @{ Expression = { $_['Count'] -eq '0' } }, @{ Expression = { $_['Group'] } }
}

function Get-LocalUserData([string[]]$AdminMembers) {
    try {
        $computer = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
        $kids = $computer.Children
        [void]$kids.SchemaFilter.Add('user')
        foreach ($u in $kids) {
            $name = "$($u.Name)"
            $flags = 0;      try { $flags = [int]$u.UserFlags.Value } catch { }
            $last = $null;   try { $last = $u.LastLogin.Value } catch { }       # throws if never used
            $age = $null;    try { $age = [double]$u.PasswordAge.Value } catch { }
            $locked = $false; try { $locked = [bool]$u.IsAccountLocked.Value } catch { }
            [ordered]@{
                'User'             = $name
                'Enabled'          = if ($flags -band 0x2) { 'No' } else { 'Yes' }
                'Admin'            = if ($AdminMembers -contains "$env:COMPUTERNAME\$name") { 'Yes' } else { '' }
                'Last Logon'       = if ($last -is [datetime]) { $last.ToString('yyyy-MM-dd HH:mm') } else { 'Never' }
                'Password Age'     = if ($null -ne $age) { '{0} days' -f [math]::Floor($age / 86400) } else { 'n/a' }
                'Full Name'        = Format-Value "$($u.FullName)"
                'Description'      = Format-Value "$($u.Description)"
                'Password Expires' = if ($flags -band 0x10000) { 'Never' } else { 'Yes' }
                'Locked Out'       = if ($locked) { 'Yes' } else { 'No' }
            }
        }
    } catch { }
}

# Who is signed in (local and Remote Desktop), from quser
function Get-SessionData {
    $script:QuserAvailable = $false
    $out = $null
    try { $out = & "$env:SystemRoot\System32\quser.exe" 2>$null; $script:QuserAvailable = $true } catch { }
    foreach ($line in @($out | Select-Object -Skip 1)) {
        if (-not $line) { continue }
        $current = $line.StartsWith('>')
        $l = $line.Substring(1).Trim()
        if ($l -match '^(?<user>\S+)\s+(?:(?<session>[^\d\s]\S*)\s+)?(?<id>\d+)\s+(?<state>\S+)\s+(?<idle>\S+)\s+(?<logon>.+)$') {
            [ordered]@{
                'User'       = $matches['user'] + $(if ($current) { ' (you)' } else { '' })
                'Session'    = if ($matches['session']) { $matches['session'] } else { '-' }
                'ID'         = $matches['id']
                'State'      = $matches['state']
                'Idle'       = $matches['idle']
                'Logon Time' = $matches['logon'].Trim()
            }
        }
    }
}

function Get-CurrentUserData {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    # Administrators group membership also counts when not elevated (UAC), so ask whoami
    $adminMember = $false
    try { $adminMember = [bool](@(& "$env:SystemRoot\System32\whoami.exe" /groups /fo csv 2>$null) -match 'S-1-5-32-544') } catch { }
    $cs = Get-CimSafe Win32_ComputerSystem | Select-Object -First 1
    $domain = if ($cs.PartOfDomain) { "$($cs.Domain) (domain)" } elseif ($cs.Workgroup) { "$($cs.Workgroup) (workgroup)" } else { 'n/a' }
    $entra = 'n/a'
    try {
        $ds = @(& "$env:SystemRoot\System32\dsregcmd.exe" /status 2>$null)
        if ($ds -match 'AzureAdJoined\s*:\s*YES') { $entra = 'Yes' } elseif ($ds.Count) { $entra = 'No' }
    } catch { }

    [ordered]@{
        'User'               = $id.Name
        'Account Type'       = if ($adminMember -or $elevated) { 'Administrator' } else { 'Standard user' }
        'Running Elevated'   = if ($elevated) { 'Yes (Run as administrator)' } else { 'No' }
        'SID'                = $id.User.Value
        'Profile Path'       = $env:USERPROFILE
        'Logon Server'       = Format-Value ($env:LOGONSERVER -replace '^\\\\', '')
        'Domain / Workgroup' = $domain
        'Entra ID Joined'    = $entra
    }
}

function Get-UserData {
    $groups = @(Get-LocalGroupData)
    # The Administrators group has a different name on non-English Windows; find it by SID
    $adminName = 'Administrators'
    try { $adminName = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1] } catch { }
    $adminGroup = $groups | Where-Object { $_['Group'] -eq $adminName } | Select-Object -First 1
    $adminMembers = if ($adminGroup -and $adminGroup['Members'] -ne '-') { @($adminGroup['Members'] -split ', ') } else { @() }
    @{
        Current    = Get-CurrentUserData
        Sessions   = @(Get-SessionData)
        LocalUsers = @(Get-LocalUserData $adminMembers)
        Groups     = $groups
    }
}
#endregion

#region ---------- Storage ----------
function Test-IsAdmin {
    try {
        return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-StorageData([bool]$IsAdmin) {
    $media  = @{ 0 = 'Unknown'; 3 = 'HDD'; 4 = 'SSD'; 5 = 'SCM' }
    $bus    = @{ 1 = 'SCSI'; 2 = 'ATAPI'; 3 = 'ATA'; 4 = '1394'; 6 = 'Fibre'; 7 = 'USB'; 8 = 'RAID'; 9 = 'iSCSI'; 10 = 'SAS'
                 11 = 'SATA'; 12 = 'SD'; 13 = 'MMC'; 15 = 'Virtual'; 16 = 'Spaces'; 17 = 'NVMe'; 18 = 'SCM'; 19 = 'UFS' }
    $health = @{ 0 = 'Healthy'; 1 = 'Warning'; 2 = 'Unhealthy'; 5 = 'Unknown' }
    $warnings = New-Object System.Collections.Generic.List[string]

    $pds = @()
    $msftDisks = @()
    try { $pds = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_PhysicalDisk -ErrorAction Stop) } catch { }
    try { $msftDisks = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_Disk -ErrorAction Stop) } catch { }

    $disks = @()
    foreach ($pd in ($pds | Sort-Object { [int]$_.DeviceId })) {
        $num = "$($pd.DeviceId)"
        $md = $msftDisks | Where-Object { "$($_.Number)" -eq $num } | Select-Object -First 1
        $style = 'n/a'
        if ($md) { $style = switch ([int]$md.PartitionStyle) { 1 { 'MBR' } 2 { 'GPT' } default { 'Not initialised' } } }
        # SMART-style counters (temperature, wear, hours) need admin rights
        $rel = $null
        if ($IsAdmin) {
            try { $rel = Get-CimAssociatedInstance -InputObject $pd -ResultClassName MSFT_StorageReliabilityCounter -ErrorAction Stop | Select-Object -First 1 } catch { }
        }
        $noRel = if ($IsAdmin) { 'n/a' } else { 'Run as admin' }
        $hCode = [int]$pd.HealthStatus
        $h = if ($health.ContainsKey($hCode)) { $health[$hCode] } else { 'Unknown' }
        $mCode = [int]$pd.MediaType
        $bCode = [int]$pd.BusType
        $wear = if ($rel -and $null -ne $rel.Wear) { [int]$rel.Wear } else { $null }
        $model = Format-Value $pd.FriendlyName
        if ($h -eq 'Warning' -or $h -eq 'Unhealthy') { $warnings.Add("Disk $num ($model) health: $h") }
        if ($null -ne $wear -and $wear -ge 90) { $warnings.Add("Disk $num ($model) is $wear % worn out") }
        $disks += [ordered]@{
            'Disk'            = $num
            'Model'           = $model
            'Type'            = if ($media.ContainsKey($mCode)) { $media[$mCode] } else { 'Unknown' }
            'Bus'             = if ($bus.ContainsKey($bCode)) { $bus[$bCode] } else { "Type $bCode" }
            'Size'            = Format-Bytes ([double]$pd.Size)
            'Health'          = $h
            'Serial'          = Format-Value $pd.SerialNumber
            'Firmware'        = Format-Value $pd.FirmwareVersion
            'Partition Style' = $style
            'Temperature'     = if ($rel -and $rel.Temperature) { "$($rel.Temperature) C" } else { $noRel }
            'Wear'            = if ($null -ne $wear) { "$wear %" } else { $noRel }
            'Power-On Hours'  = if ($rel -and $null -ne $rel.PowerOnHours) { "$($rel.PowerOnHours)" } else { $noRel }
            'Read Errors'     = if ($rel -and $null -ne $rel.ReadErrorsTotal) { "$($rel.ReadErrorsTotal)" } else { $noRel }
            '_warn'           = ($h -eq 'Warning' -or $h -eq 'Unhealthy' -or ($null -ne $wear -and $wear -ge 90))
        }
    }
    if ($disks.Count -eq 0) {
        # Older Windows: basic list from Win32_DiskDrive
        foreach ($dd in @(Get-CimSafe Win32_DiskDrive | Sort-Object Index)) {
            $disks += [ordered]@{
                'Disk' = "$($dd.Index)"; 'Model' = Format-Value $dd.Model; 'Type' = Format-Value $dd.MediaType
                'Bus' = Format-Value $dd.InterfaceType; 'Size' = Format-Bytes ([double]$dd.Size); 'Health' = Format-Value $dd.Status
                '_warn' = ("$($dd.Status)" -ne 'OK')
            }
        }
    }

    $volumes = @()
    foreach ($v in @(Get-CimSafe Win32_LogicalDisk | Where-Object { ($_.DriveType -eq 3 -or $_.DriveType -eq 2) -and $_.Size })) {
        $size = [double]$v.Size
        $free = [double]$v.FreeSpace
        $low = (($free / $size) -lt 0.10) -or ($v.DeviceID -eq $env:SystemDrive -and $free -lt 10GB)
        if ($low) { $warnings.Add("Drive $($v.DeviceID) is almost full ($(Format-Bytes $free) free)") }
        $volumes += [ordered]@{
            'Drive'       = "$($v.DeviceID)"
            'Label'       = "$($v.VolumeName)"
            'File System' = Format-Value $v.FileSystem
            'Size'        = Format-Bytes $size
            'Free'        = Format-Bytes $free
            'Used'        = Format-Inv '{0:0} %' (100 * ($size - $free) / $size)
            '_warn'       = $low
        }
    }
    @{ Disks = $disks; Volumes = $volumes; Warnings = @($warnings) }
}
#endregion

#region ---------- Network ----------
function Format-Bits([double]$BitsPerSecond) {
    if ($BitsPerSecond -ge 1e9) { return Format-Inv '{0:0.##} Gbps' ($BitsPerSecond / 1e9) }
    if ($BitsPerSecond -ge 1e6) { return Format-Inv '{0:0.#} Mbps' ($BitsPerSecond / 1e6) }
    if ($BitsPerSecond -ge 1e3) { return Format-Inv '{0:0} Kbps' ($BitsPerSecond / 1e3) }
    return Format-Inv '{0:0} bps' $BitsPerSecond
}

function Get-NetworkAdapterData {
    $rows = @()
    try { $nics = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() } catch { return }
    foreach ($ni in $nics) {
        $kind = $ni.NetworkInterfaceType.ToString()
        if ($kind -eq 'Loopback' -or $kind -eq 'Tunnel') { continue }
        $ip = $ni.GetIPProperties()
        $v4 = @($ip.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' })
        $v6 = @($ip.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetworkV6' -and -not $_.Address.IsIPv6LinkLocal })
        $gw  = @($ip.GatewayAddresses | ForEach-Object { $_.Address } | Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_.ToString() -ne '0.0.0.0' } | ForEach-Object { $_.ToString() })
        $dns = @($ip.DnsAddresses | Where-Object { $_.ToString() -notmatch '^fec0:' } | ForEach-Object { $_.ToString() })
        $dhcpSrv = @($ip.DhcpServerAddresses | ForEach-Object { $_.ToString() })
        $dhcp = $null
        try { $dhcp = $ip.GetIPv4Properties().IsDhcpEnabled } catch { }
        $mac = (@($ni.GetPhysicalAddress().GetAddressBytes() | ForEach-Object { $_.ToString('X2') }) -join '-')
        $type = switch ($kind) {
            'Wireless80211'   { 'Wi-Fi' }
            'Ethernet'        { 'Ethernet' }
            'GigabitEthernet' { 'Ethernet' }
            'Ppp'             { 'PPP / dial-up' }
            'Wwanpp'          { 'Mobile broadband' }
            'Wwanpp2'         { 'Mobile broadband' }
            default           { $kind }
        }
        if ($ni.Description -match 'Virtual|Hyper-V|VMware|VirtualBox|TAP-|WireGuard|VPN|Npcap|Wintun|Tailscale|ZeroTier') { $type += ' (virtual / VPN)' }
        $ipv4 = @($v4 | ForEach-Object {
            $prefix = $null
            try { $prefix = $_.PrefixLength } catch { }
            if ($prefix) { '{0}/{1}' -f $_.Address, $prefix } else { "$($_.Address)" }
        })
        $up = $ni.OperationalStatus.ToString() -eq 'Up'
        $rows += [ordered]@{
            'Name'        = $ni.Name
            'Description' = $ni.Description
            'Type'        = $type
            'Status'      = if ($up) { 'Connected' } else { $ni.OperationalStatus.ToString() }
            'Speed'       = if ($ni.Speed -gt 0) { Format-Bits ([double]$ni.Speed) } else { 'n/a' }
            'MAC'         = if ($mac) { $mac } else { 'n/a' }
            'IPv4'        = if ($ipv4.Count) { $ipv4 -join ', ' } else { 'n/a' }
            'Gateway'     = if ($gw.Count) { $gw -join ', ' } else { 'n/a' }
            'DNS Servers' = if ($dns.Count) { $dns -join ', ' } else { 'n/a' }
            'DHCP'        = if ($null -eq $dhcp) { 'n/a' } elseif ($dhcp) { 'Yes (automatic)' } else { 'No (static IP)' }
            'DHCP Server' = if ($dhcpSrv.Count) { $dhcpSrv -join ', ' } else { 'n/a' }
            'IPv6'        = if ($v6.Count) { (@($v6 | ForEach-Object { $_.Address.ToString() }) -join ', ') } else { 'n/a' }
            '_Gateway'    = if ($gw.Count) { $gw[0] } else { '' }
            '_Dns'        = @($dns | Where-Object { $_ -notmatch ':' })
            '_Rank'       = if ($up -and $gw.Count) { 0 } elseif ($up) { 1 } else { 2 }
        }
    }
    # The connection that goes to the internet first
    $rows | Sort-Object { $_['_Rank'] }, { $_['Name'] }
}

# Wi-Fi details from netsh (English labels; Windows 11 24H2+ needs Location access for this)
function Get-WifiData {
    $r = [ordered]@{ 'SSID' = 'n/a'; 'Signal' = 'n/a'; 'Band / Channel' = 'n/a'; 'Radio Type' = 'n/a'; 'Rx / Tx Rate' = 'n/a'; 'Authentication' = 'n/a'; 'BSSID' = 'n/a' }
    $out = @()
    try { $out = @(& "$env:SystemRoot\System32\netsh.exe" wlan show interfaces 2>$null) } catch { return $r }
    $text = $out -join "`n"
    if (-not $text.Trim()) { $r['SSID'] = 'No Wi-Fi adapter'; return $r }
    if ($text -match '(?i)location permission|location services') {
        # Windows 11 24H2+ hides WLAN details unless Location is on (or the tool runs as admin).
        # Fill in what is still available: the network profile name (normally the SSID) and link speed.
        $blocked = 'Needs Location on (or run as admin)'
        foreach ($k in @($r.Keys)) { $r[$k] = $blocked }
        try {
            $wifi = Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and ($_.NdisPhysicalMedium -eq 9 -or $_.PhysicalMediaType -match '802\.11') } | Select-Object -First 1
            if ($wifi) {
                $prof = Get-NetConnectionProfile -InterfaceIndex $wifi.ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1
                $r['SSID'] = if ($prof) { "$($prof.Name) (network name)" } else { 'Connected' }
                if ($wifi.LinkSpeed) { $r['Rx / Tx Rate'] = "$($wifi.LinkSpeed) (link speed)" }
            } else { $r['SSID'] = 'Not connected' }
        } catch { }
        $script:WifiNeedsLocation = $true
        return $r
    }
    if ($text -match '(?i)There is no wireless interface|service .* is not running') { $r['SSID'] = 'No Wi-Fi adapter or Wi-Fi service off'; return $r }
    $kv = @{}
    foreach ($line in $out) {
        if ($line -match '^\s+(.+?)\s+:\s(.*)$') {
            $key = $matches[1].Trim()
            if (-not $kv.ContainsKey($key)) { $kv[$key] = $matches[2].Trim() }
        }
    }
    $get = { param([string[]]$Names) foreach ($n in $Names) { if ($kv.ContainsKey($n)) { return $kv[$n] } }; return $null }
    $state = & $get 'State'
    if ($state -and $state -ne 'connected') { $r['SSID'] = "Not connected ($state)"; return $r }
    $ssid = & $get 'SSID'
    if ($ssid) { $r['SSID'] = $ssid }
    $sig = & $get 'Signal'
    if ($sig) { $r['Signal'] = $sig }
    $band = & $get 'Band'
    $chan = & $get 'Channel'
    if ($band -or $chan) { $r['Band / Channel'] = (@($band, $(if ($chan) { "channel $chan" })) | Where-Object { $_ }) -join ', ' }
    $radio = & $get 'Radio type'
    if ($radio) { $r['Radio Type'] = $radio }
    $rx = & $get 'Receive rate (Mbps)'
    $tx = & $get 'Transmit rate (Mbps)'
    if ($rx -or $tx) { $r['Rx / Tx Rate'] = '{0} / {1} Mbps' -f $rx, $tx }
    $auth = & $get 'Authentication'
    if ($auth) { $r['Authentication'] = $auth }
    $bssid = & $get 'AP BSSID', 'BSSID'
    if ($bssid) { $r['BSSID'] = $bssid }
    return $r
}

# Bits per second down / up since the previous call, for the adapters that have a gateway
function Get-NetThroughput {
    $rx = [double]0
    $tx = [double]0
    try {
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus.ToString() -ne 'Up') { continue }
            $kind = $ni.NetworkInterfaceType.ToString()
            if ($kind -eq 'Loopback' -or $kind -eq 'Tunnel') { continue }
            if (@($ni.GetIPProperties().GatewayAddresses).Count -eq 0) { continue }
            $st = $ni.GetIPStatistics()
            $rx += $st.BytesReceived
            $tx += $st.BytesSent
        }
    } catch { }
    $now = [DateTime]::UtcNow
    $down = 0.0
    $up = 0.0
    if ($script:PrevNet) {
        $sec = ($now - $script:PrevNet.Time).TotalSeconds
        if ($sec -gt 0) {
            $down = [math]::Max(0, ($rx - $script:PrevNet.Rx) * 8 / $sec)
            $up   = [math]::Max(0, ($tx - $script:PrevNet.Tx) * 8 / $sec)
        }
    }
    $script:PrevNet = @{ Time = $now; Rx = $rx; Tx = $tx }
    $script:NetTotalRx = $rx
    $script:NetTotalTx = $tx
    return @($down, $up)
}
#endregion

#region ---------- Windows Update and health ----------
function Get-UpdateData {
    $info = [ordered]@{
        'Last Update'       = 'n/a'
        'Installed On'      = 'n/a'
        'Days Since Update' = 'n/a'
        'Last Check'        = 'n/a'
        'Last Failed'       = 'None'
        'Pending Reboot'    = 'No'
        'Pending Updates'   = 'Press "Check for updates"'
    }
    $history = @()
    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $total = $searcher.GetTotalHistoryCount()
        if ($total -gt 0) {
            foreach ($e in @($searcher.QueryHistory(0, [math]::Min($total, 300)))) {
                if ($e.Operation -ne 1) { continue }                 # 1 = installation
                $title = "$($e.Title)"
                if (-not $title -or $title -match 'Security Intelligence|Definition Update|KB2267602') { continue }   # daily Defender signatures
                $res = switch ([int]$e.ResultCode) { 1 { 'In progress' } 2 { 'Succeeded' } 3 { 'Partly done' } 4 { 'Failed' } 5 { 'Cancelled' } default { 'Unknown' } }
                $when = ([datetime]$e.Date).ToLocalTime()
                $history += [ordered]@{ 'Date' = $when.ToString('yyyy-MM-dd'); 'Result' = $res; 'Title' = $title; '_warn' = ($res -eq 'Failed'); '_date' = $when }
            }
        }
    } catch { }
    $history = @($history | Sort-Object { $_['_date'] } -Descending)

    $daysSince = $null
    $ok = $history | Where-Object { $_['Result'] -eq 'Succeeded' } | Select-Object -First 1
    if ($ok) {
        $info['Last Update'] = $ok['Title']
        $info['Installed On'] = $ok['Date']
        $daysSince = [int][math]::Floor(((Get-Date) - $ok['_date']).TotalDays)
    }
    else {
        # Fallback: newest hotfix
        $hf = @(Get-CimSafe Win32_QuickFixEngineering | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending) | Select-Object -First 1
        if ($hf) {
            $info['Last Update'] = "$($hf.HotFixID) $($hf.Description)"
            $info['Installed On'] = ([datetime]$hf.InstalledOn).ToString('yyyy-MM-dd')
            $daysSince = [int][math]::Floor(((Get-Date) - [datetime]$hf.InstalledOn).TotalDays)
        }
    }
    if ($null -ne $daysSince) { $info['Days Since Update'] = "$daysSince days" }
    $failed = $history | Where-Object { $_['Result'] -eq 'Failed' } | Select-Object -First 1
    if ($failed) { $info['Last Failed'] = '{0} - {1}' -f $failed['Date'], $failed['Title'] }
    $latestFailed = ($history.Count -gt 0 -and $history[0]['Result'] -eq 'Failed')

    try {
        $au = New-Object -ComObject Microsoft.Update.AutoUpdate
        $last = $au.Results.LastSearchSuccessDate
        if ($last -is [datetime] -and $last.Year -gt 2000) { $info['Last Check'] = $last.ToLocalTime().ToString('yyyy-MM-dd HH:mm') }
    } catch { }

    $reasons = @()
    $rebootNeeded = $false
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'Windows components'; $rebootNeeded = $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update'; $rebootNeeded = $true }
    $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    if ($pfro) { $reasons += 'file changes' }
    if ($reasons.Count) { $info['Pending Reboot'] = $(if ($rebootNeeded) { 'YES - ' } else { 'Minor - ' }) + ($reasons -join ', ') }

    @{
        Info         = $info
        History      = @($history | Select-Object -First 20)
        DaysSince    = $daysSince
        LatestFailed = $latestFailed
        RebootNeeded = $rebootNeeded
    }
}

function Get-HealthData {
    $since = (Get-Date).AddDays(-30)
    $events = @()
    try { $events += @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41, 1001; StartTime = $since } -MaxEvents 300 -ErrorAction Stop) } catch { }
    try { $events += @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000, 1002; StartTime = $since } -MaxEvents 300 -ErrorAction Stop) } catch { }

    $rows = @()
    $blue = 0; $unexpected = 0; $apps = 0
    foreach ($e in ($events | Sort-Object TimeCreated -Descending)) {
        $type = $null
        $detail = ''
        $props = @($e.Properties)
        switch ($e.Id) {
            41 {
                if ($e.ProviderName -match 'Kernel-Power') {
                    $type = 'Unexpected shutdown'
                    $code = 0
                    try { $code = [int64]$props[0].Value } catch { }
                    $detail = if ($code) { 'Crashed (stop code 0x{0:X})' -f $code } else { 'Power lost, forced off, or froze' }
                    $unexpected++
                }
            }
            1001 {
                if ($e.ProviderName -match 'WER-SystemErrorReporting|BugCheck') {
                    $type = 'Blue screen'
                    $detail = 'Stop code ' + ("$($props[0].Value)" -split '\s')[0]
                    $blue++
                }
            }
            1000 {
                if ($e.ProviderName -eq 'Application Error') {
                    $type = 'App crash'
                    $detail = '{0} (module {1})' -f $props[0].Value, $(if ($props.Count -gt 3) { $props[3].Value } else { '?' })
                    $apps++
                }
            }
            1002 {
                if ($e.ProviderName -eq 'Application Hang') {
                    $type = 'App not responding'
                    $detail = "$($props[0].Value)"
                    $apps++
                }
            }
        }
        if ($type -and $rows.Count -lt 40) {
            $rows += [ordered]@{ 'Date' = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm'); 'Type' = $type; 'Details' = $detail; '_warn' = ($type -eq 'Blue screen' -or $type -eq 'Unexpected shutdown') }
        }
    }

    $codes = @{
        1 = 'Not configured'; 3 = 'Driver may be corrupted'; 10 = 'Cannot start'; 12 = 'Not enough resources'
        14 = 'Restart needed'; 18 = 'Reinstall the driver'; 19 = 'Registry problem'; 21 = 'Being removed'
        22 = 'Disabled'; 28 = 'No driver installed'; 31 = 'Driver failed to load'; 32 = 'Driver service disabled'
        37 = 'Driver failed to start'; 39 = 'Driver missing or corrupted'; 43 = 'Device reported a problem'; 52 = 'Driver not signed'
    }
    $devices = @()
    try {
        $bad = @(Get-CimInstance -ClassName Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' -ErrorAction Stop |
                 Where-Object { $_.ConfigManagerErrorCode -ne 24 -and $_.ConfigManagerErrorCode -ne 45 })   # 24/45 = not plugged in
        foreach ($d in $bad) {
            $c = [int]$d.ConfigManagerErrorCode
            $devices += [ordered]@{
                'Device'  = Format-Value $d.Name
                'Code'    = "$c"
                'Problem' = if ($codes.ContainsKey($c)) { $codes[$c] } else { "Error $c" }
                'ID'      = "$($d.PNPDeviceID)"
                '_warn'   = ($c -ne 22)
            }
        }
    } catch { }

    $os = Get-CimSafe Win32_OperatingSystem | Select-Object -First 1
    $boot = if ($os.LastBootUpTime) { $os.LastBootUpTime } else { $script:BootTime }
    $daysUp = if ($boot) { [int][math]::Floor(((Get-Date) - $boot).TotalDays) } else { 0 }
    $badDevices = @($devices | Where-Object { $_['_warn'] }).Count

    @{
        Info = [ordered]@{
            'Last Boot'              = if ($boot) { $boot.ToString('yyyy-MM-dd HH:mm') } else { 'n/a' }
            'Days Since Restart'     = "$daysUp"
            'Blue Screens (30 days)' = "$blue"
            'Unexpected Shutdowns'   = "$unexpected (last 30 days)"
            'App Crashes (30 days)'  = "$apps"
            'Problem Devices'        = if ($devices.Count) { '{0} ({1} disabled)' -f $badDevices, ($devices.Count - $badDevices) } else { 'None' }
        }
        Events        = $rows
        Devices       = $devices
        DaysSinceBoot = $daysUp
        BlueScreens   = $blue
        Unexpected    = $unexpected
        AppCrashes    = $apps
        BadDevices    = $badDevices
    }
}

# Every problem found on the PC, in one list (Health tab banner and report summary)
#region ---------- Battery ----------
function Format-Wh($mWh) { if ($null -eq $mWh -or $mWh -le 0) { return 'n/a' } ; return Format-Inv '{0:0.0} Wh' ($mWh / 1000) }
function Format-Hours([double]$Hours) {
    if ($Hours -le 0 -or $Hours -gt 48) { return 'n/a' }
    $m = [int][math]::Round($Hours * 60)
    return '{0} h {1:00} min' -f [math]::Floor($m / 60), ($m % 60)
}

# Static battery facts: design / full-charge capacity, health, cycles
function Get-BatteryData {
    $wb = @(Get-CimSafe 'Win32_Battery')
    if ($wb.Count -eq 0) { return @{ Present = $false; Info = [ordered]@{ 'Battery' = 'No battery (desktop PC or battery not detected)' } } }
    $pb = @(Get-CimSafe 'Win32_PortableBattery')
    $wmi = { param($c) try { @(Get-CimInstance -Namespace root\wmi -ClassName $c -ErrorAction Stop) } catch { @() } }
    $full   = (@(& $wmi 'BatteryFullChargedCapacity') | Measure-Object FullChargedCapacity -Sum).Sum
    $cycles = @(& $wmi 'BatteryCycleCount' | ForEach-Object { $_.CycleCount }) | Where-Object { $_ -gt 0 }
    $design = ($pb | Measure-Object DesignCapacity -Sum).Sum
    $chemNames = @{ 1 = 'Other'; 3 = 'Lead acid'; 4 = 'Nickel cadmium'; 5 = 'Nickel metal hydride'; 6 = 'Lithium-ion'; 7 = 'Zinc air'; 8 = 'Lithium polymer' }
    $chem = $chemNames[[int]$wb[0].Chemistry]
    $maker = ($pb | Select-Object -First 1).Manufacturer

    # Fill gaps from powercfg's battery report (no admin needed, under a second)
    if (-not $design -or -not $full -or -not $chem -or -not $cycles) {
        $xml = Join-Path ([IO.Path]::GetTempPath()) ("windoct-bat-{0}.xml" -f $PID)
        try {
            & "$env:SystemRoot\System32\powercfg.exe" /batteryreport /xml /output $xml 2>$null | Out-Null
            if (Test-Path $xml) {
                $b = @(([xml](Get-Content $xml -Raw)).BatteryReport.Batteries.Battery)
                if (-not $design) { $design = ($b | ForEach-Object { [double]$_.DesignCapacity } | Measure-Object -Sum).Sum }
                if (-not $full)   { $full   = ($b | ForEach-Object { [double]$_.FullChargeCapacity } | Measure-Object -Sum).Sum }
                if (-not $cycles) { $cycles = @($b | ForEach-Object { [int]$_.CycleCount } | Where-Object { $_ -gt 0 }) }
                if (-not $chem -and $b[0].Chemistry) {
                    $chem = switch ($b[0].Chemistry) { 'LiP' { 'Lithium polymer' } 'LION' { 'Lithium-ion' } 'Li-I' { 'Lithium-ion' } default { $b[0].Chemistry } }
                }
                if (-not $maker) { $maker = $b[0].Manufacturer }
            }
        } catch { } finally { Remove-Item $xml -ErrorAction SilentlyContinue }
    }

    $health = if ($design -gt 0 -and $full -gt 0) { [math]::Round(100 * $full / $design) } else { $null }
    $plan = 'n/a'
    try { if ((& "$env:SystemRoot\System32\powercfg.exe" /getactivescheme) -match '\((.+)\)\s*$') { $plan = $Matches[1] } } catch { }

    $info = [ordered]@{
        'Name'                 = Format-Value $wb[0].Name
        'Manufacturer'         = Format-Value $maker
        'Chemistry'            = if ($chem) { $chem } else { 'n/a' }
        'Batteries'            = $wb.Count
        'Design Capacity'      = Format-Wh $design
        'Full Charge Capacity' = Format-Wh $full
        'Health'               = if ($null -ne $health) { "$health % of original capacity" } else { 'n/a' }
        'Wear'                 = if ($null -ne $health) { '{0} % ({1} lost)' -f [math]::Max(0, 100 - $health), (Format-Wh ($design - $full)) } else { 'n/a' }
        'Cycle Count'          = if ($cycles) { ($cycles -join ' + ') } else { 'n/a' }
        'Power Plan'           = $plan
    }
    return @{ Present = $true; Info = $info; HealthPct = $health; FullCapacity = $full }
}

# Live battery values (refreshed every few seconds on the Battery tab)
function Get-BatteryLive([double]$FullCapacity) {
    Add-Type -AssemblyName System.Windows.Forms      # report mode runs before the UI loads it
    $ps = [System.Windows.Forms.SystemInformation]::PowerStatus
    $st = @(try { Get-CimInstance -Namespace root\wmi -ClassName BatteryStatus -ErrorAction Stop } catch { })
    $remain = ($st | Measure-Object RemainingCapacity -Sum).Sum
    $chgW   = ($st | Measure-Object ChargeRate -Sum).Sum / 1000
    $disW   = ($st | Measure-Object DischargeRate -Sum).Sum / 1000
    $volt   = ($st | Select-Object -First 1).Voltage
    $charging = [bool]($st | Where-Object Charging)
    $online = $ps.PowerLineStatus -eq 'Online'
    $pct = [int][math]::Round($ps.BatteryLifePercent * 100)
    if ($remain -and $FullCapacity -gt 0) { $pct = [int][math]::Min(100, [math]::Round(100 * $remain / $FullCapacity)) }

    $status = if ($charging) { 'Charging' } elseif ($online -and $pct -ge 95) { 'Fully charged (plugged in)' } elseif ($online) { 'Plugged in, not charging' } else { 'On battery' }
    $time = 'n/a'
    if ($charging -and $chgW -gt 0 -and $FullCapacity -gt $remain) { $time = (Format-Hours (($FullCapacity - $remain) / 1000 / $chgW)) + ' until full' }
    elseif (-not $online -and $disW -gt 0 -and $remain) { $time = (Format-Hours ($remain / 1000 / $disW)) + ' left' }
    elseif (-not $online -and $ps.BatteryLifeRemaining -gt 0) { $time = (Format-Hours ($ps.BatteryLifeRemaining / 3600)) + ' left' }

    $rate = if ($charging -and $chgW -gt 0) { Format-Inv 'Charging at {0:0.0} W' $chgW } elseif ($disW -gt 0) { Format-Inv 'Using {0:0.0} W' $disW } else { '0 W' }
    return [ordered]@{
        'Charge'       = "$pct %"
        'Status'       = $status
        'Power Source' = if ($online) { 'AC adapter' } else { 'Battery' }
        'Remaining'    = Format-Wh $remain
        'Power Rate'   = $rate
        'Voltage'      = if ($volt) { Format-Inv '{0:0.00} V' ($volt / 1000) } else { 'n/a' }
        'Time'         = $time
        '_pct'         = $pct
    }
}
#endregion

function Get-HealthWarnings($D) {
    $w = New-Object System.Collections.Generic.List[string]
    $u = $D.Updates
    if ($null -ne $u.DaysSince -and $u.DaysSince -gt 45) { $w.Add("No Windows update installed for $($u.DaysSince) days") }
    if ($u.LatestFailed) { $w.Add('The most recent Windows update failed') }
    if ($u.RebootNeeded) { $w.Add('Restart needed to finish installing updates') }
    $h = $D.Health
    if ($h.DaysSinceBoot -gt 14) { $w.Add("Not restarted for $($h.DaysSinceBoot) days") }
    if ($h.BlueScreens) { $w.Add("$($h.BlueScreens) blue screen crash(es) in the last 30 days") }
    if ($h.Unexpected) { $w.Add("$($h.Unexpected) unexpected shutdown(s) in the last 30 days") }
    if ($h.AppCrashes -ge 10) { $w.Add("$($h.AppCrashes) app crashes in the last 30 days") }
    if ($h.BadDevices) { $w.Add("$($h.BadDevices) device(s) with driver problems") }
    if ($D.Battery -and $D.Battery.Present -and $null -ne $D.Battery.HealthPct -and $D.Battery.HealthPct -lt 60) {
        $w.Add("Battery is worn: only $($D.Battery.HealthPct)% of its original capacity left")
    }
    foreach ($x in @($D.Storage.Warnings)) { if ($x) { $w.Add($x) } }
    foreach ($x in @($D.Security.Warnings)) { if ($x) { $w.Add($x) } }
    return $w
}
#endregion

function Get-AllData {
    $isAdmin = Test-IsAdmin
    $d = @{
        Cpu      = Get-CpuData
        Cache    = Get-CacheData
        Board    = Get-MainboardData
        Memory   = Get-MemoryData
        Modules  = @(Get-ModuleData)
        Gpus     = @(Get-GpuData)
        Os       = Get-OsData
        Licence  = Get-LicenceData
        Security = Get-SecurityData
        Users    = Get-UserData
        Storage  = Get-StorageData $isAdmin
        Network  = @{ Adapters = @(Get-NetworkAdapterData); Wifi = Get-WifiData }
        Updates  = Get-UpdateData
        Health   = Get-HealthData
        Battery  = Get-BatteryData
    }
    $d.Warnings = @(Get-HealthWarnings $d)
    return $d
}
#endregion

#region ---------- Live values ----------
function Initialize-LiveCounters {
    $script:PerfCounter = $null
    $script:LoadCounter = $null
    try { Add-Type -AssemblyName System.Diagnostics.PerformanceCounter -ErrorAction Stop } catch { }
    # "% Processor Performance" x base clock = actual average clock (what Task Manager shows)
    try {
        $script:PerfCounter = [System.Diagnostics.PerformanceCounter]::new('Processor Information', '% Processor Performance', '_Total', $true)
        [void]$script:PerfCounter.NextValue()
    } catch { $script:PerfCounter = $null }
    foreach ($spec in @(@('Processor Information', '% Processor Utility'), @('Processor', '% Processor Time'))) {
        try {
            $c = [System.Diagnostics.PerformanceCounter]::new($spec[0], $spec[1], '_Total', $true)
            [void]$c.NextValue()
            $script:LoadCounter = $c
            break
        } catch { }
    }
    # First samples for per-core and per-process CPU usage (deltas need two samples)
    Get-CoreLoads
    $null = @(Get-TopCpuProcesses)
}

# Per-core usage (%) since the previous call, stored in $script:LastCoreLoads
function Get-CoreLoads {
    $now = $null
    try { $now = [PcInfoNative]::GetProcessorTimes() } catch { }
    if (-not $now -or $now.Length -eq 0) { return }
    $prev = $script:PrevCoreTimes
    $script:PrevCoreTimes = $now
    if (-not $prev -or $prev.Length -ne $now.Length) { return }
    $n = [int]($now.Length / 3)
    $loads = New-Object 'double[]' $n
    for ($i = 0; $i -lt $n; $i++) {
        $idle  = [double]($now[$i * 3] - $prev[$i * 3])
        $total = [double](($now[$i * 3 + 1] - $prev[$i * 3 + 1]) + ($now[$i * 3 + 2] - $prev[$i * 3 + 2]))
        $loads[$i] = if ($total -gt 0) { [math]::Max(0, [math]::Min(100, 100.0 * (1 - $idle / $total))) } else { 0 }
    }
    $script:LastCoreLoads = $loads
}

# Logical processor -> 'P' / 'E' / 'LP' on hybrid CPUs (empty map on others)
function Get-CoreTypeMap {
    $map = @{}
    try {
        $sets = @([PcInfoNative]::GetCpuSets() | Where-Object { $_.ProcessorGroup -eq 0 })
        $classes = @($sets | ForEach-Object { $_.EfficiencyClass } | Sort-Object -Unique)
        if ($classes.Count -gt 1) {
            foreach ($s in $sets) {
                $map[[int]$s.LogicalIndex] = if ($s.EfficiencyClass -eq $classes[-1]) { 'P' }
                                             elseif ($classes.Count -gt 2 -and $s.EfficiencyClass -eq $classes[0]) { 'LP' }
                                             else { 'E' }
            }
        }
    } catch { }
    return $map
}

# Processes using the most CPU since the previous call, grouped by name.
# CPU % is a share of the whole CPU (all cores), like Task Manager.
function Get-TopCpuProcesses([int]$Count = 8) {
    $now = Get-Date
    $cur = @{}
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 0 })
    foreach ($p in $procs) {
        $t = $null
        try { $t = $p.TotalProcessorTime } catch { }      # protected processes can't be read
        if ($null -ne $t) { $cur[$p.Id] = $t.TotalMilliseconds }
    }
    $prev = $script:PrevProcCpu
    $prevTime = $script:PrevProcTime
    $script:PrevProcCpu = $cur
    $script:PrevProcTime = $now
    if (-not $prev) { return }
    $budgetMs = ($now - $prevTime).TotalMilliseconds * [Environment]::ProcessorCount
    if ($budgetMs -le 0) { return }

    $agg = @{}
    foreach ($p in $procs) {
        if (-not $cur.ContainsKey($p.Id) -or -not $prev.ContainsKey($p.Id)) { continue }
        $delta = $cur[$p.Id] - $prev[$p.Id]
        if ($delta -lt 0) { continue }
        $name = $p.ProcessName
        if (-not $agg.ContainsKey($name)) { $agg[$name] = [double[]]@(0, 0, 0) }
        $a = $agg[$name]
        $a[0] += $delta
        $a[1] += 1
        $a[2] += [double]$p.WorkingSet64
    }
    $agg.GetEnumerator() | Sort-Object { $_.Value[0] } -Descending | Select-Object -First $Count | ForEach-Object {
        [ordered]@{
            'Process' = $_.Key
            'Count'   = '{0}' -f $_.Value[1]
            'CPU %'   = Format-Inv '{0:0.0}' ([math]::Min(100, 100.0 * $_.Value[0] / $budgetMs))
            'Memory'  = Format-Bytes $_.Value[2]
        }
    }
}

function Get-LiveStats {
    $mhz = $script:FallbackMHz
    if ($script:PerfCounter -and $script:BaseMHz) {
        try {
            $pct = $script:PerfCounter.NextValue()
            if ($pct -gt 0) { $mhz = $script:BaseMHz * $pct / 100 }
        } catch { }
    }
    $load = $null
    if ($script:LoadCounter) {
        try { $load = [math]::Min(100, [math]::Max(0, $script:LoadCounter.NextValue())) } catch { }
    }
    Get-CoreLoads
    # No performance counter (e.g. damaged counters)? Use the average of the cores.
    if ($null -eq $load -and $script:LastCoreLoads) { $load = ($script:LastCoreLoads | Measure-Object -Average).Average }
    $script:LastCpuLoad = if ($null -ne $load) { [double]$load } else { 0 }
    $script:LastCpuMHz  = [double]$mhz
    $mem  = [PcInfoNative]::GetMemoryStatus()
    $perf = $null
    try { $perf = [PcInfoNative]::GetPerformance() } catch { }
    $up   = (Get-Date) - $script:BootTime

    # Raw numbers for the usage bar and graph
    $script:LastMemLoad  = [int]$mem.MemoryLoad
    $script:LastMemUsed  = [double]($mem.TotalPhys - $mem.AvailPhys)
    $script:LastMemTotal = [double]$mem.TotalPhys

    [ordered]@{
        'Core Speed'  = if ($mhz) { Format-Inv '{0:0.00} MHz' $mhz } else { 'n/a' }
        'Multiplier'  = if ($mhz -and $script:BusMHz) { Format-Inv 'x {0:0.0}' ($mhz / $script:BusMHz) } else { 'n/a' }
        'CPU Load'    = if ($null -ne $load) { Format-Inv '{0:0} %' $load } else { 'n/a' }
        'In Use'      = Format-Bytes $script:LastMemUsed
        'Available'   = Format-Bytes ([double]$mem.AvailPhys)
        'Memory Load' = '{0} %' -f $mem.MemoryLoad
        'Committed'   = if ($perf) { Format-Pair $perf.CommitTotal $perf.CommitLimit } else { 'n/a' }
        'Paged Pool'  = if ($perf) { Format-Bytes $perf.KernelPaged } else { 'n/a' }
        'Non-paged'   = if ($perf) { Format-Bytes $perf.KernelNonpaged } else { 'n/a' }
        'Processes'   = if ($perf) { "$($perf.ProcessCount)" } else { 'n/a' }
        'Threads'     = if ($perf) { "$($perf.ThreadCount)" } else { 'n/a' }
        'Handles'     = if ($perf) { "$($perf.HandleCount)" } else { 'n/a' }
        'Uptime'      = '{0}d {1:00}h {2:00}m {3:00}s' -f $up.Days, $up.Hours, $up.Minutes, $up.Seconds
    }
}

# "12.1 / 22.3 GB" style pair (used / limit)
function Format-Pair([double]$Used, [double]$Limit) {
    if ($Limit -ge 1GB) { return Format-Inv '{0:0.0} / {1:0.0} GB' @(($Used / 1GB), ($Limit / 1GB)) }
    return '{0} / {1}' -f (Format-Bytes $Used), (Format-Bytes $Limit)
}

# Slower values, refreshed every few seconds: Task Manager's "Cached" and the page file
function Get-SlowMemoryStats {
    $r = [ordered]@{ 'Cached' = 'n/a'; 'Page File' = 'n/a' }
    try {
        $m = Get-CimInstance -ClassName Win32_PerfRawData_PerfOS_Memory -ErrorAction Stop | Select-Object -First 1
        $cached = [double]$m.StandbyCacheCoreBytes + [double]$m.StandbyCacheNormalPriorityBytes +
                  [double]$m.StandbyCacheReserveBytes + [double]$m.ModifiedPageListBytes
        if ($cached) { $r['Cached'] = Format-Bytes $cached }
    } catch { }
    $pf = @(Get-CimSafe Win32_PageFileUsage)
    if ($pf.Count) {
        $used  = [double](($pf | Measure-Object -Property CurrentUsage -Sum).Sum) * 1MB
        $alloc = [double](($pf | Measure-Object -Property AllocatedBaseSize -Sum).Sum) * 1MB
        $r['Page File'] = Format-Pair $used $alloc
    } else { $r['Page File'] = 'None' }
    return $r
}

# Processes using the most RAM, grouped by name (like Task Manager's app groups)
function Get-TopProcesses([int]$Count = 8) {
    $agg = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $name = $p.ProcessName
        if (-not $agg.ContainsKey($name)) { $agg[$name] = [double[]]@(0, 0, 0) }
        $a = $agg[$name]
        $a[0] += [double]$p.WorkingSet64
        $a[1] += [double]$p.PrivateMemorySize64
        $a[2] += 1
    }
    $sorted = $agg.GetEnumerator() | Sort-Object { $_.Value[0] } -Descending
    if ($Count -gt 0) { $sorted = $sorted | Select-Object -First $Count }     # 0 = all
    $sorted | ForEach-Object {
        [ordered]@{
            'Process'     = $_.Key
            'Count'       = '{0}' -f $_.Value[2]
            'Working Set' = Format-Bytes $_.Value[0]
            'Private'     = Format-Bytes $_.Value[1]
        }
    }
}
#endregion

#region ---------- Text report ----------
function Get-ReportText {
    $d    = $script:Data
    $live = Get-LiveStats
    $sb   = New-Object System.Text.StringBuilder
    $write = {
        param([string]$Title, $Dict)
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("[$Title]")
        foreach ($key in $Dict.Keys) {
            if ("$key".StartsWith('_')) { continue }
            [void]$sb.AppendLine(('  {0,-18} {1}' -f ($key + ':'), $Dict[$key]))
        }
    }

    [void]$sb.AppendLine(('{0} {1} - report for {2} - {3}' -f $script:ToolName, $script:ToolVersion, $env:COMPUTERNAME, (Get-Date -Format 'yyyy-MM-dd HH:mm')))
    [void]$sb.AppendLine("$script:ToolTagline - $script:ToolCredit")
    $problems = [ordered]@{}
    $i = 0
    foreach ($wn in @($d.Warnings)) { $i++; $problems["$i"] = $wn }
    if ($i -eq 0) { $problems['Status'] = 'No problems found' }
    & $write 'PROBLEMS SUMMARY' $problems

    $cpu = [ordered]@{}
    foreach ($key in $d.Cpu.Keys) { if ($key -notin 'Vendor', 'Brand') { $cpu[$key] = $d.Cpu[$key] } }
    foreach ($key in 'Core Speed', 'Multiplier', 'CPU Load') { $cpu[$key] = $live[$key] }
    & $write 'Processor' $cpu
    $usage = [ordered]@{}
    foreach ($key in 'CPU Load', 'Core Speed', 'Processes', 'Threads', 'Handles') { $usage[$key] = $live[$key] }
    if ($script:LastCoreLoads) {
        $types = Get-CoreTypeMap
        $parts = for ($i = 0; $i -lt $script:LastCoreLoads.Length; $i++) { Format-Inv '{0}{1} {2:0}%' @($i, $types[$i], $script:LastCoreLoads[$i]) }
        $usage['Per Core'] = $parts -join ', '
    }
    & $write 'CPU Usage' $usage
    $top = [ordered]@{}
    foreach ($p in @(Get-TopCpuProcesses 10)) {
        $top['{0} ({1})' -f $p['Process'], $p['Count']] = '{0} % CPU, {1} memory' -f $p['CPU %'], $p['Memory']
    }
    & $write 'Top CPU Users' $top
    & $write 'Cache' $d.Cache.Detail
    & $write 'Motherboard' $d.Board.Board
    & $write 'System' $d.Board.System
    & $write 'BIOS / Firmware' $d.Board.Bios
    & $write 'Memory' $d.Memory.General
    & $write 'Memory Speed' $d.Memory.Speed
    $slow = Get-SlowMemoryStats
    $usage = [ordered]@{ 'Total Visible' = $d.Memory.Usage['Total Visible'] }
    foreach ($key in 'In Use', 'Available', 'Memory Load', 'Committed') { $usage[$key] = $live[$key] }
    $usage['Cached'] = $slow['Cached']
    foreach ($key in 'Paged Pool', 'Non-paged') { $usage[$key] = $live[$key] }
    $usage['Page File'] = $slow['Page File']
    foreach ($key in 'Processes', 'Threads', 'Handles') { $usage[$key] = $live[$key] }
    & $write 'Memory Usage' $usage
    $top = [ordered]@{}
    foreach ($p in @(Get-TopProcesses 10)) {
        $top['{0} ({1})' -f $p['Process'], $p['Count']] = '{0} working set, {1} private' -f $p['Working Set'], $p['Private']
    }
    & $write 'Top Memory Users' $top
    $i = 0
    foreach ($m in $d.Modules) { $i++; & $write "Memory Module $i" $m }
    $i = 0
    foreach ($g in $d.Gpus) { $i++; & $write "Display Adapter $i" $g }
    $os = [ordered]@{}
    foreach ($key in $d.Os.Keys) { $os[$key] = $d.Os[$key] }
    $os['Uptime'] = $live['Uptime']
    & $write 'Operating System' $os
    & $write 'Windows Licence' $d.Licence
    $s = $d.Security
    & $write 'Security Summary' ([ordered]@{ 'Status' = $(if ($s.Warnings.Count) { 'ATTENTION - ' + ($s.Warnings -join '; ') } else { 'No problems found' }) })
    & $write 'Microsoft Defender' $s.Defender
    & $write 'Firewall & System' $s.System
    $i = 0
    foreach ($p in $s.Products) { $i++; & $write "Security Product $i" $p }
    foreach ($bl in $s.BitLocker) { & $write "BitLocker $($bl['Drive'])" $bl }
    $u = $d.Users
    & $write 'Current User' $u.Current
    $i = 0
    foreach ($x in $u.Sessions) { $i++; & $write "Signed-in Session $i" $x }
    foreach ($x in $u.LocalUsers) { & $write "Local User: $($x['User'])" $x }
    foreach ($x in $u.Groups) { if ($x['Count'] -ne '0') { & $write "Local Group: $($x['Group'])" $x } }

    foreach ($x in $d.Storage.Disks) { & $write "Disk $($x['Disk'])" $x }
    foreach ($x in $d.Storage.Volumes) { & $write "Drive $($x['Drive'])" $x }

    foreach ($x in $d.Network.Adapters) { if ($x['Status'] -eq 'Connected') { & $write "Network Adapter: $($x['Name'])" $x } }
    & $write 'Wi-Fi' $d.Network.Wifi
    if ($script:LastTestText) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('[Last Network Test]')
        foreach ($line in ($script:LastTestText -split "`r?`n")) { [void]$sb.AppendLine("  $line") }
    }

    & $write 'Windows Update' $d.Updates.Info
    $hist = [ordered]@{}
    $i = 0
    foreach ($x in @($d.Updates.History | Select-Object -First 10)) { $i++; $hist["$i"] = '{0}  {1,-10} {2}' -f $x['Date'], $x['Result'], $x['Title'] }
    if ($i) { & $write 'Recent Updates' $hist }
    & $write 'System Health' $d.Health.Info
    & $write 'Battery' $d.Battery.Info
    if ($d.Battery.Present) {
        $bl = Get-BatteryLive $d.Battery.FullCapacity
        $bl.Remove('_pct')
        & $write 'Battery Status' $bl
    }
    $ev = [ordered]@{}
    $i = 0
    foreach ($x in @($d.Health.Events | Select-Object -First 15)) { $i++; $ev["$i"] = '{0}  {1}: {2}' -f $x['Date'], $x['Type'], $x['Details'] }
    if ($i) { & $write 'Crashes and Shutdowns (30 days)' $ev }
    foreach ($x in $d.Health.Devices) { & $write "Problem Device: $($x['Device'])" $x }
    $sb.ToString()
}
#endregion

#region ---------- Report mode (no window) ----------
if ($Report -or $ReportPath) {
    Write-Host 'Collecting hardware information...' -ForegroundColor Cyan
    $script:Data = Get-AllData
    Initialize-LiveCounters
    Start-Sleep -Milliseconds 1000      # counters need one interval for a reading
    $text = Get-ReportText
    if ($ReportPath) {
        $text | Set-Content -LiteralPath $ReportPath -Encoding UTF8
        Write-Host "Report saved to $ReportPath" -ForegroundColor Green
    }
    if ($Report) { Write-Output $text }
    return
}
#endregion

#region ---------- Window ----------
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

Write-Host 'Collecting hardware information...' -ForegroundColor Cyan
$script:Data = Get-AllData
Initialize-LiveCounters

$script:ValueColor = [System.Drawing.Color]::FromArgb(0, 0, 140)
$script:Tips = New-Object System.Windows.Forms.ToolTip
$script:Tips.AutoPopDelay = 15000
$script:LiveBoxes = @{}

function New-Group($Parent, [string]$Text, [int]$X, [int]$Y, [int]$Width, [int]$Height) {
    $g = New-Object System.Windows.Forms.GroupBox
    $g.Text = $Text
    $g.Location = [System.Drawing.Point]::new($X, $Y)
    $g.Size = [System.Drawing.Size]::new($Width, $Height)
    $Parent.Controls.Add($g)
    return $g
}

function New-Field {
    param($Parent, [string]$Label, [int]$X, [int]$Y, [int]$LabelWidth, [int]$BoxWidth, $Value, [int]$Height = 0, [string]$Tip)
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $Label
    $lbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    $lbl.Location = [System.Drawing.Point]::new($X, $Y)
    $lbl.Size = [System.Drawing.Size]::new($LabelWidth, 23)

    $box = New-Object System.Windows.Forms.TextBox
    $box.ReadOnly = $true
    $box.TabStop = $false
    $box.BackColor = [System.Drawing.SystemColors]::Window
    $box.ForeColor = $script:ValueColor
    $box.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center
    if ($Height -gt 0) {
        $box.Multiline = $true
        $box.WordWrap = $true
        $box.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Left
    }
    $box.Location = [System.Drawing.Point]::new($X + $LabelWidth + 4, $Y)
    $box.Size = [System.Drawing.Size]::new($BoxWidth, [math]::Max($Height, 23))
    $box.Text = [string]$Value
    if ($Tip) { $script:Tips.SetToolTip($box, $Tip) }

    $Parent.Controls.Add($lbl)
    $Parent.Controls.Add($box)
    return $box
}

# A group box with one labelled row per key; returns key -> text box
function New-InfoGroup($Parent, [string]$Title, [int]$X, [int]$Y, [int]$Width, [string[]]$Keys, [int]$LabelWidth = 110) {
    $rowHeight = 26
    $grp = New-Group $Parent $Title $X $Y $Width (24 + $Keys.Count * $rowHeight)
    $boxes = [ordered]@{}
    $i = 0
    foreach ($key in $Keys) {
        $boxes[$key] = New-Field -Parent $grp -Label $key -X 6 -Y (20 + $i * $rowHeight) -LabelWidth $LabelWidth -BoxWidth ($Width - $LabelWidth - 22) -Value ''
        $i++
    }
    return $boxes
}

# A group box holding a ListView table; returns the Y position below it
function New-ListGroup($Parent, [string]$Title, [int]$X, [int]$Y, [int]$Width, [string[]]$Columns, [int[]]$ColumnWidths, $Rows, [string]$EmptyText = 'None') {
    $list = @($Rows | Where-Object { $_ })
    $listHeight = 28 + [math]::Max($list.Count, 1) * 19
    $grp = New-Group $Parent $Title $X $Y $Width ($listHeight + 30)
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = [System.Windows.Forms.View]::Details
    $lv.FullRowSelect = $true
    $lv.ShowItemToolTips = $true
    $lv.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::Nonclickable
    $lv.ForeColor = $script:ValueColor
    $lv.Location = [System.Drawing.Point]::new(6, 20)
    $lv.Size = [System.Drawing.Size]::new($Width - 12, $listHeight)
    for ($i = 0; $i -lt $Columns.Count; $i++) { [void]$lv.Columns.Add($Columns[$i], $ColumnWidths[$i]) }
    if ($list.Count -eq 0) { [void]$lv.Items.Add($EmptyText) }
    foreach ($r in $list) {
        $keys = @($r.Keys | Where-Object { -not "$_".StartsWith('_') })     # keys starting with _ are internal
        $item = [System.Windows.Forms.ListViewItem]::new([string[]]@($keys | ForEach-Object { "$($r[$_])" }))
        $item.ToolTipText = (@($keys | ForEach-Object { '{0}: {1}' -f $_, $r[$_] }) -join "`r`n")
        if ($r.Contains('_warn') -and $r['_warn']) { $item.ForeColor = [System.Drawing.Color]::FromArgb(190, 30, 30) }
        [void]$lv.Items.Add($item)
    }
    $grp.Controls.Add($lv)
    return ($Y + $grp.Height + 6)
}

function Set-InfoValues($Boxes, $Values) {
    foreach ($key in @($Boxes.Keys)) {
        $Boxes[$key].Text = if ($Values -and $Values.Contains($key)) { [string]$Values[$key] } else { '' }
    }
}

function Register-Live([string]$Key, $Box) {
    if (-not $script:LiveBoxes.ContainsKey($Key)) { $script:LiveBoxes[$Key] = New-Object System.Collections.ArrayList }
    [void]$script:LiveBoxes[$Key].Add($Box)
}

$script:TickCount  = 0
$script:MemHistory = New-Object 'System.Collections.Generic.List[double]'

function Update-Live {
    try {
        $script:TickCount++
        $slowTick = ($script:TickCount % 3) -eq 1      # every 3 seconds
        $s = Get-LiveStats
        if ($slowTick) { $slow = Get-SlowMemoryStats; foreach ($key in $slow.Keys) { $s[$key] = $slow[$key] } }
        foreach ($key in $s.Keys) {
            if ($script:LiveBoxes.ContainsKey($key)) {
                foreach ($box in $script:LiveBoxes[$key]) { $box.Text = $s[$key] }
            }
        }
        Update-MemoryVisuals $slowTick
        Update-CpuVisuals $slowTick
        Update-NetVisuals
    } catch { }
}

$script:CpuHistory = New-Object 'System.Collections.Generic.List[double]'

function Update-CpuVisuals([bool]$RefreshProcesses) {
    if (-not $script:CpuBar) { return }
    $load = [int][math]::Round([math]::Min(100, [math]::Max(0, $script:LastCpuLoad)))
    $script:CpuBar.Value = $load
    $script:CpuBarLabel.Text = Format-Inv '{0} % utilization  -  {1:0.00} GHz' @($load, ($script:LastCpuMHz / 1000))
    $script:CpuHistory.Add([double]$load)
    while ($script:CpuHistory.Count -gt 60) { $script:CpuHistory.RemoveAt(0) }
    $script:CpuGraph.Invalidate()
    $script:CoreBars.Invalidate()

    if ($RefreshProcesses) { Update-CpuProcessList }
}

# The process list only refreshes while the CPU tab is open
function Update-CpuProcessList {
    if ($script:Tabs.SelectedTab -eq $script:CpuPage) {
        $rows = @(Get-TopCpuProcesses 8)
        if ($rows.Count) {
            $script:CpuProcList.BeginUpdate()
            $script:CpuProcList.Items.Clear()
            foreach ($r in $rows) { [void]$script:CpuProcList.Items.Add([System.Windows.Forms.ListViewItem]::new([string[]]@($r.Values))) }
            $script:CpuProcList.EndUpdate()
        }
    }
}

# One small bar per logical processor; P-cores blue, E-cores green
function Show-CoreBars($Control, $Gfx) {
    $w = $Control.ClientSize.Width
    $h = $Control.ClientSize.Height
    $loads = $script:LastCoreLoads
    $font = [System.Drawing.Font]::new('Segoe UI', [single]7)
    $sf = New-Object System.Drawing.StringFormat
    $sf.Alignment = [System.Drawing.StringAlignment]::Center
    $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
    $textBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(70, 70, 70))
    try {
        if (-not $loads -or $loads.Length -eq 0) {
            $Gfx.DrawString('Collecting...', $font, $textBrush, [System.Drawing.RectangleF]::new(0, 0, $w, $h), $sf)
            return
        }
        $n = $loads.Length
        $colW = $w / $n
        $labelH = 13
        $barH = $h - $labelH - 3
        $back = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(238, 238, 238))
        $pBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(17, 125, 187))
        $eBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(0, 150, 110))
        $white = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::White)
        for ($i = 0; $i -lt $n; $i++) {
            $x = [single]($i * $colW + 1)
            $bw = [single]([math]::Max(2, $colW - 2))
            $type = $script:CoreTypes[$i]
            $fill = if ($type -eq 'E' -or $type -eq 'LP') { $eBrush } else { $pBrush }
            $Gfx.FillRectangle($back, $x, [single]2, $bw, [single]$barH)
            $fh = [single]($barH * $loads[$i] / 100)
            if ($fh -gt 0) { $Gfx.FillRectangle($fill, $x, [single](2 + $barH - $fh), $bw, $fh) }
            if ($colW -ge 22) {
                $pctBrush = if ($loads[$i] -ge 80) { $white } else { $textBrush }
                $Gfx.DrawString(('{0:0}' -f $loads[$i]), $font, $pctBrush, [System.Drawing.RectangleF]::new($x, [single]($barH - 12), $bw, [single]14), $sf)
            }
            $Gfx.DrawString("$i$type", $font, $textBrush, [System.Drawing.RectangleF]::new($x, [single]($h - $labelH), $bw, [single]$labelH), $sf)
        }
        foreach ($b in $back, $pBrush, $eBrush, $white) { $b.Dispose() }
    }
    finally {
        $font.Dispose(); $sf.Dispose(); $textBrush.Dispose()
    }
}

function Update-MemoryVisuals([bool]$RefreshProcesses) {
    if (-not $script:MemBar) { return }
    $load = [math]::Min(100, [math]::Max(0, $script:LastMemLoad))
    $script:MemBar.Value = $load
    $script:MemBarLabel.Text = '{0} of {1} in use  ({2} %)' -f (Format-Bytes $script:LastMemUsed), (Format-Bytes $script:LastMemTotal), $load
    $script:MemHistory.Add([double]$load)
    while ($script:MemHistory.Count -gt 60) { $script:MemHistory.RemoveAt(0) }
    $script:MemGraph.Invalidate()

    if ($RefreshProcesses) { Update-MemProcessList }
}

# The process list only refreshes while the Memory tab is open
function Update-MemProcessList {
    if ($script:Tabs.SelectedTab -eq $script:MemPage) {
        $rows = @(Get-TopProcesses 0)
        $lv = $script:ProcList
        # Keep the scroll position and selected app across the 3-second refresh
        $top = if ($lv.Items.Count -and $lv.TopItem) { $lv.TopItem.Index } else { 0 }
        $sel = if ($lv.SelectedItems.Count) { $lv.SelectedItems[0].Text } else { $null }
        $lv.BeginUpdate()
        $lv.Items.Clear()
        foreach ($r in $rows) {
            $item = [System.Windows.Forms.ListViewItem]::new([string[]]@($r.Values))
            if ($sel -and $r['Process'] -eq $sel) { $item.Selected = $true }
            [void]$lv.Items.Add($item)
        }
        $lv.EndUpdate()
        if ($top -gt 0 -and $top -lt $lv.Items.Count) { try { $lv.TopItem = $lv.Items[$top] } catch { } }
        $script:ProcGroup.Text = "Apps by Memory Use - all $($rows.Count) (grouped by process name)"
    }
}

# Area graph of memory load (%) over the last 60 seconds
# ---------- Background tasks (network tests, update check) so the window never freezes ----------
$script:AsyncTasks = New-Object System.Collections.ArrayList
$script:AsyncTimer = New-Object System.Windows.Forms.Timer
$script:AsyncTimer.Interval = 250
$script:AsyncTimer.Add_Tick({ Update-AsyncTasks })

function Start-AsyncTask([string]$Script, [object[]]$Arguments, [scriptblock]$OnDone) {
    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = [System.Threading.ApartmentState]::STA
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript($Script)
    foreach ($a in $Arguments) { [void]$ps.AddArgument($a) }
    $handle = $ps.BeginInvoke()
    [void]$script:AsyncTasks.Add(@{ PS = $ps; RS = $rs; Handle = $handle; OnDone = $OnDone })
    $script:AsyncTimer.Start()
}

function Update-AsyncTasks {
    foreach ($t in @($script:AsyncTasks)) {
        if (-not $t.Handle.IsCompleted) { continue }
        $out = ''
        $err = ''
        try { $out = (@($t.PS.EndInvoke($t.Handle)) | Out-String).TrimEnd() } catch { $err = $_.Exception.Message }
        if ($t.PS.Streams.Error.Count) { $err = ($err + "`r`n" + ((@($t.PS.Streams.Error) | ForEach-Object { $_.ToString() }) -join "`r`n")).Trim() }
        $t.PS.Dispose()
        $t.RS.Dispose()
        $script:AsyncTasks.Remove($t)
        try { & $t.OnDone $out $err } catch { }
    }
    if ($script:AsyncTasks.Count -eq 0) { $script:AsyncTimer.Stop() }
}

# ---------- Installed apps (collected in the background, returned as JSON) ----------
$script:AppListScript = @'
$apps = New-Object System.Collections.Generic.List[object]
$seen = @{}
$roots = @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall';             Scope = 'All users' },
    @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'All users (32-bit)' },
    @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall';             Scope = 'Current user' }
)
foreach ($root in $roots) {
    foreach ($key in @(Get-ChildItem $root.Path -ErrorAction SilentlyContinue)) {
        try { $p = Get-ItemProperty $key.PSPath -ErrorAction Stop } catch { continue }
        $name = [string]$p.DisplayName
        if (-not $name.Trim()) { continue }
        if ($p.SystemComponent -eq 1 -or $p.ParentKeyName -or $p.ReleaseType -match 'Update|Hotfix') { continue }
        $uninst = if ($p.UninstallString) { [string]$p.UninstallString } else { [string]$p.QuietUninstallString }
        if (-not $uninst) { continue }
        $id = "$name|$($p.DisplayVersion)"
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        $date = ''
        if ("$($p.InstallDate)" -match '^(\d{4})(\d{2})(\d{2})$') { $date = "$($Matches[1])-$($Matches[2])-$($Matches[3])" }
        $apps.Add([ordered]@{
            Name = $name.Trim(); Version = [string]$p.DisplayVersion; Publisher = [string]$p.Publisher
            SizeMB = if ($p.EstimatedSize) { [math]::Round([double]$p.EstimatedSize / 1024, 1) } else { 0 }
            Installed = $date; Type = 'Desktop'; Scope = $root.Scope; Uninstall = $uninst; Package = ''
        })
    }
}
try {
    foreach ($pkg in @(Get-AppxPackage -ErrorAction Stop)) {
        if ($pkg.IsFramework -or $pkg.IsResourcePackage -or $pkg.NonRemovable -or "$($pkg.SignatureKind)" -eq 'System') { continue }
        $name = $pkg.Name
        try {
            $dn = [string](Get-AppxPackageManifest $pkg -ErrorAction Stop).Package.Properties.DisplayName
            if ($dn -and $dn -notmatch '^ms-resource:') { $name = $dn }
        } catch { }
        $date = ''
        try { if ($pkg.InstallLocation) { $date = (Get-Item -LiteralPath $pkg.InstallLocation -ErrorAction Stop).CreationTime.ToString('yyyy-MM-dd') } } catch { }
        $pub = if ("$($pkg.Publisher)" -match 'CN=([^,]+)') { $Matches[1].Trim('"') } else { [string]$pkg.Publisher }
        $apps.Add([ordered]@{
            Name = $name; Version = [string]$pkg.Version; Publisher = $pub; SizeMB = 0
            Installed = $date; Type = 'Store'; Scope = 'Current user'; Uninstall = ''; Package = $pkg.PackageFullName
        })
    }
} catch { }
ConvertTo-Json -InputObject ([object[]]$apps.ToArray()) -Depth 3 -Compress
'@

$script:AppRemoveScript = @'
param($PackageFullName)
try { Remove-AppxPackage -Package $PackageFullName -ErrorAction Stop; 'OK' } catch { "ERROR: $($_.Exception.Message)" }
'@

# Split an UninstallString into program + arguments
function Split-CommandLine([string]$Command) {
    $Command = $Command.Trim()
    if ($Command -match '^"([^"]+)"\s*(.*)$') { return @($Matches[1], $Matches[2]) }
    if ($Command -match '^(.+?\.exe)\s*(.*)$') { return @($Matches[1], $Matches[2]) }
    return @($Command, '')
}

# ---------- Network test scripts (run in the background) ----------
$script:PingScript = @'
param($Target, $Count)
$ping = New-Object System.Net.NetworkInformation.Ping
$times = New-Object System.Collections.Generic.List[double]
"Pinging $Target ($Count times)..."
for ($i = 1; $i -le $Count; $i++) {
    try {
        $r = $ping.Send($Target, 1000)
        if ($r.Status.ToString() -eq 'Success') {
            $times.Add([double]$r.RoundtripTime)
            '  Reply from {0}: {1} ms' -f $r.Address, $r.RoundtripTime
        } else { "  $($r.Status)" }
    } catch { "  Error: $($_.Exception.GetBaseException().Message)" }
    Start-Sleep -Milliseconds 250
}
$recv = $times.Count
$loss = [math]::Round(100 * ($Count - $recv) / $Count)
''
if ($recv) {
    $jitter = 0.0
    for ($i = 1; $i -lt $recv; $i++) { $jitter += [math]::Abs($times[$i] - $times[$i - 1]) }
    if ($recv -gt 1) { $jitter = $jitter / ($recv - 1) }
    $m = $times | Measure-Object -Minimum -Maximum -Average
    'Result: {0}/{1} replies, {2}% loss, min/avg/max {3}/{4:0}/{5} ms, jitter {6:0.0} ms' -f $recv, $Count, $loss, $m.Minimum, $m.Average, $m.Maximum, $jitter
} else { 'Result: no replies (100% loss)' }
'@

$script:DiagnoseScript = @'
param($Gateway, $DnsServers, $HostName)
$ping = New-Object System.Net.NetworkInformation.Ping
function Test-Target([string]$Target) {
    $t = New-Object System.Collections.Generic.List[double]
    for ($i = 0; $i -lt 5; $i++) {
        try { $r = $ping.Send($Target, 1000); if ($r.Status.ToString() -eq 'Success') { $t.Add([double]$r.RoundtripTime) } } catch { }
        Start-Sleep -Milliseconds 150
    }
    $avg = if ($t.Count) { ($t | Measure-Object -Average).Average } else { $null }
    [pscustomobject]@{ Target = $Target; Received = $t.Count; Loss = [math]::Round(100 * (5 - $t.Count) / 5); Avg = $avg }
}
function Format-Line([string]$Label, $R) {
    if ($R.Received) { '{0,-22} {1,-15} OK    {2}% loss, avg {3:0} ms' -f $Label, $R.Target, $R.Loss, $R.Avg }
    else { '{0,-22} {1,-15} FAIL  no replies' -f $Label, $R.Target }
}
'Quick connection check'
''
$gw = $null
if ($Gateway) { $gw = Test-Target $Gateway; Format-Line 'Router / gateway' $gw }
else { '{0,-22} {1,-15} FAIL  this adapter has no default gateway' -f 'Router / gateway', '-' }
$dnsServer = @($DnsServers | Where-Object { $_ -and $_ -ne $Gateway }) | Select-Object -First 1
if ($dnsServer) { Format-Line 'DNS server' (Test-Target $dnsServer) }
$g = Test-Target '8.8.8.8'; Format-Line 'Internet (Google)' $g
$c = Test-Target '1.1.1.1'; Format-Line 'Internet (Cloudflare)' $c
$dnsOk = $false
$sw = [System.Diagnostics.Stopwatch]::StartNew()
try {
    $addr = @([System.Net.Dns]::GetHostAddresses($HostName))
    $dnsOk = $addr.Count -gt 0
    '{0,-22} {1,-15} OK    {2} ms -> {3}' -f 'DNS lookup', $HostName, $sw.ElapsedMilliseconds, ((@($addr | Select-Object -First 2 | ForEach-Object { $_.ToString() })) -join ', ')
} catch { '{0,-22} {1,-15} FAIL  {2}' -f 'DNS lookup', $HostName, $_.Exception.GetBaseException().Message }
''
$internet = ($g.Received -gt 0) -or ($c.Received -gt 0)
if (-not $internet -and -not $Gateway) { 'RESULT: Not connected to any network. Check Wi-Fi or the LAN cable.' }
elseif (-not $internet -and $gw -and $gw.Received -eq 0) { 'RESULT: Cannot reach the router. Check the Wi-Fi connection or LAN cable, and that the router is switched on.' }
elseif (-not $internet) { 'RESULT: The router answers but the internet does not. The problem is on the internet (ISP / WAN) side.' }
elseif (-not $dnsOk) { 'RESULT: Internet works but DNS lookups fail. Check the DNS server settings.' }
else {
    $best = @($g, $c) | Where-Object { $_.Received } | Sort-Object Avg | Select-Object -First 1
    $loss = [math]::Max($g.Loss, $c.Loss)
    if ($loss -gt 0 -or $best.Avg -gt 150) { 'RESULT: Connected, but with {0}% packet loss and {1:0} ms latency. The connection may be unstable.' -f $loss, $best.Avg }
    else { 'RESULT: OK - local network, internet and DNS are all working.' }
}
if ($gw -and $gw.Received -eq 0 -and $internet) { 'Note: the router did not answer ping, but the internet works (many routers block ping).' }
'@

$script:DnsScript = @'
param($HostName, $Servers)
"DNS lookup for $HostName"
''
$sw = [System.Diagnostics.Stopwatch]::StartNew()
try {
    $a = @([System.Net.Dns]::GetHostAddresses($HostName))
    '{0,-22} {1,5} ms  {2}' -f 'Windows resolver', $sw.ElapsedMilliseconds, ((@($a | ForEach-Object { $_.ToString() })) -join ', ')
} catch { '{0,-22} FAILED  {1}' -f 'Windows resolver', $_.Exception.GetBaseException().Message }
foreach ($s in @($Servers) + @('8.8.8.8', '1.1.1.1')) {
    if (-not $s) { continue }
    $sw.Restart()
    try {
        $r = @(Resolve-DnsName -Name $HostName -Server $s -Type A -DnsOnly -QuickTimeout -ErrorAction Stop)
        '{0,-22} {1,5} ms  {2}' -f $s, $sw.ElapsedMilliseconds, ((@($r | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })) -join ', ')
    } catch { '{0,-22} FAILED  {1}' -f $s, $_.Exception.Message }
}
'@

$script:TraceScript = @'
param($HostName)
& "$env:SystemRoot\System32\tracert.exe" -d -h 20 -w 800 $HostName 2>&1 | ForEach-Object { "$_" }
'@

$script:PublicIpScript = @'
param($Url)
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$r = Invoke-RestMethod -Uri $Url -TimeoutSec 10 -UseBasicParsing
'Public IP : {0}' -f $r.ip
'ISP       : {0}' -f $r.org
'Location  : {0}, {1}, {2}' -f $r.city, $r.region, $r.country
'(from {0})' -f $Url
'@

$script:FlushScript = @'
& "$env:SystemRoot\System32\ipconfig.exe" /flushdns 2>&1 | ForEach-Object { "$_" }
'@

$script:UpdateCheckScript = @'
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search('IsInstalled=0 and IsHidden=0 and Type=''Software''')
foreach ($u in $result.Updates) { 'TITLE=' + $u.Title }
'COUNT=' + $result.Updates.Count
'@

# Service that returns the public IP and ISP as JSON (ip, org, city, region, country)
$script:PublicIpUrl = 'https://ipinfo.io/json'

function Start-NetTest([string]$Title, [string]$Script, [object[]]$Arguments) {
    foreach ($b in $script:TestButtons) { $b.Enabled = $false }
    $script:TestTitle = '{0}  ({1})' -f $Title, (Get-Date -Format 'HH:mm:ss')
    $script:TestOutput.Text = "$($script:TestTitle)`r`n`r`nRunning, please wait..."
    Start-AsyncTask $Script $Arguments {
        param($out, $err)
        $text = $out
        if ($err) { $text = ($text + "`r`n" + $err).Trim() }
        if (-not $text) { $text = '(no output)' }
        $script:LastTestText = "$($script:TestTitle)`r`n$text"
        $script:TestOutput.Text = ($script:LastTestText -replace "(?<!`r)`n", "`r`n")
        foreach ($b in $script:TestButtons) { $b.Enabled = $true }
    }
}

function Get-SelectedAdapter {
    $i = $script:NicCombo.SelectedIndex
    if ($i -ge 0 -and $i -lt $script:Data.Network.Adapters.Count) { return $script:Data.Network.Adapters[$i] }
    return $null
}

# ---------- Live network traffic graph ----------
$script:NetDownHist = New-Object 'System.Collections.Generic.List[double]'
$script:NetUpHist   = New-Object 'System.Collections.Generic.List[double]'

function Update-NetVisuals {
    if (-not $script:NetGraph) { return }
    $rates = Get-NetThroughput
    $script:NetDownHist.Add([double]$rates[0])
    $script:NetUpHist.Add([double]$rates[1])
    while ($script:NetDownHist.Count -gt 60) { $script:NetDownHist.RemoveAt(0); $script:NetUpHist.RemoveAt(0) }
    $script:NetDownBox.Text = Format-Bits $rates[0]
    $script:NetUpBox.Text = Format-Bits $rates[1]
    $script:NetTotalBox.Text = '{0} / {1}' -f (Format-Bytes $script:NetTotalRx), (Format-Bytes $script:NetTotalTx)
    $script:NetGraph.Invalidate()
}

function Add-GraphSeries($Gfx, $Values, [int]$W, [int]$H, [double]$Max, $Color, [bool]$Fill) {
    $vals = @($Values)
    $n = $vals.Count
    if ($n -lt 2) { return }
    $step = $W / 59.0
    $line = New-Object 'System.Drawing.PointF[]' $n
    for ($i = 0; $i -lt $n; $i++) {
        $x = $W - ($n - 1 - $i) * $step
        $y = ($H - 1) - ($vals[$i] / $Max) * ($H - 14)
        $line[$i] = [System.Drawing.PointF]::new([single]$x, [single]$y)
    }
    if ($Fill) {
        $area = New-Object 'System.Drawing.PointF[]' ($n + 2)
        [Array]::Copy($line, $area, $n)
        $area[$n]     = [System.Drawing.PointF]::new([single]$W, [single]$H)
        $area[$n + 1] = [System.Drawing.PointF]::new($line[0].X, [single]$H)
        $brush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(40, $Color))
        $Gfx.FillPolygon($brush, $area)
        $brush.Dispose()
    }
    $pen = [System.Drawing.Pen]::new($Color, [single]1.5)
    $Gfx.DrawLines($pen, $line)
    $pen.Dispose()
}

function Show-NetGraph($Control, $Gfx) {
    $w = $Control.ClientSize.Width
    $h = $Control.ClientSize.Height
    $Gfx.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $grid = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(232, 232, 232), [single]1)
    foreach ($f in 0.25, 0.5, 0.75) { $gy = [single]($h * $f); $Gfx.DrawLine($grid, [single]0, $gy, [single]$w, $gy) }
    $grid.Dispose()
    $max = 100000.0
    foreach ($v in @($script:NetDownHist) + @($script:NetUpHist)) { if ($v -gt $max) { $max = $v } }
    $max = $max * 1.15
    $downColor = [System.Drawing.Color]::FromArgb(17, 125, 187)
    $upColor   = [System.Drawing.Color]::FromArgb(230, 120, 0)
    Add-GraphSeries $Gfx $script:NetDownHist $w $h $max $downColor $true
    Add-GraphSeries $Gfx $script:NetUpHist $w $h $max $upColor $false
    $font = [System.Drawing.Font]::new('Segoe UI', [single]7)
    $gray = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::Gray)
    $db = [System.Drawing.SolidBrush]::new($downColor)
    $ub = [System.Drawing.SolidBrush]::new($upColor)
    $Gfx.DrawString(('max ' + (Format-Bits $max)), $font, $gray, [single]3, [single]1)
    $Gfx.DrawString('Download', $font, $db, [single]($w - 96), [single]1)
    $Gfx.DrawString('Upload', $font, $ub, [single]($w - 42), [single]1)
    foreach ($o in $font, $gray, $db, $ub) { $o.Dispose() }
}

function Show-HistoryGraph($Control, $Gfx, $History, $Color) {
    $w = $Control.ClientSize.Width
    $h = $Control.ClientSize.Height
    $Gfx.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $grid = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(232, 232, 232), [single]1)
    foreach ($f in 0.25, 0.5, 0.75) {
        $gy = [single]($h * $f)
        $Gfx.DrawLine($grid, [single]0, $gy, [single]$w, $gy)
    }
    $grid.Dispose()

    $pts = @($History)
    $n = $pts.Count
    if ($n -lt 2) { return }
    $step = $w / 59.0
    $line = New-Object 'System.Drawing.PointF[]' $n
    for ($i = 0; $i -lt $n; $i++) {
        $x = $w - ($n - 1 - $i) * $step
        $y = ($h - 1) - ($pts[$i] / 100.0) * ($h - 2)
        $line[$i] = [System.Drawing.PointF]::new([single]$x, [single]$y)
    }
    $area = New-Object 'System.Drawing.PointF[]' ($n + 2)
    [Array]::Copy($line, $area, $n)
    $area[$n]     = [System.Drawing.PointF]::new([single]$w, [single]$h)
    $area[$n + 1] = [System.Drawing.PointF]::new($line[0].X, [single]$h)

    $color = $Color
    $brush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(45, $color))
    $pen   = [System.Drawing.Pen]::new($color, [single]1.5)
    $Gfx.FillPolygon($brush, $area)
    $Gfx.DrawLines($pen, $line)
    $brush.Dispose()
    $pen.Dispose()
}

$form = New-Object System.Windows.Forms.Form
$form.SuspendLayout()
$form.Text = "$script:ToolName $script:ToolVersion  -  $script:ToolTagline  -  $script:ToolCredit"
$form.Font = [System.Drawing.Font]::new('Segoe UI', [single]9)
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::Sizable   # drag the bottom edge to make it taller
$form.MaximizeBox = $true
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$form.ClientSize = [System.Drawing.Size]::new(456, 532)

$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Location = [System.Drawing.Point]::new(6, 6)
$tabs.Size = [System.Drawing.Size]::new(444, 488)
$tabs.Padding = [System.Drawing.Point]::new(3, 3)
$tabs.Multiline = $true    # 9 tabs: show them in two rows instead of hiding some behind arrows
$script:Tabs = $tabs
$form.Controls.Add($tabs)
$tabs.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'

function New-Tab([string]$Title) {
    $page = New-Object System.Windows.Forms.TabPage
    $page.Text = $Title
    $page.UseVisualStyleBackColor = $true
    $page.AutoScroll = $true      # every tab scrolls if the window is small
    $tabs.TabPages.Add($page)
    return $page
}

# ---- CPU tab ----
$c = $script:Data.Cpu
$k = $script:Data.Cache
$page = New-Tab 'CPU'
$page.AutoScroll = $true       # live usage is below the CPU-Z style details
$script:CpuPage = $page

$g = New-Group $page 'Processor' 6 4 404 256
$null = New-Field $g 'Name'          6  20 78 222 $c['Name']
$null = New-Field $g 'Code Name'     6  46 78 112 $c['Code Name']
$null = New-Field $g 'TDP'         202  46 52  54 $c['TDP'] -Tip 'Typical TDP for this model class (estimated from the model suffix).'
$null = New-Field $g 'Package'       6  72 78 222 $c['Package']
$null = New-Field $g 'Technology'    6  98 78 112 $c['Technology']
$null = New-Field $g 'Voltage'     202  98 52  54 $c['Voltage'] -Tip 'As reported by WMI (Win32_Processor.CurrentVoltage). Not a live core VID.'
$null = New-Field $g 'Specification' 6 128 78 304 $c['Specification']
$null = New-Field $g 'Family'        6 154 78  50 $c['Family']
$null = New-Field $g 'Model'       140 154 62  50 $c['Model']
$null = New-Field $g 'Stepping'    258 154 66  64 $c['Stepping']
$null = New-Field $g 'Ext. Family'   6 180 78  50 $c['Ext. Family']
$null = New-Field $g 'Ext. Model'  140 180 62  50 $c['Ext. Model']
$null = New-Field $g 'Microcode'   258 180 66  64 $c['Microcode'] -Tip 'Loaded microcode revision (from the registry).'
$instrTip = if ($script:IntrinsicsAvailable) { 'Detected with Windows + .NET hardware intrinsics.' } else { 'Run in PowerShell 7 to also detect AES, FMA3, AVX-VNNI and BMI.' }
$null = New-Field $g 'Instructions'  6 206 78 304 $c['Instructions'] -Height 42 -Tip $instrTip

# Vendor badge (plain text, top right)
$badge = New-Object System.Windows.Forms.Panel
$badge.Location = [System.Drawing.Point]::new(318, 20)
$badge.Size = [System.Drawing.Size]::new(78, 100)
$badge.BackColor = switch ($c['Vendor']) {
    'Intel' { [System.Drawing.Color]::FromArgb(0, 104, 181) }
    'AMD'   { [System.Drawing.Color]::FromArgb(35, 35, 35) }
    default { [System.Drawing.Color]::DimGray }
}
$b1 = New-Object System.Windows.Forms.Label
$b1.Text = $c['Vendor']
$b1.ForeColor = [System.Drawing.Color]::White
$b1.Font = [System.Drawing.Font]::new('Segoe UI', [single]13, [System.Drawing.FontStyle]::Bold)
$b1.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$b1.Location = [System.Drawing.Point]::new(0, 12)
$b1.Size = [System.Drawing.Size]::new(78, 36)
$b2 = New-Object System.Windows.Forms.Label
$b2.Text = $c['Brand']
$b2.ForeColor = [System.Drawing.Color]::White
$b2.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$b2.Location = [System.Drawing.Point]::new(0, 52)
$b2.Size = [System.Drawing.Size]::new(78, 36)
$badge.Controls.Add($b1)
$badge.Controls.Add($b2)
$g.Controls.Add($badge)
$script:BadgePanel = $badge

$g = New-Group $page 'Clocks (all-core average)' 6 264 196 154
Register-Live 'Core Speed' (New-Field $g 'Core Speed' 6 20 72 106 '')
Register-Live 'Multiplier' (New-Field $g 'Multiplier' 6 46 72 106 '')
$null = New-Field $g 'Bus Speed'  6  72 72 106 $c['Bus Speed']
$null = New-Field $g 'Base Speed' 6  98 72 106 $c['Base Speed']
Register-Live 'CPU Load' (New-Field $g 'CPU Load' 6 124 72 106 '')

$g = New-Group $page 'Cache' 206 264 204 154
$y = 20
foreach ($key in 'L1 Data', 'L1 Inst.', 'Level 2', 'Level 3') {
    $null = New-Field $g $key 6 $y 48 140 $k.Summary[$key] -Tip $k.Detail[$key]
    $y += 26
}

$null = New-Field $page 'Sockets'   6 424 50  40 $c['Sockets']
$null = New-Field $page 'Cores'   104 424 44 110 $c['Cores'] -Tip 'P = Performance cores, E = Efficient cores (hybrid CPUs).'
$null = New-Field $page 'Threads' 266 424 54  74 $c['Threads']

# ---- Live CPU usage (scroll down on the CPU tab) ----
$script:CoreTypes = Get-CoreTypeMap
$g = New-Group $page 'Live CPU Usage (last 60 seconds)' 6 456 404 338
$script:CpuBar = New-Object System.Windows.Forms.ProgressBar
$script:CpuBar.Location = [System.Drawing.Point]::new(10, 22)
$script:CpuBar.Size = [System.Drawing.Size]::new(384, 18)
$script:CpuBar.Minimum = 0
$script:CpuBar.Maximum = 100
$g.Controls.Add($script:CpuBar)
$script:CpuBarLabel = New-Object System.Windows.Forms.Label
$script:CpuBarLabel.Location = [System.Drawing.Point]::new(10, 42)
$script:CpuBarLabel.Size = [System.Drawing.Size]::new(384, 20)
$script:CpuBarLabel.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$script:CpuBarLabel.ForeColor = $script:ValueColor
$g.Controls.Add($script:CpuBarLabel)
$script:CpuGraph = New-Object System.Windows.Forms.PictureBox
$script:CpuGraph.Location = [System.Drawing.Point]::new(10, 64)
$script:CpuGraph.Size = [System.Drawing.Size]::new(384, 90)
$script:CpuGraph.BackColor = [System.Drawing.Color]::White
$script:CpuGraph.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$script:CpuGraph.Add_Paint({ param($ctl, $ev) try { Show-HistoryGraph $ctl $ev.Graphics $script:CpuHistory ([System.Drawing.Color]::FromArgb(17, 125, 187)) } catch { } })
$g.Controls.Add($script:CpuGraph)
$script:Tips.SetToolTip($script:CpuGraph, 'Total CPU utilization (%) over the last 60 seconds')
$script:CoreBars = New-Object System.Windows.Forms.PictureBox
$script:CoreBars.Location = [System.Drawing.Point]::new(10, 160)
$script:CoreBars.Size = [System.Drawing.Size]::new(384, 84)
$script:CoreBars.BackColor = [System.Drawing.Color]::White
$script:CoreBars.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$script:CoreBars.Add_Paint({ param($ctl, $ev) try { Show-CoreBars $ctl $ev.Graphics } catch { } })
$g.Controls.Add($script:CoreBars)
$coreTip = if ($script:CoreTypes.Count) { 'Usage per logical processor. Blue = P-core (performance), green = E-core (efficient).' } else { 'Usage per logical processor.' }
$script:Tips.SetToolTip($script:CoreBars, $coreTip)

# label, live key
$y = 252
foreach ($pair in @(@(@('Utilization', 'CPU Load'), @('Speed', 'Core Speed')), @(@('Processes', 'Processes'), @('Threads', 'Threads')), @(@('Handles', 'Handles'), @('Uptime', 'Uptime')))) {
    Register-Live $pair[0][1] (New-Field $g $pair[0][0] 6 $y 70 110 '')
    Register-Live $pair[1][1] (New-Field $g $pair[1][0] 200 $y 70 110 '')
    $y += 26
}

$g = New-Group $page 'Top CPU Users (grouped by process name)' 6 800 404 212
$script:CpuProcList = New-Object System.Windows.Forms.ListView
$script:CpuProcList.View = [System.Windows.Forms.View]::Details
$script:CpuProcList.FullRowSelect = $true
$script:CpuProcList.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::Nonclickable
$script:CpuProcList.ForeColor = $script:ValueColor
$script:CpuProcList.Location = [System.Drawing.Point]::new(6, 20)
$script:CpuProcList.Size = [System.Drawing.Size]::new(392, 182)
foreach ($col in @(@('Process', 170), @('Count', 50), @('CPU %', 70), @('Memory', 80))) { [void]$script:CpuProcList.Columns.Add($col[0], $col[1]) }
[void]$script:CpuProcList.Items.Add('Collecting...')
$g.Controls.Add($script:CpuProcList)
$script:Tips.SetToolTip($script:CpuProcList, 'CPU % = share of the whole processor (all cores), averaged over about 3 seconds.')
$spacer = New-Object System.Windows.Forms.Label     # bottom margin when scrolled
$spacer.Location = [System.Drawing.Point]::new(8, 1014)
$spacer.Size = [System.Drawing.Size]::new(10, 8)
$page.Controls.Add($spacer)
$tabs.Add_SelectedIndexChanged({ if ($script:Tabs.SelectedTab -eq $script:CpuPage) { Update-CpuProcessList } })

# ---- Mainboard tab ----
$page = New-Tab 'Mainboard'
$bd = $script:Data.Board
Set-InfoValues (New-InfoGroup $page 'Motherboard' 6 4 404 @('Manufacturer', 'Model', 'Version', 'Serial Number')) $bd.Board
Set-InfoValues (New-InfoGroup $page 'System' 6 136 404 @('Manufacturer', 'Model', 'SKU', 'UUID')) $bd.System
Set-InfoValues (New-InfoGroup $page 'BIOS / Firmware' 6 268 404 @('Brand', 'Version', 'Date', 'SMBIOS Version', 'Firmware Mode', 'Secure Boot')) $bd.Bios

# ---- Memory tab (scrolls) ----
$page = New-Tab 'Memory'
$page.AutoScroll = $true
$script:MemPage = $page
$script:Tabs = $tabs
$md = $script:Data.Memory
$gw = 386   # leaves room for the scroll bar

# Live usage first, so it is visible without scrolling
$g = New-Group $page 'Live Usage (last 60 seconds)' 6 4 $gw 286
$script:MemBar = New-Object System.Windows.Forms.ProgressBar
$script:MemBar.Location = [System.Drawing.Point]::new(10, 22)
$script:MemBar.Size = [System.Drawing.Size]::new($gw - 20, 18)
$script:MemBar.Minimum = 0
$script:MemBar.Maximum = 100
$g.Controls.Add($script:MemBar)
$script:MemBarLabel = New-Object System.Windows.Forms.Label
$script:MemBarLabel.Location = [System.Drawing.Point]::new(10, 42)
$script:MemBarLabel.Size = [System.Drawing.Size]::new($gw - 20, 20)
$script:MemBarLabel.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$script:MemBarLabel.ForeColor = $script:ValueColor
$g.Controls.Add($script:MemBarLabel)
$script:MemGraph = New-Object System.Windows.Forms.PictureBox     # double-buffered, no flicker
$script:MemGraph.Location = [System.Drawing.Point]::new(10, 64)
$script:MemGraph.Size = [System.Drawing.Size]::new($gw - 20, 96)
$script:MemGraph.BackColor = [System.Drawing.Color]::White
$script:MemGraph.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$script:MemGraph.Add_Paint({ param($ctl, $ev) try { Show-HistoryGraph $ctl $ev.Graphics $script:MemHistory ([System.Drawing.Color]::FromArgb(139, 18, 174)) } catch { } })
$g.Controls.Add($script:MemGraph)
$script:Tips.SetToolTip($script:MemGraph, 'Memory load (%) over the last 60 seconds')

$memTips = @{
    'Committed'  = 'Commit charge / commit limit (RAM + page file). Near the limit = out-of-memory errors.'
    'Cached'     = 'Standby + modified memory (Task Manager "Cached"). Freed automatically when needed.'
    'Paged Pool' = 'Kernel memory that can be paged out.'
    'Non-paged'  = 'Kernel memory that must stay in RAM. Very high values often mean a driver leak.'
    'Page File'  = 'Page file in use / allocated.'
}
$y = 168
foreach ($pair in @(@('In Use', 'Available'), @('Committed', 'Cached'), @('Paged Pool', 'Non-paged'), @('Page File', 'Processes'))) {
    Register-Live $pair[0] (New-Field $g $pair[0] 6 $y 66 112 '' -Tip $memTips[$pair[0]])
    Register-Live $pair[1] (New-Field $g $pair[1] 192 $y 66 112 '' -Tip $memTips[$pair[1]])
    $y += 26
}

# Top memory users (refreshes every 3 seconds while this tab is open)
$g = New-Group $page 'Apps by Memory Use (grouped by process name)' 6 296 $gw 212
$script:ProcGroup = $g
$script:ProcList = New-Object System.Windows.Forms.ListView
$script:ProcList.HideSelection = $false
$script:ProcList.View = [System.Windows.Forms.View]::Details
$script:ProcList.FullRowSelect = $true
$script:ProcList.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::Nonclickable
$script:ProcList.ForeColor = $script:ValueColor
$script:ProcList.Location = [System.Drawing.Point]::new(6, 20)
$script:ProcList.Size = [System.Drawing.Size]::new($gw - 12, 182)
foreach ($col in @(@('Process', 160), @('Count', 48), @('Working Set', 78), @('Private', 78))) { [void]$script:ProcList.Columns.Add($col[0], $col[1]) }
$g.Controls.Add($script:ProcList)
$tabs.Add_SelectedIndexChanged({ if ($script:Tabs.SelectedTab -eq $script:MemPage) { Update-MemProcessList } })

Set-InfoValues (New-InfoGroup $page 'General' 6 514 $gw @('Type', 'Total Size', 'Modules', 'Slots', 'Max Capacity')) $md.General
Set-InfoValues (New-InfoGroup $page 'Speed' 6 674 $gw @('Configured Speed', 'DRAM Frequency', 'Rated Speed', 'Voltage')) $md.Speed
$note = New-Object System.Windows.Forms.Label
$note.Text = 'Timings (CL-tRCD-tRP) need a kernel driver and cannot be read from PowerShell.'
$note.ForeColor = [System.Drawing.Color]::Gray
$note.Location = [System.Drawing.Point]::new(8, 808)
$note.Size = [System.Drawing.Size]::new($gw, 20)
$page.Controls.Add($note)

# ---- SPD (memory modules) tab ----
$page = New-Tab 'SPD'
$lbl = New-Object System.Windows.Forms.Label
$lbl.Text = 'Memory Slot'
$lbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
$lbl.Location = [System.Drawing.Point]::new(6, 9)
$lbl.Size = [System.Drawing.Size]::new(80, 23)
$page.Controls.Add($lbl)
$cboSlot = New-Object System.Windows.Forms.ComboBox
$cboSlot.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
$cboSlot.Location = [System.Drawing.Point]::new(90, 9)
$cboSlot.Size = [System.Drawing.Size]::new(320, 23)
$page.Controls.Add($cboSlot)
$script:SpdBoxes = New-InfoGroup $page 'Module' 6 40 404 @('Slot', 'Bank', 'Size', 'Type', 'Speed', 'Manufacturer', 'Part Number', 'Serial Number', 'Form Factor', 'Rank', 'Data Width', 'Voltage')
foreach ($m in $script:Data.Modules) { [void]$cboSlot.Items.Add(('{0}  -  {1} {2}' -f $m['Slot'], $m['Size'], $m['Type'])) }
$cboSlot.Add_SelectedIndexChanged({
    $i = $this.SelectedIndex
    if ($i -ge 0 -and $i -lt $script:Data.Modules.Count) { Set-InfoValues $script:SpdBoxes $script:Data.Modules[$i] }
})
if ($cboSlot.Items.Count -eq 0) { [void]$cboSlot.Items.Add('No memory module information reported') }
$cboSlot.SelectedIndex = 0

# ---- Graphics tab ----
$page = New-Tab 'Graphics'
$lbl = New-Object System.Windows.Forms.Label
$lbl.Text = 'Adapter'
$lbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
$lbl.Location = [System.Drawing.Point]::new(6, 9)
$lbl.Size = [System.Drawing.Size]::new(80, 23)
$page.Controls.Add($lbl)
$cboGpu = New-Object System.Windows.Forms.ComboBox
$cboGpu.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
$cboGpu.Location = [System.Drawing.Point]::new(90, 9)
$cboGpu.Size = [System.Drawing.Size]::new(320, 23)
$page.Controls.Add($cboGpu)
$script:GpuBoxes = New-InfoGroup $page 'GPU' 6 40 404 @('Name', 'Vendor', 'Chip', 'Memory', 'Driver Version', 'Driver Date', 'Resolution', 'Refresh Rate', 'Color Depth', 'PCI ID', 'Status')
$script:Tips.SetToolTip($script:GpuBoxes['Memory'], 'Dedicated video memory. Integrated GPUs share system RAM.')
foreach ($gpu in $script:Data.Gpus) { [void]$cboGpu.Items.Add($gpu['Name']) }
$cboGpu.Add_SelectedIndexChanged({
    $i = $this.SelectedIndex
    if ($i -ge 0 -and $i -lt $script:Data.Gpus.Count) { Set-InfoValues $script:GpuBoxes $script:Data.Gpus[$i] }
})
if ($cboGpu.Items.Count -eq 0) { [void]$cboGpu.Items.Add('No display adapter reported') }
$cboGpu.SelectedIndex = 0

# ---- Storage tab ----
$page = New-Tab 'Storage'
$st = $script:Data.Storage
$y = 4
if ($st.Warnings.Count) {
    $sWarn = New-Object System.Windows.Forms.Label
    $sWarn.Location = [System.Drawing.Point]::new(6, $y)
    $sWarn.Size = [System.Drawing.Size]::new(404, 20 + 16 * [math]::Min($st.Warnings.Count, 4))
    $sWarn.BackColor = [System.Drawing.Color]::FromArgb(255, 236, 204)
    $sWarn.ForeColor = [System.Drawing.Color]::FromArgb(150, 60, 0)
    $sWarn.Font = [System.Drawing.Font]::new('Segoe UI', [single]9, [System.Drawing.FontStyle]::Bold)
    $sWarn.Padding = New-Object System.Windows.Forms.Padding(6, 4, 6, 4)
    $sWarn.Text = 'Attention:' + "`r`n" + ((@($st.Warnings | Select-Object -First 4) | ForEach-Object { "- $_" }) -join "`r`n")
    $page.Controls.Add($sWarn)
    $y += $sWarn.Height + 6
}
$y = New-ListGroup $page 'Physical Disks (hover a row for serial, temperature, wear)' 6 $y 404 @('Disk', 'Model', 'Type', 'Bus', 'Size', 'Health') @(34, 150, 46, 46, 60, 56) $st.Disks 'No disks reported'
$y = New-ListGroup $page 'Drives (red = almost full)' 6 $y 404 @('Drive', 'Label', 'File System', 'Size', 'Free', 'Used') @(42, 110, 66, 60, 60, 52) $st.Volumes 'No drives found'
if (-not (Test-IsAdmin)) {
    $stNote = New-Object System.Windows.Forms.Label
    $stNote.Text = 'Run as administrator to see disk temperature, wear, power-on hours and read errors.'
    $stNote.ForeColor = [System.Drawing.Color]::Gray
    $stNote.Location = [System.Drawing.Point]::new(8, $y)
    $stNote.Size = [System.Drawing.Size]::new(404, 30)
    $page.Controls.Add($stNote)
}

# ---- Network tab ----
$page = New-Tab 'Network'
$lbl = New-Object System.Windows.Forms.Label
$lbl.Text = 'Adapter'
$lbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
$lbl.Location = [System.Drawing.Point]::new(6, 9)
$lbl.Size = [System.Drawing.Size]::new(60, 23)
$page.Controls.Add($lbl)
$script:NicCombo = New-Object System.Windows.Forms.ComboBox
$script:NicCombo.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
$script:NicCombo.Location = [System.Drawing.Point]::new(70, 9)
$script:NicCombo.Size = [System.Drawing.Size]::new(262, 23)
$page.Controls.Add($script:NicCombo)
$btnNicRefresh = New-Object System.Windows.Forms.Button
$btnNicRefresh.Text = 'Refresh'
$btnNicRefresh.Location = [System.Drawing.Point]::new(338, 8)
$btnNicRefresh.Size = [System.Drawing.Size]::new(72, 25)
$page.Controls.Add($btnNicRefresh)

$script:NicBoxes = New-InfoGroup $page 'Adapter' 6 40 404 @('Name', 'Description', 'Type', 'Status', 'Speed', 'MAC', 'IPv4', 'Gateway', 'DNS Servers', 'DHCP', 'DHCP Server', 'IPv6') 96
$script:NicCombo.Add_SelectedIndexChanged({
    $a = Get-SelectedAdapter
    if ($a) { Set-InfoValues $script:NicBoxes $a }
})

function Update-NicList {
    $script:NicCombo.Items.Clear()
    foreach ($a in $script:Data.Network.Adapters) { [void]$script:NicCombo.Items.Add(('{0}  ({1})' -f $a['Name'], $a['Status'])) }
    if ($script:NicCombo.Items.Count) { $script:NicCombo.SelectedIndex = 0 }
    else { [void]$script:NicCombo.Items.Add('No network adapters found'); $script:NicCombo.SelectedIndex = 0 }
    Set-InfoValues $script:WifiBoxes $script:Data.Network.Wifi
}

# Quick tests
$g = New-Group $page 'Quick Tests (run in the background)' 6 382 404 300
$lbl = New-Object System.Windows.Forms.Label
$lbl.Text = 'Host'
$lbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
$lbl.Location = [System.Drawing.Point]::new(6, 20)
$lbl.Size = [System.Drawing.Size]::new(40, 23)
$g.Controls.Add($lbl)
$script:TestHost = New-Object System.Windows.Forms.TextBox
$script:TestHost.Text = 'google.com'
$script:TestHost.Location = [System.Drawing.Point]::new(50, 21)
$script:TestHost.Size = [System.Drawing.Size]::new(180, 23)
$g.Controls.Add($script:TestHost)
$script:Tips.SetToolTip($script:TestHost, 'Name or IP used by Ping Host, DNS Test, Traceroute and the DNS step of Diagnose.')

$script:TestButtons = @()
$testDefs = @(
    @('Diagnose',     6,  48, 'Checks router, DNS server, internet and DNS lookup, and tells you where the problem is.'),
    @('Ping Host',    104, 48, 'Pings the host 10 times: loss, latency and jitter.'),
    @('Ping Gateway', 202, 48, 'Pings the router (default gateway of the selected adapter).'),
    @('DNS Test',     300, 48, 'Looks up the host on each DNS server and shows response times.'),
    @('Traceroute',   6,  78, 'Shows every hop to the host (up to 20 hops; can take a minute).'),
    @('Public IP',    104, 78, 'Shows your public IP address and ISP (asks ipinfo.io).'),
    @('Flush DNS',    202, 78, 'Clears the Windows DNS cache (needs Run as administrator).'),
    @('Copy Result',  300, 78, 'Copies the test result to the clipboard.')
)
$testButtonMap = @{}
foreach ($def in $testDefs) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $def[0]
    $b.Location = [System.Drawing.Point]::new($def[1], $def[2])
    $b.Size = [System.Drawing.Size]::new(94, 26)
    $script:Tips.SetToolTip($b, $def[3])
    $g.Controls.Add($b)
    $testButtonMap[$def[0]] = $b
    if ($def[0] -ne 'Copy Result') { $script:TestButtons += $b }
}
$script:TestOutput = New-Object System.Windows.Forms.TextBox
$script:TestOutput.Multiline = $true
$script:TestOutput.ReadOnly = $true
$script:TestOutput.ScrollBars = [System.Windows.Forms.ScrollBars]::Both
$script:TestOutput.WordWrap = $false
$script:TestOutput.BackColor = [System.Drawing.Color]::White
$script:TestOutput.Font = [System.Drawing.Font]::new('Consolas', [single]8.5)
$script:TestOutput.Location = [System.Drawing.Point]::new(6, 110)
$script:TestOutput.Size = [System.Drawing.Size]::new(392, 182)
$script:TestOutput.Text = 'Pick a test. "Diagnose" is the quickest way to find out whether a problem is the Wi-Fi/LAN, the router, the ISP or DNS.'
$g.Controls.Add($script:TestOutput)

$testButtonMap['Diagnose'].Add_Click({
    $a = Get-SelectedAdapter
    $gw = if ($a) { $a['_Gateway'] } else { '' }
    if (-not $gw) {
        $withGw = @($script:Data.Network.Adapters | Where-Object { $_['_Gateway'] }) | Select-Object -First 1
        if ($withGw) { $gw = $withGw['_Gateway']; $a = $withGw }   # use the internet adapter for DNS too
    }
    $dns = if ($a) { @($a['_Dns']) } else { @() }
    Start-NetTest 'Diagnose' $script:DiagnoseScript @($gw, $dns, $script:TestHost.Text.Trim())
})
$testButtonMap['Ping Host'].Add_Click({ Start-NetTest "Ping $($script:TestHost.Text.Trim())" $script:PingScript @($script:TestHost.Text.Trim(), 10) })
$testButtonMap['Ping Gateway'].Add_Click({
    $a = Get-SelectedAdapter
    $gw = if ($a) { $a['_Gateway'] } else { '' }
    if (-not $gw) { $script:TestOutput.Text = 'The selected adapter has no default gateway. Pick the adapter you use for the internet.'; return }
    Start-NetTest "Ping gateway $gw" $script:PingScript @($gw, 10)
})
$testButtonMap['DNS Test'].Add_Click({
    $a = Get-SelectedAdapter
    $dns = if ($a) { @($a['_Dns']) } else { @() }
    Start-NetTest 'DNS Test' $script:DnsScript @($script:TestHost.Text.Trim(), $dns)
})
$testButtonMap['Traceroute'].Add_Click({ Start-NetTest "Traceroute $($script:TestHost.Text.Trim())" $script:TraceScript @($script:TestHost.Text.Trim()) })
$testButtonMap['Public IP'].Add_Click({ Start-NetTest 'Public IP' $script:PublicIpScript @($script:PublicIpUrl) })
$testButtonMap['Flush DNS'].Add_Click({ Start-NetTest 'Flush DNS' $script:FlushScript @() })
$testButtonMap['Copy Result'].Add_Click({ try { $script:TestOutput.Text | Set-Clipboard } catch { } })

# Live traffic
$g = New-Group $page 'Live Traffic (internet connection, last 60 seconds)' 6 688 404 160
$script:NetGraph = New-Object System.Windows.Forms.PictureBox
$script:NetGraph.Location = [System.Drawing.Point]::new(10, 22)
$script:NetGraph.Size = [System.Drawing.Size]::new(384, 96)
$script:NetGraph.BackColor = [System.Drawing.Color]::White
$script:NetGraph.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$script:NetGraph.Add_Paint({ param($ctl, $ev) try { Show-NetGraph $ctl $ev.Graphics } catch { } })
$g.Controls.Add($script:NetGraph)
$script:NetDownBox = New-Field $g 'Download' 6 126 56 64 ''
$script:NetUpBox = New-Field $g 'Upload' 132 126 46 64 ''
$script:NetTotalBox = New-Field $g 'Total' 248 126 34 112 '' -Tip 'Received / sent since the connection came up'

# Wi-Fi
$script:WifiBoxes = New-InfoGroup $page 'Wi-Fi' 6 854 404 @('SSID', 'Signal', 'Band / Channel', 'Radio Type', 'Rx / Tx Rate', 'Authentication', 'BSSID') 96
$wifiNote = New-Object System.Windows.Forms.Label
$wifiNote.Text = 'Wi-Fi details come from netsh (English Windows). Windows 11 24H2+ needs Location access turned on.'
$wifiNote.ForeColor = [System.Drawing.Color]::Gray
$wifiNote.Location = [System.Drawing.Point]::new(8, 1066)
$wifiNote.Size = [System.Drawing.Size]::new(404, 30)
$page.Controls.Add($wifiNote)
if ($script:WifiNeedsLocation) {
    $wifiNote.Text = 'Windows hides Wi-Fi signal, channel and BSSID from apps while Location is off. Turn Location on, or run this tool as administrator.'
    $wifiNote.Size = [System.Drawing.Size]::new(300, 44)
    $btnLoc = New-Object System.Windows.Forms.Button
    $btnLoc.Text = 'Location settings'
    $btnLoc.Location = [System.Drawing.Point]::new(312, 1068)
    $btnLoc.Size = [System.Drawing.Size]::new(100, 26)
    $btnLoc.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Right'
    $btnLoc.Add_Click({ Start-Process 'ms-settings:privacy-location' })
    $script:Tips.SetToolTip($btnLoc, 'Turn on "Location services" and "Let desktop apps access your location", then restart this tool.')
    $page.Controls.Add($btnLoc)
}

Update-NicList
$btnNicRefresh.Add_Click({
    $script:Data.Network = @{ Adapters = @(Get-NetworkAdapterData); Wifi = Get-WifiData }
    Update-NicList
})

# ---- Net Tools tab: continuous ping, live traceroute, speed test ----
$page = New-Tab 'Net Tools'
$script:NetToolsPage = $page

# Line graph: each series is @{ Values = List[double]; Color; Capacity }. NaN = lost packet (red tick).
function Show-LiveGraph($Ctl, $Gfx, $Series, [double]$MinTop, [string]$Unit) {
    $w = $Ctl.ClientSize.Width; $h = $Ctl.ClientSize.Height
    $Gfx.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $max = $MinTop
    foreach ($s in $Series) { foreach ($v in $s.Values) { if (-not [double]::IsNaN($v) -and $v -gt $max) { $max = $v } } }
    $max = [math]::Ceiling($max * 1.15)
    $grid = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(230, 230, 230))
    for ($i = 1; $i -lt 4; $i++) { $gy = [int]($h * $i / 4); $Gfx.DrawLine($grid, 0, $gy, $w, $gy) }
    $grid.Dispose()
    $font = [System.Drawing.Font]::new('Segoe UI', [single]7.5)
    $Gfx.DrawString(("{0} {1}" -f $max, $Unit), $font, [System.Drawing.Brushes]::Gray, 2, 1)
    foreach ($s in $Series) {
        $vals = $s.Values; $cap = [math]::Max(2, $s.Capacity)
        if ($vals.Count -eq 0) { continue }
        $step = ($w - 1) / ($cap - 1)
        # Offset given: draw from the left starting at that slot; otherwise newest value at the right edge
        $x0 = if ($s.ContainsKey('Offset')) { $s.Offset * $step } else { ($w - 1) - ($vals.Count - 1) * $step }
        $pen = New-Object System.Drawing.Pen ($s.Color, [single]1.6)
        $red = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(150, 220, 40, 40), [single]2)
        $prev = $null
        for ($i = 0; $i -lt $vals.Count; $i++) {
            $x = [single]($x0 + $i * $step)
            if ([double]::IsNaN($vals[$i])) { $Gfx.DrawLine($red, $x, 0, $x, $h); $prev = $null; continue }
            $y = [single](($h - 2) - ($vals[$i] / $max) * ($h - 14))
            if ($prev) { $Gfx.DrawLine($pen, $prev[0], $prev[1], $x, $y) } else { $Gfx.FillEllipse((New-Object System.Drawing.SolidBrush $s.Color), $x - 1.5, $y - 1.5, 3, 3) }
            $prev = @($x, $y)
        }
        $pen.Dispose(); $red.Dispose()
    }
    $font.Dispose()
}

function New-NtLabel($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text
    $l.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    $l.Location = [System.Drawing.Point]::new($X, $Y)
    $l.Size = [System.Drawing.Size]::new($W, 23)
    $Parent.Controls.Add($l)
    return $l
}
function New-NtButton($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W, [string]$Tip) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.Location = [System.Drawing.Point]::new($X, $Y)
    $b.Size = [System.Drawing.Size]::new($W, 25)
    $b.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Right'
    if ($Tip) { $script:Tips.SetToolTip($b, $Tip) }
    $Parent.Controls.Add($b)
    return $b
}
function New-NtGraph($Parent, [int]$Y, [int]$H) {
    $p = New-Object System.Windows.Forms.PictureBox
    $p.Location = [System.Drawing.Point]::new(8, $Y)
    $p.Size = [System.Drawing.Size]::new(388, $H)
    $p.BackColor = [System.Drawing.Color]::White
    $p.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $Parent.Controls.Add($p)
    return $p
}

# ---------- Continuous ping ----------
$g = New-Group $page 'Continuous Ping (live)' 6 4 404 222
$null = New-NtLabel $g 'Host' 4 20 36
$script:PgHost = New-Object System.Windows.Forms.TextBox
$script:PgHost.Text = '8.8.8.8'
$script:PgHost.Location = [System.Drawing.Point]::new(44, 21)
$script:PgHost.Size = [System.Drawing.Size]::new(170, 23)
$g.Controls.Add($script:PgHost)
$script:PgInterval = New-Object System.Windows.Forms.ComboBox
$script:PgInterval.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
[void]$script:PgInterval.Items.AddRange(@('every 0.5 s', 'every 1 s', 'every 2 s', 'every 5 s'))
$script:PgInterval.SelectedIndex = 1
$script:PgInterval.Location = [System.Drawing.Point]::new(220, 21)
$script:PgInterval.Size = [System.Drawing.Size]::new(86, 23)
$g.Controls.Add($script:PgInterval)
$script:PgBtn = New-NtButton $g 'Start' 312 20 84 'Pings the host until you press Stop. Red lines on the graph are lost packets.'
$script:PgGraph = New-NtGraph $g 50 120
$script:PgStats = New-Object System.Windows.Forms.TextBox
$script:PgStats.ReadOnly = $true
$script:PgStats.BackColor = [System.Drawing.SystemColors]::Window
$script:PgStats.ForeColor = $script:ValueColor
$script:PgStats.Location = [System.Drawing.Point]::new(8, 176)
$script:PgStats.Size = [System.Drawing.Size]::new(298, 23)
$script:PgStats.Text = 'Enter a host (router IP, 8.8.8.8, a website...) and press Start.'
$g.Controls.Add($script:PgStats)
$script:PgStats.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Left, Right'
$pgReportBtn = New-NtButton $g 'Report...' 312 175 84 'Full report of this ping session: loss events, latency statistics, per-minute table and a verdict. Copy, save as text, or save every ping as CSV.'
$pgReportBtn.Add_Click({ Show-PingReport })
$script:Pg = @{ Running = $false; Values = New-Object 'System.Collections.Generic.List[double]' }
$script:PgGraph.Add_Paint({ param($c, $e) try { Show-LiveGraph $c $e.Graphics @(@{ Values = $script:Pg.Values; Color = [System.Drawing.Color]::FromArgb(0, 110, 200); Capacity = 120 }) 20 'ms' } catch { } })

function Stop-ContinuousPing { $script:Pg.Running = $false; $script:Pg.Ended = [datetime]::Now; $script:PgBtn.Text = 'Start'; $script:PgHost.Enabled = $true }
$script:PgBtn.Add_Click({
    if ($script:Pg.Running) { Stop-ContinuousPing; return }
    $h = $script:PgHost.Text.Trim()
    if (-not $h) { return }
    try { $ip = [WdNetProbe]::Resolve($h) } catch { $script:PgStats.Text = "Cannot resolve '$h': $($_.Exception.GetBaseException().Message)"; return }
    $script:Pg = @{
        Running = $true; Ip = $ip; Host = $h; Task = $null; LastSend = [datetime]::MinValue
        Interval = @(0.5, 1, 2, 5)[$script:PgInterval.SelectedIndex]
        Values = New-Object 'System.Collections.Generic.List[double]'
        Sent = 0; Recv = 0; Min = [double]::MaxValue; Max = 0.0; Sum = 0.0; JitSum = 0.0; JitN = 0; Prev = $null; Last = ''
        Started = [datetime]::Now; Ended = $null
        Log = New-Object 'System.Collections.Generic.List[object]'      # every ping, for the report
    }
    $script:PgBtn.Text = 'Stop'
    $script:PgHost.Enabled = $false
    $script:PgStats.Text = "Pinging $h [$ip]..."
    $script:NtTimer.Start()
})

function Update-ContinuousPing {
    $p = $script:Pg
    if (-not $p.Running) { return }
    if ($p.Task -and $p.Task.IsCompleted) {
        $r = $p.Task.Result
        $p.Task = $null
        $p.Sent++
        if ($p.Log.Count -lt 200000) {
            $p.Log.Add([pscustomobject]@{ Time = $p.SentAt; Seq = $p.Sent; Ok = ($r.Status -eq 'Success'); Status = $r.Status; Ms = [double]$r.Ms })
        }
        if ($r.Status -eq 'Success') {
            $ms = [double]$r.Ms
            $p.Recv++; $p.Sum += $ms
            if ($ms -lt $p.Min) { $p.Min = $ms }
            if ($ms -gt $p.Max) { $p.Max = $ms }
            if ($null -ne $p.Prev) { $p.JitSum += [math]::Abs($ms - $p.Prev); $p.JitN++ }
            $p.Prev = $ms
            $p.Values.Add($ms); $p.Last = "$ms ms"
        } else {
            $p.Values.Add([double]::NaN); $p.Last = $r.Status
        }
        while ($p.Values.Count -gt 120) { $p.Values.RemoveAt(0) }
        $loss = 100.0 * ($p.Sent - $p.Recv) / $p.Sent
        $avg = if ($p.Recv) { $p.Sum / $p.Recv } else { 0 }
        $jit = if ($p.JitN) { $p.JitSum / $p.JitN } else { 0 }
        $script:PgStats.Text = if ($p.Recv) {
            Format-Inv 'Last {0} | Sent {1}, lost {2} ({3:0.#}%) | min/avg/max {4:0}/{5:0}/{6:0} ms | jitter {7:0.0} ms' @($p.Last, $p.Sent, ($p.Sent - $p.Recv), $loss, $p.Min, $avg, $p.Max, $jit)
        } else { "Last $($p.Last) | Sent $($p.Sent), no replies (100% loss)" }
        $script:PgGraph.Invalidate()
    }
    if (-not $p.Task -and ([datetime]::Now - $p.LastSend).TotalSeconds -ge $p.Interval) {
        $p.LastSend = [datetime]::Now
        $p.SentAt = $p.LastSend
        $p.Task = [WdNetProbe]::Probe($p.Ip, 128, 2000)
    }
}

function Format-Span([TimeSpan]$T) {
    if ($T.TotalHours -ge 1) { return '{0}h {1:00}m {2:00}s' -f [int][math]::Floor($T.TotalHours), $T.Minutes, $T.Seconds }
    if ($T.TotalMinutes -ge 1) { return '{0}m {1:00}s' -f $T.Minutes, $T.Seconds }
    return Format-Inv '{0:0.0}s' $T.TotalSeconds
}

# Full text report of a continuous ping session
function Get-PingReport($P) {
    $log = $P.Log.ToArray()     # @() on a generic List fails in PowerShell 5.1
    $sb = New-Object System.Text.StringBuilder
    $line = { param($t) [void]$sb.AppendLine($t) }
    $kv = { param($k, $v) [void]$sb.AppendLine(('  {0,-22} {1}' -f ($k + ':'), $v)) }
    & $line ('CONTINUOUS PING REPORT - {0} {1}' -f $script:ToolName, $script:ToolVersion)
    & $line ('=' * 64)
    if ($log.Count -eq 0) { & $line 'No pings recorded yet. Press Start first.'; return $sb.ToString() }

    $ok   = @($log | Where-Object Ok)
    $ms   = @($ok | ForEach-Object { $_.Ms } | Sort-Object)
    $end  = if ($P.Ended) { $P.Ended } else { [datetime]::Now }
    $sent = $log.Count; $recv = $ok.Count; $lost = $sent - $recv
    $loss = 100.0 * $lost / $sent

    & $line ''
    & $line '[Session]'
    & $kv 'Target' "$($P.Host) [$($P.Ip)]"
    & $kv 'Computer' $env:COMPUTERNAME
    & $kv 'Started' $P.Started.ToString('yyyy-MM-dd HH:mm:ss')
    & $kv 'Ended' $(if ($P.Ended) { $P.Ended.ToString('yyyy-MM-dd HH:mm:ss') } else { $end.ToString('yyyy-MM-dd HH:mm:ss') + ' (still running)' })
    & $kv 'Duration' (Format-Span ($end - $P.Started))
    & $kv 'Interval' (Format-Inv '{0} s, timeout 2 s' $P.Interval)

    & $line ''
    & $line '[Packets]'
    & $kv 'Sent' $sent
    & $kv 'Received' $recv
    & $kv 'Lost' (Format-Inv '{0} ({1:0.##}%)' @($lost, $loss))

    $avg = 0; $jit = 0; $med = 0; $p95 = 0; $sd = 0
    if ($ms.Count) {
        $avg = ($ms | Measure-Object -Average).Average
        $med = $ms[[int][math]::Floor(($ms.Count - 1) * 0.5)]
        $p95 = $ms[[int][math]::Floor(($ms.Count - 1) * 0.95)]
        $sd  = [math]::Sqrt((($ms | ForEach-Object { ($_ - $avg) * ($_ - $avg) }) | Measure-Object -Sum).Sum / $ms.Count)
        $seqMs = @($ok | ForEach-Object { $_.Ms })
        if ($seqMs.Count -gt 1) { $d = 0.0; for ($i = 1; $i -lt $seqMs.Count; $i++) { $d += [math]::Abs($seqMs[$i] - $seqMs[$i - 1]) }; $jit = $d / ($seqMs.Count - 1) }
        & $line ''
        & $line '[Latency]'
        & $kv 'Minimum' (Format-Inv '{0:0} ms' $ms[0])
        & $kv 'Average' (Format-Inv '{0:0.0} ms' $avg)
        & $kv 'Median' (Format-Inv '{0:0} ms' $med)
        & $kv '95th percentile' (Format-Inv '{0:0} ms' $p95)
        & $kv 'Maximum' (Format-Inv '{0:0} ms' $ms[-1])
        & $kv 'Jitter (avg change)' (Format-Inv '{0:0.0} ms' $jit)
        & $kv 'Std deviation' (Format-Inv '{0:0.0} ms' $sd)

        & $line ''
        & $line '[Latency distribution]'
        $buckets = @(@(0, 20, '< 20 ms'), @(20, 50, '20 - 50 ms'), @(50, 100, '50 - 100 ms'), @(100, 200, '100 - 200 ms'), @(200, 500, '200 - 500 ms'), @(500, 1e9, '> 500 ms'))
        foreach ($b in $buckets) {
            $n = @($ms | Where-Object { $_ -ge $b[0] -and $_ -lt $b[1] }).Count
            $pc = 100.0 * $n / $ms.Count
            & $line (Format-Inv '  {0,-13} {1,6}  {2,5:0.0}%  {3}' @($b[2], $n, $pc, ('#' * [int][math]::Round($pc / 2.5))))
        }
    }

    # Outages = runs of consecutive lost pings
    $outages = New-Object System.Collections.Generic.List[object]
    $run = $null
    foreach ($e in $log) {
        if (-not $e.Ok) { if (-not $run) { $run = @{ Start = $e.Time; Count = 0; Last = $e.Time; Status = $e.Status } }; $run.Count++; $run.Last = $e.Time }
        elseif ($run) { $outages.Add($run); $run = $null }
    }
    if ($run) { $outages.Add($run) }
    & $line ''
    & $line ('[Packet loss events] {0}' -f $(if ($outages.Count) { "$($outages.Count) event(s)" } else { 'none' }))
    if ($outages.Count) {
        $longest = ($outages | Sort-Object { $_.Count } -Descending | Select-Object -First 1)
        & $kv 'Longest' ('{0} lost in a row from {1:HH:mm:ss}' -f $longest.Count, $longest.Start)
        foreach ($o in @($outages | Select-Object -First 50)) {
            $dur = ($o.Last - $o.Start).TotalSeconds + $P.Interval
            & $line (Format-Inv '  {0:HH:mm:ss}  {1,4} lost  (~{2:0.#} s)  {3}' @($o.Start, $o.Count, $dur, $o.Status))
        }
        if ($outages.Count -gt 50) { & $line "  ... and $($outages.Count - 50) more (see the CSV log)" }
    }

    # High-latency spikes: more than twice the median and over 100 ms
    if ($ms.Count) {
        $spikeLimit = [math]::Max(100, 2 * $med)
        $spikes = @($ok | Where-Object { $_.Ms -gt $spikeLimit })
        & $line ''
        & $line (Format-Inv '[Latency spikes] {0} ping(s) over {1:0} ms' @($spikes.Count, $spikeLimit))
        foreach ($s in @($spikes | Sort-Object Ms -Descending | Select-Object -First 10)) { & $line (Format-Inv '  {0:HH:mm:ss}  {1:0} ms' @($s.Time, $s.Ms)) }
    }

    # Per-minute breakdown
    & $line ''
    & $line '[Per minute]'
    & $line '  Time    Sent  Lost  Loss%   Avg ms  Max ms'
    $groups = $log | Group-Object { $_.Time.ToString('HH:mm') }
    foreach ($g in @($groups | Select-Object -Last 120)) {
        $gOk = @($g.Group | Where-Object Ok)
        $gLost = $g.Count - $gOk.Count
        $gAvg = if ($gOk.Count) { Format-Inv '{0:0}' ($gOk | Measure-Object Ms -Average).Average } else { '-' }
        $gMax = if ($gOk.Count) { Format-Inv '{0:0}' ($gOk | Measure-Object Ms -Maximum).Maximum } else { '-' }
        $flag = if ($gLost) { '  <- loss' } else { '' }
        & $line (Format-Inv '  {0}  {1,5} {2,5} {3,6:0.#}  {4,7} {5,7}{6}' @($g.Name, $g.Count, $gLost, (100.0 * $gLost / $g.Count), $gAvg, $gMax, $flag))
    }
    if (@($groups).Count -gt 120) { & $line '  (last 120 minutes shown; the CSV log has every ping)' }

    # Verdict
    $issues = @()
    if ($loss -ge 5) { $issues += Format-Inv 'heavy packet loss ({0:0.#}%)' $loss } elseif ($loss -ge 1) { $issues += Format-Inv 'some packet loss ({0:0.#}%)' $loss }
    if ($ms.Count -and $avg -gt 150) { $issues += Format-Inv 'high latency (avg {0:0} ms)' $avg } elseif ($ms.Count -and $avg -gt 80) { $issues += Format-Inv 'raised latency (avg {0:0} ms)' $avg }
    if ($jit -gt 30) { $issues += Format-Inv 'unstable latency (jitter {0:0} ms)' $jit } elseif ($jit -gt 15) { $issues += Format-Inv 'some jitter ({0:0} ms)' $jit }
    $verdict = if ($recv -eq 0) { 'NO CONNECTION - the host never answered' }
               elseif (-not $issues) { 'GOOD - stable connection, no significant loss or delay' }
               elseif ($loss -ge 5 -or $avg -gt 150 -or $jit -gt 30) { 'POOR - ' + ($issues -join ', ') }
               else { 'FAIR - ' + ($issues -join ', ') }
    & $line ''
    & $line '[Verdict]'
    & $line "  $verdict"
    & $line '  (Good for calls/gaming: loss < 1%, latency < 80 ms, jitter < 15 ms)'
    return $sb.ToString()
}

function Get-PingCsv($P) {
    $rows = @($P.Log.ToArray() | ForEach-Object {
        [pscustomobject]@{ Time = $_.Time.ToString('yyyy-MM-dd HH:mm:ss.fff'); Seq = $_.Seq; Host = $P.Host; IP = $P.Ip; Status = $_.Status; LatencyMs = $(if ($_.Ok) { $_.Ms } else { '' }) }
    })
    return ($rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
}

function Show-PingReport {
    $p = $script:Pg
    if (-not $p.Log -or $p.Log.Count -eq 0) {
        [void][System.Windows.Forms.MessageBox]::Show('No pings recorded yet. Press Start, let it run, then open the report.', $script:ToolShortName)
        return
    }
    $text = Get-PingReport $p
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Continuous Ping Report - $($p.Host)"
    $dlg.StartPosition = 'CenterParent'
    $dlg.ClientSize = [System.Drawing.Size]::new(640, 560)
    $dlg.MinimizeBox = $false
    $dlg.ShowIcon = $false
    $box = New-Object System.Windows.Forms.TextBox
    $box.Multiline = $true; $box.ReadOnly = $true; $box.WordWrap = $false
    $box.ScrollBars = [System.Windows.Forms.ScrollBars]::Both
    $box.BackColor = [System.Drawing.Color]::White
    $box.Font = [System.Drawing.Font]::new('Consolas', [single]9)
    $box.Location = [System.Drawing.Point]::new(8, 8)
    $box.Size = [System.Drawing.Size]::new(624, 506)
    $box.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'
    $box.Text = $text
    $dlg.Controls.Add($box)
    $mk = {
        param($t, $x, $w)
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $t; $b.Location = [System.Drawing.Point]::new($x, 524); $b.Size = [System.Drawing.Size]::new($w, 28)
        $b.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Left'
        $dlg.Controls.Add($b); $b
    }
    $bRefresh = & $mk 'Refresh' 8 80
    $bCopy = & $mk 'Copy' 94 80
    $bSave = & $mk 'Save report...' 180 110
    $bCsv  = & $mk 'Save CSV log...' 296 116
    $bClose = & $mk 'Close' 552 80
    $bClose.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Right'
    $script:Tips.SetToolTip($bCsv, 'Every ping with time, status and latency - opens in Excel.')
    # Handlers use script variables (not closures) so they can still call this script's functions
    $script:PrBox = $box; $script:PrDlg = $dlg
    $script:PrStamp = '{0}-ping-{1}-{2:yyyyMMdd-HHmm}' -f $env:COMPUTERNAME, ($p.Host -replace '[^\w\.-]', '_'), $p.Started
    $bRefresh.Add_Click({ $script:PrBox.Text = Get-PingReport $script:Pg })
    $bCopy.Add_Click({ try { [System.Windows.Forms.Clipboard]::SetText($script:PrBox.Text) } catch { } })
    $bSave.Add_Click({
        $sfd = New-Object System.Windows.Forms.SaveFileDialog
        $sfd.Filter = 'Text file (*.txt)|*.txt'; $sfd.FileName = "$($script:PrStamp).txt"
        if ($sfd.ShowDialog() -eq 'OK') {
            try { [IO.File]::WriteAllText($sfd.FileName, $script:PrBox.Text, [Text.Encoding]::UTF8) }
            catch { [void][System.Windows.Forms.MessageBox]::Show("Could not save: $($_.Exception.Message)", $script:ToolShortName) }
        }
    })
    $bCsv.Add_Click({
        $sfd = New-Object System.Windows.Forms.SaveFileDialog
        $sfd.Filter = 'CSV file (*.csv)|*.csv'; $sfd.FileName = "$($script:PrStamp).csv"
        if ($sfd.ShowDialog() -eq 'OK') {
            try { [IO.File]::WriteAllText($sfd.FileName, (Get-PingCsv $script:Pg), [Text.Encoding]::UTF8) }
            catch { [void][System.Windows.Forms.MessageBox]::Show("Could not save: $($_.Exception.Message)", $script:ToolShortName) }
        }
    })
    $bClose.Add_Click({ $script:PrDlg.Close() })
    $dlg.CancelButton = $bClose
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
}

# ---------- Live traceroute (MTR style) ----------
$g = New-Group $page 'Live Traceroute (keeps probing every hop)' 6 232 404 358
$null = New-NtLabel $g 'Host' 4 20 36
$script:TrHost = New-Object System.Windows.Forms.TextBox
$script:TrHost.Text = 'google.com'
$script:TrHost.Location = [System.Drawing.Point]::new(44, 21)
$script:TrHost.Size = [System.Drawing.Size]::new(262, 23)
$g.Controls.Add($script:TrHost)
$script:TrBtn = New-NtButton $g 'Start' 312 20 84 'Finds every router on the way to the host, then keeps probing each one. Loss that starts at a hop and continues to the end shows where the problem is.'
$script:TrList = New-Object System.Windows.Forms.ListView
$script:TrList.View = [System.Windows.Forms.View]::Details
$script:TrList.FullRowSelect = $true
$script:TrList.ShowItemToolTips = $true
$script:TrList.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::Nonclickable
$script:TrList.ForeColor = $script:ValueColor
$script:TrList.Location = [System.Drawing.Point]::new(8, 50)
$script:TrList.Size = [System.Drawing.Size]::new(388, 190)
foreach ($col in @(@('#', 26), @('Host', 126), @('Loss', 44), @('Sent', 38), @('Last', 38), @('Avg', 38), @('Best', 36), @('Worst', 40))) { [void]$script:TrList.Columns.Add($col[0], $col[1]) }
$g.Controls.Add($script:TrList)
$script:TrGraph = New-NtGraph $g 246 84
$script:TrStatus = New-Object System.Windows.Forms.Label
$script:TrStatus.ForeColor = [System.Drawing.Color]::Gray
$script:TrStatus.Location = [System.Drawing.Point]::new(8, 332)
$script:TrStatus.Size = [System.Drawing.Size]::new(388, 20)
$script:TrStatus.AutoEllipsis = $true
$script:TrStatus.Text = 'Bars = average latency per hop (green = no loss, orange = some loss, red = heavy loss).'
$g.Controls.Add($script:TrStatus)
$script:Tr = @{ Running = $false; Hops = @{} ; MaxHop = 0 }

# Bar per hop: height = average ms, colour = loss
$script:TrGraph.Add_Paint({
    param($c, $e)
    try {
        $gx = $e.Graphics
        $w = $c.ClientSize.Width; $h = $c.ClientSize.Height
        $n = $script:Tr.MaxHop
        if ($n -lt 1) { return }
        $avgs = @(for ($i = 1; $i -le $n; $i++) { $hp = $script:Tr.Hops[$i]; if ($hp -and $hp.Recv) { $hp.Sum / $hp.Recv } else { 0 } })
        $max = [math]::Max(20, [math]::Ceiling((($avgs | Measure-Object -Maximum).Maximum) * 1.15))
        $font = [System.Drawing.Font]::new('Segoe UI', [single]7.5)
        $gx.DrawString("$max ms", $font, [System.Drawing.Brushes]::Gray, 2, 1)
        $slot = ($w - 4) / $n
        for ($i = 1; $i -le $n; $i++) {
            $hp = $script:Tr.Hops[$i]
            $x = [int](2 + ($i - 1) * $slot)
            $bw = [int][math]::Max(3, $slot - 4)
            $gx.DrawString("$i", $font, [System.Drawing.Brushes]::DimGray, $x + $bw / 2 - 4, $h - 13)
            if (-not $hp -or -not $hp.Sent) { continue }
            $loss = 100.0 * ($hp.Sent - $hp.Recv) / $hp.Sent
            $col = if ($loss -ge 20) { [System.Drawing.Color]::FromArgb(210, 50, 50) } elseif ($loss -gt 0) { [System.Drawing.Color]::FromArgb(235, 160, 0) } else { [System.Drawing.Color]::FromArgb(50, 170, 80) }
            $bh = [int](($avgs[$i - 1] / $max) * ($h - 28))
            if ($hp.Recv -eq 0) { $bh = $h - 28 }      # no replies at all: full red bar
            $br = New-Object System.Drawing.SolidBrush $col
            $gx.FillRectangle($br, $x, $h - 15 - $bh, $bw, [math]::Max(2, $bh))
            $br.Dispose()
        }
        $font.Dispose()
    } catch { }
})

function Stop-LiveTrace { $script:Tr.Running = $false; $script:TrBtn.Text = 'Start'; $script:TrHost.Enabled = $true }
$script:TrBtn.Add_Click({
    if ($script:Tr.Running) { Stop-LiveTrace; $script:TrStatus.Text = 'Stopped.'; return }
    $h = $script:TrHost.Text.Trim()
    if (-not $h) { return }
    try { $ip = [WdNetProbe]::Resolve($h) } catch { $script:TrStatus.Text = "Cannot resolve '$h': $($_.Exception.GetBaseException().Message)"; return }
    $script:Tr = @{ Running = $true; Ip = $ip; Host = $h; Hops = @{}; MaxHop = 30; Found = $false; Pending = New-Object System.Collections.ArrayList; LastRound = [datetime]::MinValue; LastDraw = [datetime]::MinValue; Rounds = 0 }
    $script:TrList.Items.Clear()
    $script:TrBtn.Text = 'Stop'
    $script:TrHost.Enabled = $false
    $script:TrStatus.Text = "Finding the route to $h [$ip]..."
    $script:NtTimer.Start()
})

function Update-LiveTrace {
    $t = $script:Tr
    if (-not $t.Running) { return }
    foreach ($pd in @($t.Pending)) {
        if (-not $pd.Task.IsCompleted) { continue }
        [void]$t.Pending.Remove($pd)
        $r = $pd.Task.Result
        $n = $r.Ttl
        if ($n -gt $t.MaxHop) { continue }
        if (-not $t.Hops.ContainsKey($n)) { $t.Hops[$n] = @{ Sent = 0; Recv = 0; Sum = 0.0; Best = [double]::MaxValue; Worst = 0.0; Last = '*'; Addr = ''; Name = ''; DnsTask = $null } }
        $hp = $t.Hops[$n]
        $hp.Sent++
        if ($r.Status -eq 'Success' -or $r.Status -eq 'TtlExpired') {
            $ms = [double]$r.Ms
            $hp.Recv++; $hp.Sum += $ms; $hp.Last = "$([math]::Round($ms))"
            if ($ms -lt $hp.Best) { $hp.Best = $ms }
            if ($ms -gt $hp.Worst) { $hp.Worst = $ms }
            if ($r.Address -and $r.Address -ne $hp.Addr) { $hp.Addr = $r.Address; $hp.Name = ''; $hp.DnsTask = [WdNetProbe]::ReverseDns($r.Address) }
            if ($r.Status -eq 'Success' -and $n -lt $t.MaxHop) {
                # Destination reached at this hop: drop the hops beyond it
                $t.MaxHop = $n; $t.Found = $true
                foreach ($k in @($t.Hops.Keys)) { if ($k -gt $n) { $t.Hops.Remove($k) } }
            }
            if ($r.Status -eq 'Success') { $t.Found = $true }
        } else { $hp.Last = '*' }
        if ($hp.DnsTask -and $hp.DnsTask.IsCompleted) { $hp.Name = $hp.DnsTask.Result; $hp.DnsTask = $null }
    }
    foreach ($hp in $t.Hops.Values) { if ($hp.DnsTask -and $hp.DnsTask.IsCompleted) { $hp.Name = $hp.DnsTask.Result; $hp.DnsTask = $null } }

    # New round once the previous one has finished (at most once a second)
    if ($t.Pending.Count -eq 0 -and ([datetime]::Now - $t.LastRound).TotalSeconds -ge 1) {
        if ($t.Rounds -ge 1 -and -not $t.Found) {
            # Destination never answered: trim trailing silent hops so the list stays readable
            $last = 0; foreach ($k in $t.Hops.Keys) { if ($t.Hops[$k].Recv -gt 0 -and $k -gt $last) { $last = $k } }
            $t.MaxHop = [math]::Min(30, $last + 2)
            foreach ($k in @($t.Hops.Keys)) { if ($k -gt $t.MaxHop) { $t.Hops.Remove($k) } }
        }
        $t.Rounds++
        $t.LastRound = [datetime]::Now
        for ($i = 1; $i -le $t.MaxHop; $i++) { [void]$t.Pending.Add(@{ Task = [WdNetProbe]::Probe($t.Ip, $i, 2000) }) }
    }

    if (([datetime]::Now - $t.LastDraw).TotalMilliseconds -ge 500) {
        $t.LastDraw = [datetime]::Now
        $lv = $script:TrList
        $lv.BeginUpdate()
        while ($lv.Items.Count -gt $t.MaxHop) { $lv.Items.RemoveAt($lv.Items.Count - 1) }
        for ($i = 1; $i -le $t.MaxHop; $i++) {
            $hp = $t.Hops[$i]
            $vals = if ($hp -and $hp.Sent) {
                $loss = 100.0 * ($hp.Sent - $hp.Recv) / $hp.Sent
                $hostTxt = if ($hp.Name) { $hp.Name } elseif ($hp.Addr) { $hp.Addr } else { '* (no reply)' }
                @("$i", $hostTxt, ('{0:0}%' -f $loss), "$($hp.Sent)", $hp.Last,
                  $(if ($hp.Recv) { '{0:0}' -f ($hp.Sum / $hp.Recv) } else { '-' }),
                  $(if ($hp.Recv) { '{0:0}' -f $hp.Best } else { '-' }),
                  $(if ($hp.Recv) { '{0:0}' -f $hp.Worst } else { '-' }))
            } else { @("$i", '...', '', '', '', '', '', '') }
            if ($i -le $lv.Items.Count) {
                $item = $lv.Items[$i - 1]
                for ($c = 0; $c -lt $vals.Count; $c++) { if ($item.SubItems[$c].Text -ne $vals[$c]) { $item.SubItems[$c].Text = $vals[$c] } }
            } else { $item = $lv.Items.Add([System.Windows.Forms.ListViewItem]::new([string[]]$vals)) }
            if ($hp) { $item.ToolTipText = "Hop $i`r`n$($hp.Name)`r`n$($hp.Addr)" }
            $item.ForeColor = if ($hp -and $hp.Sent -and $hp.Recv -lt $hp.Sent) { [System.Drawing.Color]::FromArgb(190, 30, 30) } else { $script:ValueColor }
        }
        $lv.EndUpdate()
        $state = if ($t.Found) { "reached in $($t.MaxHop) hops" } else { 'destination not answering yet' }
        $script:TrStatus.Text = "$($t.Host) [$($t.Ip)]: $state, round $($t.Rounds). Loss only at a middle hop is usually harmless (router ignores probes)."
        $script:TrGraph.Invalidate()
    }
}

# ---------- Speed test ----------
$g = New-Group $page 'Speed Test' 6 596 404 262
$null = New-NtLabel $g 'Download' 4 20 80
$script:SpDown = New-Object System.Windows.Forms.TextBox
$script:SpDown.Text = 'https://speed.cloudflare.com/__down?bytes={bytes}'
$script:SpDown.Location = [System.Drawing.Point]::new(88, 21)
$script:SpDown.Size = [System.Drawing.Size]::new(308, 23)
$g.Controls.Add($script:SpDown)
$script:Tips.SetToolTip($script:SpDown, 'Any large file URL works (e.g. your ISP''s test file). {bytes} is replaced by the size to download.')
$null = New-NtLabel $g 'Upload' 4 48 80
$script:SpUp = New-Object System.Windows.Forms.TextBox
$script:SpUp.Text = 'https://speed.cloudflare.com/__up'
$script:SpUp.Location = [System.Drawing.Point]::new(88, 49)
$script:SpUp.Size = [System.Drawing.Size]::new(218, 23)
$g.Controls.Add($script:SpUp)
$script:Tips.SetToolTip($script:SpUp, 'Server that accepts an HTTP POST of random data. Leave empty to skip the upload test.')
$script:SpBtn = New-NtButton $g 'Start' 312 48 84 'Measures latency, then downloads for 10 s and uploads for 10 s. Uses about 100 - 1000 MB of data depending on your speed.'
$script:SpGraph = New-NtGraph $g 78 110
$script:SpResult = @{}
$x = 8
foreach ($k in @('Ping', 'Download', 'Upload')) {
    $null = New-NtLabel $g $(switch ($k) { 'Download' { 'Down' } 'Upload' { 'Up' } default { $k } }) $x 196 54
    $box = New-Object System.Windows.Forms.TextBox
    $box.ReadOnly = $true
    $box.BackColor = [System.Drawing.SystemColors]::Window
    $box.ForeColor = $script:ValueColor
    $box.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center
    $box.Font = [System.Drawing.Font]::new('Segoe UI', [single]9.5, [System.Drawing.FontStyle]::Bold)
    $box.Location = [System.Drawing.Point]::new($x + 56, 196)
    $box.Size = [System.Drawing.Size]::new(70, 23)
    $g.Controls.Add($box)
    $script:SpResult[$k] = $box
    $x += 130
}
$script:SpResult['Download'].ForeColor = [System.Drawing.Color]::FromArgb(0, 110, 200)
$script:SpResult['Upload'].ForeColor = [System.Drawing.Color]::FromArgb(140, 60, 180)
$script:SpStatus = New-Object System.Windows.Forms.Label
$script:SpStatus.ForeColor = [System.Drawing.Color]::Gray
$script:SpStatus.Location = [System.Drawing.Point]::new(8, 226)
$script:SpStatus.Size = [System.Drawing.Size]::new(388, 30)
$script:SpStatus.Text = 'Blue = download, purple = upload (Mbps). Default server: Cloudflare. Close other downloads first for a fair result.'
$g.Controls.Add($script:SpStatus)
$script:Sp = @{ Watching = $false; Down = New-Object 'System.Collections.Generic.List[double]'; Up = New-Object 'System.Collections.Generic.List[double]' }
$script:SpGraph.Add_Paint({
    param($c, $e)
    try {
        Show-LiveGraph $c $e.Graphics @(
            @{ Values = $script:Sp.Down; Color = [System.Drawing.Color]::FromArgb(0, 110, 200); Capacity = 40; Offset = 0 },
            @{ Values = $script:Sp.Up;   Color = [System.Drawing.Color]::FromArgb(140, 60, 180); Capacity = 40; Offset = $script:Sp.Down.Count }) 10 'Mbps'
    } catch { }
})
$script:SpBtn.Add_Click({
    if ([WdSpeedTest]::Running) { [WdSpeedTest]::Stop(); $script:SpStatus.Text = 'Stopping...'; return }
    $down = $script:SpDown.Text.Trim()
    if (-not $down) { return }
    $script:Sp = @{ Watching = $true; Phase = ''; LastBytes = 0; LastT = [datetime]::Now; Down = New-Object 'System.Collections.Generic.List[double]'; Up = New-Object 'System.Collections.Generic.List[double]' }
    foreach ($b in $script:SpResult.Values) { $b.Text = '' }
    [WdSpeedTest]::Start($down, $script:SpUp.Text.Trim(), 10)
    $script:SpBtn.Text = 'Stop'
    $script:SpStatus.Text = 'Measuring latency...'
    $script:NtTimer.Start()
})

function Update-SpeedTest {
    $s = $script:Sp
    if (-not $s.Watching) { return }
    $phase = [WdSpeedTest]::Phase
    if ($phase -ne $s.Phase) { $s.Phase = $phase; $s.LastBytes = 0; $s.LastT = [datetime]::Now; $s.First = $true }
    if ([WdSpeedTest]::LatencyMs -gt 0) { $script:SpResult['Ping'].Text = Format-Inv '{0:0} ms' ([WdSpeedTest]::LatencyMs) }
    if ($phase -eq 'Download' -or $phase -eq 'Upload') {
        $dt = ([datetime]::Now - $s.LastT).TotalSeconds
        if ($dt -ge 0.5) {
            $b = [WdSpeedTest]::Bytes
            $mbps = [math]::Max(0, ($b - $s.LastBytes) * 8 / $dt / 1e6)
            $s.LastBytes = $b; $s.LastT = [datetime]::Now
            if ($s.First) { $s.First = $false; return }      # first half-second is a start-up burst
            if ($phase -eq 'Download') { $s.Down.Add($mbps) } else { $s.Up.Add($mbps) }
            $script:SpResult[$phase].Text = Format-Inv '{0:0.0}' $mbps
            $script:SpStatus.Text = Format-Inv '{0}: {1:0.0} Mbps now, {2:0} s of 10' @($phase, $mbps, [WdSpeedTest]::PhaseSeconds)
            $script:SpGraph.Invalidate()
        }
    }
    if (-not [WdSpeedTest]::Running) {
        $s.Watching = $false
        $script:SpBtn.Text = 'Start'
        if ([WdSpeedTest]::DownMbps -gt 0) { $script:SpResult['Download'].Text = Format-Inv '{0:0.0} Mbps' ([WdSpeedTest]::DownMbps) }
        if ([WdSpeedTest]::UpMbps -gt 0) { $script:SpResult['Upload'].Text = Format-Inv '{0:0.0} Mbps' ([WdSpeedTest]::UpMbps) }
        elseif (-not $script:SpUp.Text.Trim()) { $script:SpResult['Upload'].Text = 'skipped' }
        $script:SpStatus.Text = if ([WdSpeedTest]::Error) { 'Error: ' + [WdSpeedTest]::Error }
            elseif ($phase -eq 'Stopped') { 'Stopped.' }
            else { Format-Inv 'Done: ping {0:0} ms, download {1:0.0} Mbps, upload {2:0.0} Mbps (average, first second skipped).' @([WdSpeedTest]::LatencyMs, [WdSpeedTest]::DownMbps, [WdSpeedTest]::UpMbps) }
        $script:SpGraph.Invalidate()
    }
}

# ---------- Network reset (repair fixes; each runs elevated via one UAC prompt) ----------
$g = New-Group $page 'Network Reset (fixes - most need administrator approval)' 6 864 404 292
$script:NrFixes = [ordered]@{
    'Flush DNS' = @{
        Tip = 'Clears the DNS cache and ARP table. Fixes "site not found" after DNS changes. No disconnect.'
        Confirm = 'Clear the DNS cache and ARP table?'
        Reboot = $false
        Body = @'
"> ipconfig /flushdns"; ipconfig /flushdns
"> arp -d *"; arp -d * 2>&1
"Done."
'@ }
    'Renew IP' = @{
        Tip = 'Releases and renews the DHCP address on all adapters, then flushes DNS. Disconnects for a few seconds.'
        Confirm = 'Release and renew the IP address? The network will drop for a few seconds.'
        Reboot = $false
        Body = @'
"> ipconfig /release"; ipconfig /release | Select-String 'Adapter|IPv4|error|cannot' | ForEach-Object { "  $_" }
"> ipconfig /renew";   ipconfig /renew   | Select-String 'Adapter|IPv4|Gateway|error|cannot' | ForEach-Object { "  $_" }
"> ipconfig /flushdns"; ipconfig /flushdns
"Done."
'@ }
    'Restart Adapter' = @{
        Tip = 'Disables and re-enables the adapter(s) used for the internet (the ones with a gateway). Disconnects for ~10 seconds.'
        Confirm = 'Restart the internet network adapter(s)? The network will drop for about 10 seconds.'
        Reboot = $false
        Body = @'
$names = @(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.InterfaceAlias })
if (-not $names) { "No connected adapter with a gateway found."; return }
foreach ($n in $names) { "> Restart-NetAdapter '$n'"; Restart-NetAdapter -Name $n -Confirm:$false; "  restarted" }
Start-Sleep 8
Get-NetAdapter -Name $names | ForEach-Object { "  {0}: {1}" -f $_.Name, $_.Status }
"Done."
'@ }
    'Reset Proxy' = @{
        Tip = 'Turns off the manual proxy for this user and resets the WinHTTP (system) proxy. Fixes "no internet" caused by a leftover or malware proxy.'
        Confirm = "Turn off this user's manual proxy and reset the system (WinHTTP) proxy?`r`n`r`nOnly do this if the PC is not meant to use a company proxy."
        Reboot = $false
        UserPart = $true
        Body = @'
"> netsh winhttp show proxy"; netsh winhttp show proxy | Where-Object { $_.Trim() } | ForEach-Object { "  $_" }
"> netsh winhttp reset proxy"; netsh winhttp reset proxy | Where-Object { $_.Trim() } | ForEach-Object { "  $_" }
"Done."
'@ }
    'Reset Winsock' = @{
        Tip = 'Resets the Winsock catalog (netsh winsock reset). Fixes broken sockets left by VPNs, antivirus or malware. Needs a restart.'
        Confirm = 'Reset Winsock? Some VPN or security software may need to be reinstalled afterwards. A restart is needed.'
        Reboot = $true
        Body = @'
"> netsh winsock reset"; netsh winsock reset | Where-Object { $_.Trim() } | ForEach-Object { "  $_" }
"Restart the PC to finish."
'@ }
    'Reset TCP/IP' = @{
        Tip = 'Resets the TCP/IP stack for IPv4 and IPv6 (netsh int ip reset). Static IP settings are kept by Windows but check them afterwards. Needs a restart.'
        Confirm = 'Reset the TCP/IP stack (IPv4 and IPv6)? A restart is needed. If this PC uses a static IP, note its settings first.'
        Reboot = $true
        Body = @'
"> netsh int ip reset";   netsh int ip reset   | Where-Object { $_.Trim() } | Select-Object -Last 3 | ForEach-Object { "  $_" }
"> netsh int ipv6 reset"; netsh int ipv6 reset | Where-Object { $_.Trim() } | Select-Object -Last 3 | ForEach-Object { "  $_" }
"Restart the PC to finish."
'@ }
    'Full Reset' = @{
        Tip = 'Everything: flush DNS, release IP, reset Winsock, reset TCP/IP, reset WinHTTP proxy, renew IP. Needs a restart.'
        Confirm = "Run a FULL network reset?`r`n`r`n- flush DNS and ARP`r`n- release / renew IP`r`n- reset Winsock`r`n- reset TCP/IP (IPv4 + IPv6)`r`n- reset the WinHTTP proxy`r`n`r`nThe network will drop and a restart is needed. VPN software may need reinstalling."
        Reboot = $true
        Body = @'
"> ipconfig /flushdns"; ipconfig /flushdns | Where-Object { $_.Trim() } | ForEach-Object { "  $_" }
"> arp -d *"; arp -d * 2>&1
"> ipconfig /release"; ipconfig /release | Out-Null; "  released"
"> netsh winsock reset"; netsh winsock reset | Where-Object { $_.Trim() } | Select-Object -First 1 | ForEach-Object { "  $_" }
"> netsh int ip reset"; netsh int ip reset | Where-Object { $_.Trim() } | Select-Object -Last 1 | ForEach-Object { "  $_" }
"> netsh int ipv6 reset"; netsh int ipv6 reset | Where-Object { $_.Trim() } | Select-Object -Last 1 | ForEach-Object { "  $_" }
"> netsh winhttp reset proxy"; netsh winhttp reset proxy | Where-Object { $_.Trim() } | ForEach-Object { "  $_" }
"> ipconfig /renew"; ipconfig /renew | Select-String 'IPv4|Gateway' | ForEach-Object { "  $_" }
"Restart the PC to finish."
'@ }
}

$script:NrButtons = @()
$i = 0
foreach ($name in $script:NrFixes.Keys) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $name
    $b.Location = [System.Drawing.Point]::new(6 + ($i % 4) * 98, 20 + [math]::Floor($i / 4) * 30)
    $b.Size = [System.Drawing.Size]::new(94, 26)
    $b.Tag = $name
    $script:Tips.SetToolTip($b, $script:NrFixes[$name].Tip)
    $b.Add_Click({ Start-NetFix $this.Tag })
    $g.Controls.Add($b)
    $script:NrButtons += $b
    $i++
}
$bWinReset = New-Object System.Windows.Forms.Button
$bWinReset.Text = 'Windows reset...'
$bWinReset.Location = [System.Drawing.Point]::new(6 + 3 * 98, 50)
$bWinReset.Size = [System.Drawing.Size]::new(94, 26)
$script:Tips.SetToolTip($bWinReset, 'Opens Windows'' own "Network reset" (Settings > Network > Advanced). It also removes and reinstalls every network adapter - the last resort.')
$bWinReset.Add_Click({ try { Start-Process 'ms-settings:network-advancedsettings' } catch { Start-Process 'ms-settings:network' } })
$g.Controls.Add($bWinReset)

$script:NrOutput = New-Object System.Windows.Forms.TextBox
$script:NrOutput.Multiline = $true
$script:NrOutput.ReadOnly = $true
$script:NrOutput.ScrollBars = [System.Windows.Forms.ScrollBars]::Both
$script:NrOutput.WordWrap = $false
$script:NrOutput.BackColor = [System.Drawing.Color]::White
$script:NrOutput.Font = [System.Drawing.Font]::new('Consolas', [single]8.5)
$script:NrOutput.Location = [System.Drawing.Point]::new(6, 84)
$script:NrOutput.Size = [System.Drawing.Size]::new(392, 168)
$script:NrOutput.Text = "Try the fixes in order: Flush DNS -> Renew IP -> Restart Adapter -> Reset Proxy -> Reset Winsock / TCP/IP -> Full Reset.`r`nRun the Live Traceroute or Continuous Ping above afterwards to check."
$g.Controls.Add($script:NrOutput)
$script:NrStatus = New-Object System.Windows.Forms.Label
$script:NrStatus.ForeColor = [System.Drawing.Color]::Gray
$script:NrStatus.Location = [System.Drawing.Point]::new(6, 260)
$script:NrStatus.Size = [System.Drawing.Size]::new(200, 26)
$script:NrStatus.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$script:NrStatus.Text = if (Test-IsAdmin) { 'Running as administrator.' } else { 'Windows will ask for admin approval.' }
$g.Controls.Add($script:NrStatus)
$script:NrRestart = New-NtButton $g 'Restart PC...' 212 260 96 'Restarts the computer to finish Winsock / TCP/IP resets.'
$script:NrRestart.Visible = $false
$script:NrRestart.Add_Click({
    $a = [System.Windows.Forms.MessageBox]::Show('Restart the computer now? Save your work in other programs first.', $script:ToolShortName,
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question, [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($a -eq 'Yes') { & "$env:SystemRoot\System32\shutdown.exe" /r /t 15 /c "WinDoct: restarting to finish the network reset" }
})
$nrCopy = New-NtButton $g 'Copy' 312 260 86 'Copies the fix output to the clipboard.'
$nrCopy.Add_Click({ try { [System.Windows.Forms.Clipboard]::SetText($script:NrOutput.Text) } catch { } })

$script:Nr = $null
$script:NrTimer = New-Object System.Windows.Forms.Timer
$script:NrTimer.Interval = 500
$script:NrTimer.Add_Tick({
    $r = $script:Nr
    if (-not $r) { $script:NrTimer.Stop(); return }
    $txt = if (Test-Path $r.Log) { (Get-Content $r.Log -Raw -ErrorAction SilentlyContinue) } else { '' }
    $head = ($r.Header -join "`r`n")
    if ($txt) { $script:NrOutput.Text = $head + "`r`n" + $txt.TrimEnd() }
    if ($r.Proc.HasExited) {
        $script:NrTimer.Stop()
        $script:Nr = $null
        foreach ($b in $script:NrButtons) { $b.Enabled = $true }
        if (-not $txt) { $script:NrOutput.Text = $head + "`r`n(no output - the fix may have been blocked)" }
        $script:NrStatus.Text = "$($r.Name) finished at $(Get-Date -Format 'HH:mm:ss')."
        if ($r.Reboot) { $script:NrRestart.Visible = $true; $script:NrStatus.Text = "$($r.Name) done - restart needed." }
        Remove-Item $r.Log, $r.Script -ErrorAction SilentlyContinue
        $script:NrOutput.SelectionStart = $script:NrOutput.TextLength; $script:NrOutput.ScrollToCaret()
    }
})

function Start-NetFix([string]$Name) {
    if ($script:Nr) { return }
    $fix = $script:NrFixes[$Name]
    $ans = [System.Windows.Forms.MessageBox]::Show($fix.Confirm, "$($script:ToolShortName) - $Name",
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning, [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($ans -ne 'Yes') { return }

    $header = New-Object System.Collections.Generic.List[string]
    $header.Add("=== $Name - $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ===")
    if ($fix.UserPart) {
        # The per-user proxy lives in this user's registry hive: change it here, not in the elevated process
        try {
            $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
            $cur = Get-ItemProperty $key -ErrorAction Stop
            $header.Add(("> User proxy was: {0} {1}" -f $(if ($cur.ProxyEnable -eq 1) { 'ON' } else { 'off' }), $cur.ProxyServer))
            if ($cur.ProxyEnable -eq 1) { Set-ItemProperty $key -Name ProxyEnable -Value 0; $header.Add('  user proxy turned off') }
            if ($cur.AutoConfigURL) { $header.Add("  note: an automatic proxy script is set ($($cur.AutoConfigURL)) - left unchanged") }
        } catch { $header.Add("  could not read the user proxy: $($_.Exception.Message)") }
    }

    $tmp = [IO.Path]::GetTempPath()
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $log = Join-Path $tmp "windoct-fix-$id.log"
    $ps1 = Join-Path $tmp "windoct-fix-$id.ps1"
    $wrapped = "`$ErrorActionPreference = 'Continue'`r`n& {`r`n$($fix.Body)`r`n} *>&1 | ForEach-Object { if (`$_ -is [System.Management.Automation.ErrorRecord]) { `$_.Exception.Message } else { `"`$_`" } } | Where-Object { `$_ -and `$_ -ne 'System.Management.Automation.RemoteException' } | Out-File -FilePath '$log' -Encoding utf8 -Width 300"
    [IO.File]::WriteAllText($ps1, $wrapped, (New-Object System.Text.UTF8Encoding $true))
    $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$ps1`"")
    try {
        $proc = if (Test-IsAdmin) { Start-Process powershell.exe -ArgumentList $psArgs -WindowStyle Hidden -PassThru }
                else { Start-Process powershell.exe -ArgumentList $psArgs -Verb RunAs -WindowStyle Hidden -PassThru }
    } catch {
        Remove-Item $ps1 -ErrorAction SilentlyContinue
        $header.Add('Cancelled - administrator approval was not given.')
        $script:NrOutput.Text = $header -join "`r`n"
        return
    }
    foreach ($b in $script:NrButtons) { $b.Enabled = $false }
    $script:NrStatus.Text = "Running $Name..."
    $script:NrOutput.Text = ($header -join "`r`n") + "`r`nRunning..."
    $script:Nr = @{ Name = $Name; Proc = $proc; Log = $log; Script = $ps1; Reboot = $fix.Reboot; Header = $header }
    $script:NrTimer.Start()
}

# One fast timer drives all three tools; it stops itself when nothing is running
$script:NtTimer = New-Object System.Windows.Forms.Timer
$script:NtTimer.Interval = 100
$script:NtTimer.Add_Tick({
    try { Update-ContinuousPing } catch { }
    try { Update-LiveTrace } catch { }
    try { Update-SpeedTest } catch { }
    if (-not $script:Pg.Running -and -not $script:Tr.Running -and -not $script:Sp.Watching) { $script:NtTimer.Stop() }
})

if (-not $script:NetToolsAvailable) {
    foreach ($b in @($script:PgBtn, $script:TrBtn, $script:SpBtn)) { $b.Enabled = $false }
    $script:PgStats.Text = "Network tools are not available: $($script:NetToolsError)"
}

# ---- OS tab: operating system + Windows licence ----
$page = New-Tab 'OS'
$osKeys = @('Edition', 'Version', 'Build', 'Architecture', 'Installed', 'Last Boot', 'Uptime', 'Computer Name', 'User', 'Registered To', 'Language', 'Time Zone', 'Windows Folder')
$osBoxes = New-InfoGroup $page 'Operating System' 6 4 404 $osKeys
Set-InfoValues $osBoxes $script:Data.Os
Register-Live 'Uptime' $osBoxes['Uptime']
$y = 4 + 24 + $osKeys.Count * 26 + 6

$licKeys = @('Windows', 'Edition ID', 'Licence Name', 'Channel', 'Status', 'Activation', 'Partial Key', 'Firmware Key', 'Uses OEM Key', 'Product ID', 'KMS Server', 'Evaluation Ends')
$licBoxes = New-InfoGroup $page 'Windows Licence' 6 $y 404 $licKeys
Set-InfoValues $licBoxes $script:Data.Licence
$script:Tips.SetToolTip($licBoxes['Channel'], 'Retail = bought separately, OEM = came with the PC, Volume = company licence (MAK or KMS).')
$script:Tips.SetToolTip($licBoxes['Firmware Key'], 'Product key the PC maker stored in the BIOS/UEFI (masked).')
$script:Tips.SetToolTip($licBoxes['Activation'], 'KMS clients renew every 180 days; retail/OEM/MAK activation is permanent.')
$y += 24 + $licKeys.Count * 26 + 6
$licNote = New-Object System.Windows.Forms.Label
$licNote.Text = 'Product keys are masked - only the last 5 characters are shown. For full details run: slmgr /dlv'
$licNote.ForeColor = [System.Drawing.Color]::Gray
$licNote.Location = [System.Drawing.Point]::new(8, $y)
$licNote.Size = [System.Drawing.Size]::new(400, 36)
$page.Controls.Add($licNote)

# ---- Security tab (scrolls) ----
$page = New-Tab 'Security'
$page.AutoScroll = $true
$sec = $script:Data.Security
$gw = 386   # leaves room for the scroll bar

$banner = New-Object System.Windows.Forms.Label
$banner.Location = [System.Drawing.Point]::new(6, 6)
$banner.Size = [System.Drawing.Size]::new($gw, 40)
$banner.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$banner.Padding = New-Object System.Windows.Forms.Padding(6, 0, 6, 0)
$banner.AutoEllipsis = $true
$banner.Font = [System.Drawing.Font]::new('Segoe UI', [single]9, [System.Drawing.FontStyle]::Bold)
if ($sec.Warnings.Count) {
    $banner.BackColor = [System.Drawing.Color]::FromArgb(255, 236, 204)
    $banner.ForeColor = [System.Drawing.Color]::FromArgb(150, 60, 0)
    $banner.Text = 'Attention: ' + ($sec.Warnings -join '; ')
    $script:Tips.SetToolTip($banner, ($sec.Warnings -join "`r`n"))
} else {
    $banner.BackColor = [System.Drawing.Color]::FromArgb(220, 242, 220)
    $banner.ForeColor = [System.Drawing.Color]::FromArgb(0, 100, 0)
    $banner.Text = 'No security problems found.'
}
$page.Controls.Add($banner)

$defBoxes = New-InfoGroup $page 'Microsoft Defender' 6 52 $gw @('Antivirus', 'Real-time Protection', 'Running Mode', 'Tamper Protection', 'Engine / Client', 'Signatures', 'Signatures Updated', 'Last Quick Scan', 'Last Full Scan') 130
Set-InfoValues $defBoxes $sec.Defender
$script:Tips.SetToolTip($defBoxes['Running Mode'], 'Passive Mode = another antivirus is the main one and Defender only scans on demand.')
$sysBoxes = New-InfoGroup $page 'Firewall & System' 6 316 $gw @('Domain Profile', 'Private Profile', 'Public Profile', 'UAC', 'Secure Boot', 'Smart App Control') 130
Set-InfoValues $sysBoxes $sec.System
$script:Tips.SetToolTip($sysBoxes['Smart App Control'], 'Blocks untrusted or unsigned apps (Windows 11). Evaluation = Windows is still deciding whether to turn it on. n/a = not supported on this PC.')

# Smart App Control: shrink the value box and put a button beside it that opens
# Windows Security's own SAC page (the supported way to turn it on or off).
$script:SacBox = $sysBoxes['Smart App Control']
$script:SacBox.Width -= 86
$btnSac = New-Object System.Windows.Forms.Button
$btnSac.Text = 'On / Off...'
$btnSac.Location = [System.Drawing.Point]::new($script:SacBox.Right + 4, $script:SacBox.Top - 1)
$btnSac.Size = [System.Drawing.Size]::new(82, 25)
$script:SacBox.Parent.Controls.Add($btnSac)
$script:SacBox.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Left, Right'
$btnSac.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Right'
$script:Tips.SetToolTip($btnSac, 'Opens Windows Security > Smart App Control, where you can turn it on or off. The status here updates when you come back.')
if ($sec.System['Smart App Control'] -eq 'n/a') { $btnSac.Enabled = $false }
$btnSac.Add_Click({
    try { Start-Process 'windowsdefender://smartapp/' }
    catch {
        try { Start-Process 'windowsdefender://' }
        catch { [void][System.Windows.Forms.MessageBox]::Show("Could not open Windows Security: $($_.Exception.Message)", $script:ToolShortName) }
    }
})

$emptyProducts = if ($script:SecurityCenterAvailable) { 'None reported' } else { 'Security Center not available (Windows Server)' }
$y = New-ListGroup $page 'Antivirus / Firewall Products (Security Center)' 6 502 $gw @('Type', 'Product', 'State', 'Definitions') @(70, 160, 55, 80) $sec.Products $emptyProducts
$y = New-ListGroup $page 'BitLocker' 6 $y $gw @('Drive', 'Size', 'Protection', 'Encryption', 'Method') @(44, 62, 78, 104, 78) $sec.BitLocker 'No drives found'
if (-not $sec.IsAdmin) {
    $blNote = New-Object System.Windows.Forms.Label
    $blNote.Text = 'Run as administrator to see the BitLocker encryption method and progress.'
    $blNote.ForeColor = [System.Drawing.Color]::Gray
    $blNote.Location = [System.Drawing.Point]::new(8, $y)
    $blNote.Size = [System.Drawing.Size]::new($gw, 20)
    $page.Controls.Add($blNote)
}

# ---- Health tab (Windows Update, crashes, devices, all problems) ----
$page = New-Tab 'Health'
$warn = @($script:Data.Warnings)
$banner2 = New-Object System.Windows.Forms.Label
$banner2.Location = [System.Drawing.Point]::new(6, 4)
$banner2.Padding = New-Object System.Windows.Forms.Padding(6, 4, 6, 4)
$banner2.Font = [System.Drawing.Font]::new('Segoe UI', [single]9, [System.Drawing.FontStyle]::Bold)
if ($warn.Count) {
    $shown = @($warn | Select-Object -First 8)
    $lines = @($shown | ForEach-Object { "- $_" })
    if ($warn.Count -gt 8) { $lines += "- ... and $($warn.Count - 8) more (see the report)" }
    $banner2.Text = "$($warn.Count) problem(s) found:`r`n" + ($lines -join "`r`n")
    $banner2.BackColor = [System.Drawing.Color]::FromArgb(255, 236, 204)
    $banner2.ForeColor = [System.Drawing.Color]::FromArgb(150, 60, 0)
    $banner2.Size = [System.Drawing.Size]::new(404, 26 + 16 * $lines.Count)
} else {
    $banner2.Text = 'No problems found - updates, crashes, devices, storage and security all look fine.'
    $banner2.BackColor = [System.Drawing.Color]::FromArgb(220, 242, 220)
    $banner2.ForeColor = [System.Drawing.Color]::FromArgb(0, 100, 0)
    $banner2.Size = [System.Drawing.Size]::new(404, 40)
}
$page.Controls.Add($banner2)
$y = 4 + $banner2.Height + 6

$updKeys = @('Last Update', 'Installed On', 'Days Since Update', 'Last Check', 'Last Failed', 'Pending Reboot', 'Pending Updates')
$script:UpdBoxes = New-InfoGroup $page 'Windows Update' 6 $y 404 $updKeys 116
Set-InfoValues $script:UpdBoxes $script:Data.Updates.Info
$y += 24 + $updKeys.Count * 26 + 4
$script:BtnUpdCheck = New-Object System.Windows.Forms.Button
$script:BtnUpdCheck.Text = 'Check for updates'
$script:BtnUpdCheck.Location = [System.Drawing.Point]::new(6, $y)
$script:BtnUpdCheck.Size = [System.Drawing.Size]::new(130, 26)
$script:Tips.SetToolTip($script:BtnUpdCheck, 'Asks Windows Update which updates are waiting. Can take a minute; nothing is installed.')
$page.Controls.Add($script:BtnUpdCheck)
$script:BtnUpdCheck.Add_Click({
    $script:BtnUpdCheck.Enabled = $false
    $script:UpdBoxes['Pending Updates'].Text = 'Checking with Windows Update...'
    Start-AsyncTask $script:UpdateCheckScript @() {
        param($out, $err)
        $count = $null
        $titles = @()
        foreach ($line in ($out -split "`r?`n")) {
            if ($line -match '^COUNT=(\d+)') { $count = [int]$matches[1] }
            elseif ($line -match '^TITLE=(.+)$') { $titles += $matches[1] }
        }
        $text = if ($null -ne $count) {
            if ($count -eq 0) { 'None - up to date' } else { "$count waiting (hover for the list)" }
        } else { 'Check failed: ' + $(if ($err) { $err } else { 'no answer from Windows Update' }) }
        $script:UpdBoxes['Pending Updates'].Text = $text
        $script:Tips.SetToolTip($script:UpdBoxes['Pending Updates'], (($titles | ForEach-Object { "- $_" }) -join "`r`n"))
        $script:Data.Updates.Info['Pending Updates'] = $text + $(if ($titles.Count) { ': ' + ($titles -join '; ') } else { '' })
        $script:BtnUpdCheck.Enabled = $true
    }
})
$y += 32
$y = New-ListGroup $page 'Recent Updates (red = failed)' 6 $y 404 @('Date', 'Result', 'Title') @(74, 70, 248) @($script:Data.Updates.History | Select-Object -First 12) 'No update history found'

$hlKeys = @('Last Boot', 'Days Since Restart', 'Blue Screens (30 days)', 'Unexpected Shutdowns', 'App Crashes (30 days)', 'Problem Devices')
$hlBoxes = New-InfoGroup $page 'System Health' 6 $y 404 $hlKeys 140
Set-InfoValues $hlBoxes $script:Data.Health.Info
$y += 24 + $hlKeys.Count * 26 + 6
$y = New-ListGroup $page 'Crashes and Shutdowns (last 30 days)' 6 $y 404 @('Date', 'Type', 'Details') @(100, 104, 188) @($script:Data.Health.Events | Select-Object -First 15) 'None - no crashes in the last 30 days'
$y = New-ListGroup $page 'Devices With Problems (like Device Manager)' 6 $y 404 @('Device', 'Code', 'Problem') @(200, 40, 152) $script:Data.Health.Devices 'None - all devices are working'

# ---- Users tab ----
$page = New-Tab 'Users'
$ud = $script:Data.Users
$curBoxes = New-InfoGroup $page 'Current User' 6 4 404 @('User', 'Account Type', 'Running Elevated', 'SID', 'Profile Path', 'Logon Server', 'Domain / Workgroup', 'Entra ID Joined') 120
Set-InfoValues $curBoxes $ud.Current
$script:Tips.SetToolTip($curBoxes['Account Type'], 'Administrator = member of the local Administrators group (even if not running elevated).')
$noSessions = if ($script:QuserAvailable) { 'No sessions reported' } else { 'Not available on this Windows edition (no quser)' }
$y = New-ListGroup $page 'Signed-in Sessions' 6 242 404 @('User', 'Session', 'ID', 'State', 'Idle', 'Logon Time') @(100, 76, 30, 56, 40, 90) $ud.Sessions $noSessions
$y = New-ListGroup $page 'Local User Accounts' 6 $y 404 @('User', 'Enabled', 'Admin', 'Last Logon', 'Password Age') @(100, 54, 46, 106, 86) $ud.LocalUsers 'None found'
$y = New-ListGroup $page 'Local Groups (hover a row for all members)' 6 $y 404 @('Group', 'Count', 'Members') @(140, 44, 208) $ud.Groups 'None found'

# ---- Battery tab ----
$page = New-Tab 'Battery'
$script:BatPage = $page
$bat = $script:Data.Battery
if (-not $bat.Present) {
    $null = New-InfoGroup $page 'Battery' 6 4 404 @('Battery') 80
    ($page.Controls[0].Controls | Where-Object { $_ -is [System.Windows.Forms.TextBox] }).Text = $bat.Info['Battery']
} else {
    # Big charge gauge
    $script:BatGauge = New-Object System.Windows.Forms.PictureBox
    $script:BatGauge.Location = [System.Drawing.Point]::new(6, 6)
    $script:BatGauge.Size = [System.Drawing.Size]::new(404, 44)
    $script:BatPct = 0
    $script:BatCharging = $false
    $script:BatGauge.Add_Paint({
        param($s, $e)
        $gx = $e.Graphics
        $gx.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $w = $s.ClientSize.Width - 10; $h = $s.ClientSize.Height - 2
        $gx.DrawRectangle([System.Drawing.Pens]::DimGray, 0, 0, $w, $h)                       # body
        $gx.FillRectangle([System.Drawing.Brushes]::DimGray, $w + 1, [int]($h * 0.3), 7, [int]($h * 0.4))   # terminal
        $col = if ($script:BatPct -le 15) { [System.Drawing.Color]::FromArgb(210, 40, 40) } elseif ($script:BatPct -le 35) { [System.Drawing.Color]::FromArgb(230, 160, 0) } else { [System.Drawing.Color]::FromArgb(40, 170, 70) }
        $br = New-Object System.Drawing.SolidBrush $col
        $fillW = [int](($w - 4) * $script:BatPct / 100)
        if ($fillW -gt 0) { $gx.FillRectangle($br, 3, 3, $fillW, $h - 5) }
        $br.Dispose()
        $txt = "$($script:BatPct) %" + $(if ($script:BatCharging) { '  (charging)' } else { '' })
        $f = [System.Drawing.Font]::new('Segoe UI', [single]13, [System.Drawing.FontStyle]::Bold)
        $sf = New-Object System.Drawing.StringFormat
        $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
        $gx.DrawString($txt, $f, [System.Drawing.Brushes]::Black, [System.Drawing.RectangleF]::new(0, 0, $w, $h), $sf)
        $f.Dispose()
    })
    $page.Controls.Add($script:BatGauge)

    $script:BatLiveBoxes = New-InfoGroup $page 'Status (updates every 5 seconds)' 6 56 404 @('Status', 'Power Source', 'Remaining', 'Power Rate', 'Voltage', 'Time') 120
    $infoKeys = @('Name', 'Manufacturer', 'Chemistry', 'Design Capacity', 'Full Charge Capacity', 'Health', 'Wear', 'Cycle Count', 'Power Plan')
    $batInfoBoxes = New-InfoGroup $page 'Battery Health' 6 (56 + 24 + 6 * 26 + 6) 404 $infoKeys 120
    Set-InfoValues $batInfoBoxes $bat.Info
    $script:Tips.SetToolTip($batInfoBoxes['Health'], 'Full charge capacity compared with the capacity the battery had when new. Below about 80% you will notice shorter battery life; below 60% consider replacing it.')
    $script:Tips.SetToolTip($batInfoBoxes['Cycle Count'], 'Number of full charge cycles. Most laptop batteries are rated for 300 - 1000 cycles.')
    if ($null -ne $bat.HealthPct) {
        $batInfoBoxes['Health'].ForeColor = if ($bat.HealthPct -lt 60) { [System.Drawing.Color]::FromArgb(190, 30, 30) } elseif ($bat.HealthPct -lt 80) { [System.Drawing.Color]::FromArgb(180, 110, 0) } else { [System.Drawing.Color]::FromArgb(0, 120, 0) }
    }

    $by = 56 + 24 + 6 * 26 + 6 + 24 + $infoKeys.Count * 26 + 6
    $btnBatReport = New-Object System.Windows.Forms.Button
    $btnBatReport.Text = 'Full battery report'
    $btnBatReport.Location = [System.Drawing.Point]::new(6, $by)
    $btnBatReport.Size = [System.Drawing.Size]::new(130, 26)
    $script:Tips.SetToolTip($btnBatReport, 'Creates the Windows battery report (powercfg /batteryreport): capacity history, usage and life estimates. Opens in your browser.')
    $btnBatReport.Add_Click({
        $html = Join-Path ([IO.Path]::GetTempPath()) 'WinDoct-battery-report.html'
        try {
            & "$env:SystemRoot\System32\powercfg.exe" /batteryreport /output $html 2>$null | Out-Null
            if (Test-Path $html) { Start-Process $html } else { throw 'powercfg did not create the report.' }
        } catch { [void][System.Windows.Forms.MessageBox]::Show("Could not create the battery report: $($_.Exception.Message)", $script:ToolShortName) }
    })
    $page.Controls.Add($btnBatReport)
    $btnPower = New-Object System.Windows.Forms.Button
    $btnPower.Text = 'Power settings'
    $btnPower.Location = [System.Drawing.Point]::new(142, $by)
    $btnPower.Size = [System.Drawing.Size]::new(110, 26)
    $btnPower.Add_Click({ Start-Process 'ms-settings:powersleep' })
    $page.Controls.Add($btnPower)
    $btnSaver = New-Object System.Windows.Forms.Button
    $btnSaver.Text = 'Battery saver'
    $btnSaver.Location = [System.Drawing.Point]::new(258, $by)
    $btnSaver.Size = [System.Drawing.Size]::new(110, 26)
    $btnSaver.Add_Click({ Start-Process 'ms-settings:batterysaver' })
    $page.Controls.Add($btnSaver)

    function Update-BatteryLive {
        try {
            $live = Get-BatteryLive $script:Data.Battery.FullCapacity
            Set-InfoValues $script:BatLiveBoxes $live
            $script:BatPct = $live['_pct']
            $script:BatCharging = $live['Status'] -eq 'Charging'
            $script:BatGauge.Invalidate()
        } catch { }
    }
    $script:BatTimer = New-Object System.Windows.Forms.Timer
    $script:BatTimer.Interval = 5000
    $script:BatTimer.Add_Tick({ if ($script:Tabs.SelectedTab -eq $script:BatPage) { Update-BatteryLive } })
    $tabs.Add_SelectedIndexChanged({ if ($script:Tabs.SelectedTab -eq $script:BatPage) { Update-BatteryLive } })
    Update-BatteryLive
    $script:BatTimer.Start()
}

# ---- Sound tab: speaker test, microphone test ----
$page = New-Tab 'Sound'
$script:SoundPlayer = $null
function Invoke-Wav([byte[]]$Wav) {
    if (-not $Wav) { return }
    try {
        if ($script:SoundPlayer) { $script:SoundPlayer.Stop(); $script:SoundPlayer.Dispose() }
        $script:SoundPlayer = New-Object System.Media.SoundPlayer (New-Object System.IO.MemoryStream (, $Wav))
        $script:SoundPlayer.Play()
    } catch { [void][System.Windows.Forms.MessageBox]::Show("Could not play sound: $($_.Exception.Message)", $script:ToolShortName) }
}
function New-SoundButton($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W, [scriptblock]$OnClick, [string]$Tip) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.Location = [System.Drawing.Point]::new($X, $Y)
    $b.Size = [System.Drawing.Size]::new($W, 26)
    $b.Add_Click($OnClick)
    if ($Tip) { $script:Tips.SetToolTip($b, $Tip) }
    $Parent.Controls.Add($b)
    return $b
}
$outDevs = if ($script:AudioAvailable) { @([PcInfoAudio]::OutputDevices()) } else { @() }
$inDevs  = if ($script:AudioAvailable) { @([PcInfoAudio]::InputDevices()) } else { @() }

# Speakers
$g = New-Group $page 'Speakers / Headphones' 6 4 418 140
$null = New-Field $g 'Devices' 6 20 70 326 $(if ($outDevs.Count) { $outDevs -join '; ' } else { 'No playback device found' }) -Tip 'Playback devices Windows reports. The test plays on the default device.'
$lblTone = New-Object System.Windows.Forms.Label
$lblTone.Text = 'Tone'
$lblTone.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
$lblTone.Location = [System.Drawing.Point]::new(6, 50)
$lblTone.Size = [System.Drawing.Size]::new(70, 23)
$g.Controls.Add($lblTone)
$script:ToneFreq = New-Object System.Windows.Forms.ComboBox
$script:ToneFreq.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
[void]$script:ToneFreq.Items.AddRange(@('100 Hz (bass)', '440 Hz', '1000 Hz', '5000 Hz', '10000 Hz (treble)'))
$script:ToneFreq.SelectedIndex = 1
$script:ToneFreq.Location = [System.Drawing.Point]::new(80, 51)
$script:ToneFreq.Size = [System.Drawing.Size]::new(130, 23)
$g.Controls.Add($script:ToneFreq)
$playTone = { param([int]$Ch) Invoke-Wav ([PcInfoAudio]::MakeTone([double](($script:ToneFreq.SelectedItem -split ' ')[0]), 1.5, $Ch)) }
$sb1 = New-SoundButton $g 'Left'  80 82 100 { & $playTone 1 } 'Plays the tone only on the left speaker.'
$sb2 = New-SoundButton $g 'Both' 186 82 100 { & $playTone 0 } 'Plays the tone on both speakers.'
$sb3 = New-SoundButton $g 'Right' 292 82 100 { & $playTone 2 } 'Plays the tone only on the right speaker.'
$hint = New-Object System.Windows.Forms.Label
$hint.Text = 'You should hear the tone only from the side you pick. Turn the volume down first.'
$hint.ForeColor = [System.Drawing.Color]::Gray
$hint.Location = [System.Drawing.Point]::new(10, 114)
$hint.Size = [System.Drawing.Size]::new(400, 20)
$g.Controls.Add($hint)

# Microphone
$g = New-Group $page 'Microphone' 6 150 418 196
$null = New-Field $g 'Devices' 6 20 70 326 $(if ($inDevs.Count) { $inDevs -join '; ' } else { 'No recording device found' }) -Tip 'Recording devices Windows reports. The test uses the default device.'
$lblLvl = New-Object System.Windows.Forms.Label
$lblLvl.Text = 'Level'
$lblLvl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
$lblLvl.Location = [System.Drawing.Point]::new(6, 50)
$lblLvl.Size = [System.Drawing.Size]::new(70, 23)
$g.Controls.Add($lblLvl)
$script:MicMeter = New-Object System.Windows.Forms.PictureBox
$script:MicMeter.Location = [System.Drawing.Point]::new(80, 52)
$script:MicMeter.Size = [System.Drawing.Size]::new(270, 20)
$script:MicMeter.BackColor = [System.Drawing.Color]::FromArgb(235, 235, 235)
$script:MicMeter.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
$script:MicLevel = 0.0
$script:MicPeakHold = 0.0
$script:MicMeter.Add_Paint({
    param($s, $e)
    $w = $s.ClientSize.Width; $h = $s.ClientSize.Height
    $fill = [int]($w * $script:MicLevel)
    if ($fill -gt 0) {
        $col = if ($script:MicLevel -gt 0.9) { [System.Drawing.Color]::FromArgb(210, 40, 40) } elseif ($script:MicLevel -gt 0.6) { [System.Drawing.Color]::FromArgb(230, 170, 0) } else { [System.Drawing.Color]::FromArgb(40, 170, 70) }
        $br = New-Object System.Drawing.SolidBrush $col
        $e.Graphics.FillRectangle($br, 0, 0, $fill, $h)
        $br.Dispose()
    }
    $px = [int]($w * $script:MicPeakHold)
    if ($px -gt 1) { $e.Graphics.DrawLine([System.Drawing.Pens]::Black, $px - 1, 0, $px - 1, $h) }
})
$g.Controls.Add($script:MicMeter)
$script:MicPct = New-Object System.Windows.Forms.Label
$script:MicPct.Text = '-'
$script:MicPct.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$script:MicPct.Location = [System.Drawing.Point]::new(354, 50)
$script:MicPct.Size = [System.Drawing.Size]::new(56, 23)
$g.Controls.Add($script:MicPct)

$script:MicStatus = New-Object System.Windows.Forms.Label
$script:MicStatus.Text = 'Press "Start mic test" and speak. The bar should move with your voice.'
$script:MicStatus.ForeColor = [System.Drawing.Color]::Gray
$script:MicStatus.Location = [System.Drawing.Point]::new(10, 146)
$script:MicStatus.Size = [System.Drawing.Size]::new(400, 44)
$g.Controls.Add($script:MicStatus)

$script:MicTimer = New-Object System.Windows.Forms.Timer
$script:MicTimer.Interval = 50
$script:MicLoudSeen = $false
$script:MicTimer.Add_Tick({
    $lv = [double][PcInfoAudio]::Level
    $script:MicLevel = [math]::Max($lv, $script:MicLevel * 0.8)          # fast up, smooth down
    $script:MicPeakHold = [math]::Max($lv, $script:MicPeakHold - 0.01)
    if ($lv -gt 0.05) { $script:MicLoudSeen = $true }
    if ($lv -gt 0) { $script:MicLastSignal = [datetime]::Now }
    elseif (-not $script:MicRecording -and ([datetime]::Now - $script:MicLastSignal).TotalSeconds -gt 4) {
        $script:MicStatus.Text = 'No sound at all from the microphone for 4 s. It may be muted or its level set to 0 (Sound panel > Recording > Properties > Levels), or blocked in Mic privacy.'
    }
    $script:MicPct.Text = '{0} %' -f [int]($script:MicLevel * 100)
    $script:MicMeter.Invalidate()
    if ($script:MicRecording) {
        if ([PcInfoAudio]::IsRecording) {
            $script:MicStatus.Text = 'Recording... {0:0.0} s - speak now' -f ([PcInfoAudio]::RecordProgress * 5)
        } else {
            $script:MicRecording = $false
            $script:BtnMicRec.Enabled = $true
            $script:BtnMicPlay.Enabled = $true
            $script:MicStatus.Text = 'Recording done. Press "Play recording" to hear it.'
        }
    }
})

function Start-MicTest {
    if ([PcInfoAudio]::IsRunning) { return $true }
    $err = [PcInfoAudio]::Start()
    if ($err) { $script:MicStatus.Text = $err; return $false }
    $script:MicLoudSeen = $false
    $script:MicLastSignal = [datetime]::Now
    $script:MicTimer.Start()
    $script:BtnMicStart.Text = 'Stop mic test'
    $script:MicStatus.Text = 'Listening... speak or tap the microphone. If the bar stays empty, check that apps may use the microphone (Mic privacy).'
    return $true
}
function Stop-MicTest {
    $script:MicTimer.Stop()
    [PcInfoAudio]::Stop()
    $script:MicLevel = 0.0; $script:MicPeakHold = 0.0; $script:MicRecording = $false
    $script:MicPct.Text = '-'
    $script:MicMeter.Invalidate()
    $script:BtnMicStart.Text = 'Start mic test'
    $script:BtnMicRec.Enabled = $true
}

$script:BtnMicStart = New-SoundButton $g 'Start mic test' 80 82 130 {
    if ([PcInfoAudio]::IsRunning) { Stop-MicTest; $script:MicStatus.Text = 'Mic test stopped.' } else { [void](Start-MicTest) }
} 'Shows the live input level of the default microphone.'
$script:BtnMicRec = New-SoundButton $g 'Record 5 s' 80 114 130 {
    if (-not (Start-MicTest)) { return }
    [PcInfoAudio]::StartRecording(5)
    $script:MicRecording = $true
    $script:BtnMicRec.Enabled = $false
    $script:BtnMicPlay.Enabled = $false
} 'Records 5 seconds from the microphone so you can listen to how it sounds. Nothing is saved.'
$script:BtnMicPlay = New-SoundButton $g 'Play recording' 216 114 130 {
    $wav = [PcInfoAudio]::GetRecordingWav()
    if (-not $wav) { $script:MicStatus.Text = 'Nothing was recorded. Press "Record 5 s" first.'; return }
    $pk = [PcInfoAudio]::LastPeak
    if ($pk -eq 0) {
        $script:MicStatus.Text = 'The recording is completely silent - the microphone sent no sound. Check that it is not muted (Sound panel > Recording > Properties > Levels) and that Mic privacy allows desktop apps.'
        return
    }
    Invoke-Wav $wav
    $boost = if ([PcInfoAudio]::LastGain -gt 1.05) { ', boosted {0:0.#}x' -f [PcInfoAudio]::LastGain } else { '' }
    $quiet = if ($pk -lt 0.02) { ' Very quiet - raise the microphone level.' } else { '' }
    $script:MicStatus.Text = 'Playing {0:0.0} s recording on the default speakers (loudest part {1:0}%{2}).{3}' -f [PcInfoAudio]::LastSeconds, ($pk * 100), $boost, $quiet
} 'Plays back the last recording on the default speakers.'
$script:BtnMicPlay.Enabled = $false

if (-not $script:AudioAvailable) {
    foreach ($b in @($sb1, $sb2, $sb3, $script:BtnMicStart, $script:BtnMicRec)) { $b.Enabled = $false }
    $script:MicStatus.Text = 'Audio test is not available (could not load the audio helper).'
}

# Windows sound settings
$g = New-Group $page 'Windows Sound Settings' 6 352 418 60
$null = New-SoundButton $g 'Sound settings' 8 22 96 { Start-Process 'ms-settings:sound' } 'Choose default speakers / microphone and volume.'
$null = New-SoundButton $g 'Sound panel' 108 22 96 { Start-Process 'mmsys.cpl' } 'Classic Sound control panel: device properties, levels, enhancements.'
$null = New-SoundButton $g 'Volume mixer' 208 22 96 { Start-Process 'ms-settings:apps-volume' } 'Volume for each app.'
$null = New-SoundButton $g 'Mic privacy' 308 22 100 { Start-Process 'ms-settings:privacy-microphone' } 'Allow or block apps from using the microphone.'

# ---- Apps tab: installed programs and Store apps, with uninstall ----
$page = New-Tab 'Apps'
$page.AutoScroll = $false
$script:AllApps = @()
$script:AppSort = @{ Column = 0; Desc = $false }
$script:AppColumns = @('Name', 'Version', 'Publisher', 'SizeMB', 'Installed', 'Type')

$lblFind = New-Object System.Windows.Forms.Label
$lblFind.Text = 'Search'
$lblFind.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblFind.Location = [System.Drawing.Point]::new(6, 8)
$lblFind.Size = [System.Drawing.Size]::new(46, 23)
$page.Controls.Add($lblFind)

$script:AppSearch = New-Object System.Windows.Forms.TextBox
$script:AppSearch.Location = [System.Drawing.Point]::new(54, 9)
$script:AppSearch.Size = [System.Drawing.Size]::new(200, 23)
$script:Tips.SetToolTip($script:AppSearch, 'Filters by name or publisher.')
$page.Controls.Add($script:AppSearch)

$script:AppType = New-Object System.Windows.Forms.ComboBox
$script:AppType.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
[void]$script:AppType.Items.AddRange(@('All apps', 'Desktop', 'Store'))
$script:AppType.SelectedIndex = 0
$script:AppType.Location = [System.Drawing.Point]::new(260, 9)
$script:AppType.Size = [System.Drawing.Size]::new(80, 23)
$page.Controls.Add($script:AppType)

$btnAppRefresh = New-Object System.Windows.Forms.Button
$btnAppRefresh.Text = 'Refresh'
$btnAppRefresh.Location = [System.Drawing.Point]::new(346, 8)
$btnAppRefresh.Size = [System.Drawing.Size]::new(78, 25)
$btnAppRefresh.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Right'
$page.Controls.Add($btnAppRefresh)

$script:AppList = New-Object System.Windows.Forms.ListView
$script:AppList.View = [System.Windows.Forms.View]::Details
$script:AppList.FullRowSelect = $true
$script:AppList.MultiSelect = $false
$script:AppList.HideSelection = $false
$script:AppList.ShowItemToolTips = $true
$script:AppList.ForeColor = $script:ValueColor
$script:AppList.Location = [System.Drawing.Point]::new(6, 40)
$script:AppList.Size = [System.Drawing.Size]::new(418, 372)
foreach ($col in @(@('Name', 150), @('Version', 70), @('Publisher', 90), @('Size', 50), @('Installed', 70), @('Type', 56))) {
    [void]$script:AppList.Columns.Add($col[0], $col[1])
}
$page.Controls.Add($script:AppList)

$script:AppStatus = New-Object System.Windows.Forms.Label
$script:AppStatus.Text = 'Loading installed apps...'
$script:AppStatus.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$script:AppStatus.AutoEllipsis = $true
$script:AppStatus.Location = [System.Drawing.Point]::new(6, 418)
$script:AppStatus.Size = [System.Drawing.Size]::new(316, 26)
$script:AppStatus.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Left, Right'
$page.Controls.Add($script:AppStatus)

$script:BtnAppRemove = New-Object System.Windows.Forms.Button
$script:BtnAppRemove.Text = 'Remove app...'
$script:BtnAppRemove.Enabled = $false
$script:BtnAppRemove.Location = [System.Drawing.Point]::new(328, 418)
$script:BtnAppRemove.Size = [System.Drawing.Size]::new(96, 26)
$script:BtnAppRemove.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Right'
$script:Tips.SetToolTip($script:BtnAppRemove, "Desktop apps: starts the app's own uninstaller. Store apps: removed for the current user.")
$page.Controls.Add($script:BtnAppRemove)

function Show-AppList {
    $lv = $script:AppList
    $find = $script:AppSearch.Text.Trim()
    $type = [string]$script:AppType.SelectedItem
    $rows = @($script:AllApps | Where-Object {
        ($type -eq 'All apps' -or $_.Type -eq $type) -and
        (-not $find -or $_.Name -like "*$find*" -or $_.Publisher -like "*$find*")
    })
    $prop = $script:AppColumns[$script:AppSort.Column]
    $rows = @($rows | Sort-Object -Property @{ Expression = { $_.$prop } } -Descending:$script:AppSort.Desc)
    $lv.BeginUpdate()
    $lv.Items.Clear()
    foreach ($a in $rows) {
        $size = if ($a.SizeMB -gt 0) { if ($a.SizeMB -ge 1024) { '{0:0.0} GB' -f ($a.SizeMB / 1024) } else { '{0:0} MB' -f $a.SizeMB } } else { '' }
        $item = [System.Windows.Forms.ListViewItem]::new([string[]]@($a.Name, $a.Version, $a.Publisher, $size, $a.Installed, $a.Type))
        $item.Tag = $a
        $item.ToolTipText = "$($a.Name)`r`nVersion: $($a.Version)`r`nPublisher: $($a.Publisher)`r`nInstalled for: $($a.Scope)"
        [void]$lv.Items.Add($item)
    }
    $lv.EndUpdate()
    $script:BtnAppRemove.Enabled = $false
    $desk = @($script:AllApps | Where-Object { $_.Type -eq 'Desktop' }).Count
    $script:AppStatus.Text = "Showing $($rows.Count) of $($script:AllApps.Count) apps ($desk desktop, $($script:AllApps.Count - $desk) Store)"
}

function Update-AppList {
    $btnAppRefresh.Enabled = $false
    $script:AppStatus.Text = 'Loading installed apps...'
    Start-AsyncTask $script:AppListScript @() {
        param($out, $err)
        $btnAppRefresh.Enabled = $true
        try {
            $script:AllApps = @(($out | ConvertFrom-Json) | Where-Object { $_ })
            Show-AppList
        } catch {
            $script:AppStatus.Text = 'Could not read the app list: ' + $_.Exception.Message
        }
    }
}

$script:AppSearch.Add_TextChanged({ Show-AppList })
$script:AppType.Add_SelectedIndexChanged({ Show-AppList })
$btnAppRefresh.Add_Click({ Update-AppList })
$script:AppList.Add_ColumnClick({
    param($s, $e)
    if ($script:AppSort.Column -eq $e.Column) { $script:AppSort.Desc = -not $script:AppSort.Desc }
    else { $script:AppSort.Column = $e.Column; $script:AppSort.Desc = $false }
    Show-AppList
})
$script:AppList.Add_SelectedIndexChanged({ $script:BtnAppRemove.Enabled = ($script:AppList.SelectedItems.Count -eq 1) })
$script:AppList.Add_DoubleClick({ if ($script:BtnAppRemove.Enabled) { $script:BtnAppRemove.PerformClick() } })

$script:BtnAppRemove.Add_Click({
    if ($script:AppList.SelectedItems.Count -ne 1) { return }
    $a = $script:AppList.SelectedItems[0].Tag
    $msg = "Remove this app?`r`n`r`n$($a.Name)`r`nVersion: $($a.Version)`r`nPublisher: $($a.Publisher)`r`n`r`n"
    $msg += if ($a.Type -eq 'Store') { 'It will be removed for the current user. This cannot be undone here (reinstall it from the Microsoft Store).' }
            else { "The app's own uninstaller will start. Follow its steps to finish. Windows may ask for administrator permission." }
    $answer = [System.Windows.Forms.MessageBox]::Show($msg, "$($script:ToolShortName) - Remove app",
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
    if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    if ($a.Type -eq 'Store') {
        $script:BtnAppRemove.Enabled = $false
        $script:AppStatus.Text = "Removing $($a.Name)..."
        $script:RemovingAppName = $a.Name
        Start-AsyncTask $script:AppRemoveScript @($a.Package) {
            param($out, $err)
            if ($out -eq 'OK' -and -not $err) {
                [void][System.Windows.Forms.MessageBox]::Show("$($script:RemovingAppName) was removed.", $script:ToolShortName)
            } else {
                [void][System.Windows.Forms.MessageBox]::Show("Could not remove $($script:RemovingAppName):`r`n$(($out + "`r`n" + $err).Trim())", $script:ToolShortName)
            }
            Update-AppList
        }
        return
    }

    try {
        $exe, $argText = Split-CommandLine $a.Uninstall
        if ($exe -match '(?i)msiexec(\.exe)?$') {
            # Normalise MsiExec /I{GUID} (repair/modify) to /X{GUID} (uninstall)
            if ($argText -match '\{[0-9A-Fa-f\-]{36}\}') { $argText = "/x $($Matches[0])" }
            $exe = 'msiexec.exe'
        }
        if ($argText) { Start-Process -FilePath $exe -ArgumentList $argText -ErrorAction Stop }
        else { Start-Process -FilePath $exe -ErrorAction Stop }
        $script:AppStatus.Text = "Uninstaller for $($a.Name) started - press Refresh when it has finished."
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Could not start the uninstaller for $($a.Name):`r`n$($_.Exception.Message)`r`n`r`nCommand: $($a.Uninstall)", $script:ToolShortName)
    }
})

# ---- About tab: this tool ----
$page = New-Tab 'About'
$aboutTitle = New-Object System.Windows.Forms.Label
$aboutTitle.Text = $script:ToolName
$aboutTitle.Font = [System.Drawing.Font]::new('Segoe UI', [single]14, [System.Drawing.FontStyle]::Bold)
$aboutTitle.ForeColor = [System.Drawing.Color]::FromArgb(0, 70, 140)
$aboutTitle.Location = [System.Drawing.Point]::new(8, 8)
$aboutTitle.Size = [System.Drawing.Size]::new(400, 30)
$page.Controls.Add($aboutTitle)
$aboutSub = New-Object System.Windows.Forms.Label
$aboutSub.Text = "$($script:ToolTagline)  -  version $($script:ToolVersion)  -  $($script:ToolCredit)"
$aboutSub.ForeColor = [System.Drawing.Color]::DimGray
$aboutSub.Location = [System.Drawing.Point]::new(10, 38)
$aboutSub.Size = [System.Drawing.Size]::new(400, 36)
$page.Controls.Add($aboutSub)

$toolKeys = @('Tool', 'Version', 'Developer', 'PowerShell', 'Running As', 'Script')
$toolBoxes = New-InfoGroup $page 'This Tool' 6 80 404 $toolKeys
Set-InfoValues $toolBoxes ([ordered]@{
    'Tool'       = $script:ToolName
    'Version'    = $script:ToolVersion
    'Developer'  = 'Sarathlal Srl'
    'PowerShell' = '{0} ({1})' -f $PSVersionTable.PSVersion, $(if ($PSVersionTable.PSEdition) { $PSVersionTable.PSEdition } else { 'Desktop' })
    'Running As' = if (Test-IsAdmin) { 'Administrator (elevated)' } else { 'Standard (not elevated)' }
    'Script'     = if ($PSCommandPath) { $PSCommandPath } else { 'n/a' }
})
$y = 80 + 24 + $toolKeys.Count * 26 + 8

# Developer info with clickable links
$devLinks = @(
    @('GitHub',  'https://github.com/srlsec'),
    @('Website', 'https://srlsec.in/'),
    @('X',       'https://x.com/srlsec_')
)
$g = New-Group $page 'Developer' 6 $y 404 (50 + $devLinks.Count * 24)
$devName = New-Object System.Windows.Forms.Label
$devName.Text = 'Sarathlal Srl'
$devName.Font = [System.Drawing.Font]::new('Segoe UI', [single]10, [System.Drawing.FontStyle]::Bold)
$devName.ForeColor = [System.Drawing.Color]::FromArgb(0, 70, 140)
$devName.Location = [System.Drawing.Point]::new(10, 20)
$devName.Size = [System.Drawing.Size]::new(380, 22)
$g.Controls.Add($devName)
$ly = 46
foreach ($dl in $devLinks) {
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $dl[0]
    $lbl.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    $lbl.Location = [System.Drawing.Point]::new(10, $ly)
    $lbl.Size = [System.Drawing.Size]::new(60, 20)
    $g.Controls.Add($lbl)
    $link = New-Object System.Windows.Forms.LinkLabel
    $link.Text = $dl[1]
    $link.Tag = $dl[1]
    $link.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
    $link.Location = [System.Drawing.Point]::new(74, $ly)
    $link.Size = [System.Drawing.Size]::new(316, 20)
    $link.Add_LinkClicked({
        try { Start-Process $this.Tag; $this.LinkVisited = $true }
        catch { [void][System.Windows.Forms.MessageBox]::Show("Could not open $($this.Tag)", $script:ToolShortName) }
    })
    $script:Tips.SetToolTip($link, "Open $($dl[1]) in your browser")
    $g.Controls.Add($link)
    $ly += 24
}
$y += $g.Height + 8

$about = New-Object System.Windows.Forms.Label
$about.Text = (@(
    'What it shows: CPU (with live usage), mainboard and BIOS, memory and modules, graphics, storage and disk health, network (live traffic, Wi-Fi), operating system and licence, security (incl. Smart App Control), Windows Update and crash history, users and groups, battery health, installed apps.'
    ''
    'Tools: Net Tools - continuous ping with report, live traceroute, speed test and network reset fixes. Sound - speaker left/right test and microphone level / record test. Apps - search, sort and uninstall programs and Store apps.'
    ''
    'How it works: PowerShell and Windows Forms only. It reads CIM/WMI, the registry, performance counters and Windows APIs - no drivers, nothing installed. It only changes the PC when you press a fix or Remove button, and always asks first.'
    ''
    'Not shown (needs a kernel driver): live core voltage, memory timings, raw SPD data, CPU temperatures. TDP and process node come from a lookup table.'
    ''
    'Command line:  -Report  prints the report,  -ReportPath <file>  saves it.'
) -join "`r`n")
$about.ForeColor = [System.Drawing.Color]::DimGray
$about.Location = [System.Drawing.Point]::new(10, $y)
$about.Size = [System.Drawing.Size]::new(400, 300)
$page.Controls.Add($about)

# ---- Bottom bar ----
$ver = New-Object System.Windows.Forms.Label
$ver.Text = "$script:ToolShortName $script:ToolVersion"
$ver.ForeColor = [System.Drawing.Color]::Gray
$ver.Font = [System.Drawing.Font]::new('Segoe UI', [single]10, [System.Drawing.FontStyle]::Bold)
$ver.Location = [System.Drawing.Point]::new(8, 497)
$ver.Size = [System.Drawing.Size]::new(196, 18)
$ver.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Left'
$form.Controls.Add($ver)
$credit = New-Object System.Windows.Forms.Label
$credit.Text = $script:ToolCredit
$credit.ForeColor = [System.Drawing.Color]::Gray
$credit.Font = [System.Drawing.Font]::new('Segoe UI', [single]8)
$credit.Location = [System.Drawing.Point]::new(9, 515)
$credit.Size = [System.Drawing.Size]::new(196, 15)
$credit.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Left'
$form.Controls.Add($credit)

$btnCopy = New-Object System.Windows.Forms.Button
$btnCopy.Text = 'Copy Report'
$btnCopy.Location = [System.Drawing.Point]::new(208, 500)
$btnCopy.Size = [System.Drawing.Size]::new(78, 26)
$btnCopy.Add_Click({
    try {
        Get-ReportText | Set-Clipboard
        [void][System.Windows.Forms.MessageBox]::Show('Report copied to the clipboard.', $script:ToolShortName)
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Could not copy: $($_.Exception.Message)", $script:ToolShortName)
    }
})
$btnCopy.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Right'
$form.Controls.Add($btnCopy)

$btnSave = New-Object System.Windows.Forms.Button
$btnSave.Text = 'Save Report'
$btnSave.Location = [System.Drawing.Point]::new(290, 500)
$btnSave.Size = [System.Drawing.Size]::new(78, 26)
$btnSave.Add_Click({
    try {
        $file = Join-Path ([Environment]::GetFolderPath('Desktop')) ('WinDoct_{0}_{1}.txt' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
        Get-ReportText | Set-Content -LiteralPath $file -Encoding UTF8
        [void][System.Windows.Forms.MessageBox]::Show("Report saved to:`r`n$file", $script:ToolShortName)
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show("Could not save: $($_.Exception.Message)", $script:ToolShortName)
    }
})
$btnSave.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Right'
$form.Controls.Add($btnSave)

$btnClose = New-Object System.Windows.Forms.Button
$btnClose.Text = 'Close'
$btnClose.Location = [System.Drawing.Point]::new(372, 500)
$btnClose.Size = [System.Drawing.Size]::new(78, 26)
$btnClose.Add_Click({ $form.Close() })
$btnClose.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom, Right'
$form.Controls.Add($btnClose)
$form.CancelButton = $btnClose
$form.ActiveControl = $btnClose

# ---- Let the layout stretch when the window gets wider ----
# Anything that reaches the right-hand edge of its tab or group (groups, single-column
# fields, tables, graphs, banners) is anchored left+right so it widens with the window.
function Set-StretchAnchors($Parent) {
    $kids = @($Parent.Controls)
    if ($kids.Count -eq 0) { return }
    $maxRight = ($kids | ForEach-Object { $_.Left + $_.Width } | Measure-Object -Maximum).Maximum
    foreach ($c in $kids) {
        if ($c -is [System.Windows.Forms.Button] -or $c -eq $script:BadgePanel) { continue }
        if (($c.Left + $c.Width) -ge ($maxRight - 14)) {
            $c.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Left, Right'
        }
        if ($c -is [System.Windows.Forms.GroupBox]) { Set-StretchAnchors $c }
        if ($c -is [System.Windows.Forms.PictureBox]) { $c.Add_Resize({ $this.Invalidate() }) }
    }
}
# (applied in the Shown event, once every tab has its real size)

function Get-ChildControls($Parent) { foreach ($c in $Parent.Controls) { $c; Get-ChildControls $c } }
$script:AllListViews = @(Get-ChildControls $form | Where-Object { $_ -is [System.Windows.Forms.ListView] })
# The last column of every table fills the extra width
function Update-ListColumns {
    foreach ($lv in $script:AllListViews) {
        if ($lv.Columns.Count) { $lv.Columns[$lv.Columns.Count - 1].Width = -2 }
    }
}
$form.Add_Resize({ Update-ListColumns })
$tabs.Add_SelectedIndexChanged({ Update-ListColumns })

# ---- Live refresh ----
$script:Timer = New-Object System.Windows.Forms.Timer
$script:Timer.Interval = 1000
$script:Timer.Add_Tick({ Update-Live })
# Re-read Smart App Control when the window gets focus back (e.g. after using Windows Security)
$form.Add_Activated({
    try {
        $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
        $t = switch ($v) { 0 { 'Off' } 1 { 'On' } 2 { 'Evaluation' } default { 'n/a' } }
        if ($script:SacBox -and $script:SacBox.Text -ne $t) {
            $script:SacBox.Text = $t
            $script:Data.Security.System['Smart App Control'] = $t
        }
    } catch { }
})

$form.Add_Shown({
    # Open about 1.6x wider and 1.6x taller than the base layout (never bigger than the
    # screen), centred. The window can be resized or maximised; it can't go below the base size.
    try { foreach ($tp in $tabs.TabPages) { Set-StretchAnchors $tp } } catch { }
    $script:AppList.Anchor = [System.Windows.Forms.AnchorStyles]'Top, Bottom, Left, Right'
    Update-AppList
    try {
        $startSize = $form.Size
        $wa = [System.Windows.Forms.Screen]::FromControl($form).WorkingArea
        $form.MinimumSize = $startSize
        $form.Width  = [math]::Max($startSize.Width,  [math]::Min($wa.Width - 40,  [int]($startSize.Width * 1.6)))
        $form.Height = [math]::Max($startSize.Height, [math]::Min($wa.Height - 20, [int]($startSize.Height * 1.6)))
        $form.Left = $wa.Left + [int](($wa.Width - $form.Width) / 2)
        $form.Top  = $wa.Top + [int](($wa.Height - $form.Height) / 2)
    } catch { }
    Update-ListColumns
    Update-Live
    $script:Timer.Start()
    $form.Activate()
})
$form.Add_FormClosed({
    $script:Timer.Stop(); $script:Timer.Dispose()
    try { $script:MicTimer.Stop(); if ($script:AudioAvailable) { [PcInfoAudio]::Stop() } } catch { }
    try { if ($script:BatTimer) { $script:BatTimer.Stop(); $script:BatTimer.Dispose() } } catch { }
    try { $script:NrTimer.Stop() } catch { }
    try { $script:NtTimer.Stop(); if ($script:NetToolsAvailable) { [WdSpeedTest]::Stop() } } catch { }
    try { if ($script:SoundPlayer) { $script:SoundPlayer.Stop(); $script:SoundPlayer.Dispose() } } catch { }
})

# Scale correctly on high-DPI screens
$form.AutoScaleDimensions = [System.Drawing.SizeF]::new(96, 96)
$form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Dpi
$form.ResumeLayout($false)

[void]$form.ShowDialog()
$form.Dispose()
#endregion