// Creates known activity for service_stress.ps1 and remembers exactly what it did.
// Windows PowerShell compiles this with its built-in C# 5 compiler.
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

public class Done
{
    public string Kind, Key, Phase;
    public int Pid;
    public DateTime At;
}

public static class Load
{
    public static readonly ConcurrentBag<Done> Log = new ConcurrentBag<Done>();
    public static string Phase = "";
    static readonly int Me = Process.GetCurrentProcess().Id;

    public static void Add(string kind, string key, int pid, DateTime at)
    {
        Log.Add(new Done { Kind = kind, Key = key, Phase = Phase, Pid = pid, At = at });
    }

    static void Run(int count, int parallel, Action<int> one)
    {
        Parallel.For(0, count, new ParallelOptions { MaxDegreeOfParallelism = parallel }, one);
    }

    // Programs that end at once. Their kernel start time is the exact truth.
    public static void Programs(string marker, int count, int parallel)
    {
        Run(count, parallel, i =>
        {
            string key = marker + "-" + i;
            var info = new ProcessStartInfo("cmd.exe", "/c rem " + key) { UseShellExecute = false, CreateNoWindow = true };
            using (var p = Process.Start(info))
            {
                Add("program", key, p.Id, p.StartTime.ToUniversalTime());
                p.WaitForExit();
            }
        });
    }

    public static void Lookups(string marker, int count, int parallel)
    {
        Run(count, parallel, i =>
        {
            string name = marker + "-" + i + ".example.com";
            Add("lookup", name, Me, DateTime.UtcNow);
            try { Dns.GetHostAddresses(name); } catch (SocketException) { }
        });
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LogonUserW(string user, string domain, string password, int type, int provider, out IntPtr token);

    public static void FailedLogons(string marker, int count, int parallel)
    {
        Run(count, parallel, i =>
        {
            IntPtr token;
            Add("failed logon", marker + "-" + i, Me, DateTime.UtcNow);
            LogonUserW(marker + "-" + i, ".", "wrong password", 3, 0, out token);
        });
    }

    // Short connections to this PC's own network address. The server side ends every second one, which
    // leaves no trace in the connection table of the client.
    public static void Connections(string marker, string address, int count, int parallel)
    {
        var listener = new TcpListener(IPAddress.Parse(address), 0);
        listener.Start(1000);
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var accept = Task.Factory.StartNew(() =>
        {
            for (int n = 0; n < count; n++)
            {
                var peer = listener.AcceptTcpClient();
                Task.Factory.StartNew(() =>
                {
                    using (peer)
                    {
                        var s = peer.GetStream();
                        if (s.ReadByte() == 0) s.ReadByte(); // 0: wait until the client has closed
                    }
                });
            }
        }, TaskCreationOptions.LongRunning);
        Run(count, parallel, i =>
        {
            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                client.Connect(address, port);
                Add("connection", client.Client.LocalEndPoint + ">" + address + ":" + port, Me, DateTime.UtcNow);
                var s = client.GetStream();
                s.WriteByte((byte)(i % 2));
                if (i % 2 == 1) s.ReadByte(); // 1: the server closes first
            }
        });
        accept.Wait(10000);
        listener.Stop();
    }

    // Pressure only: files that come and go by the thousand, as during a build or an unpack.
    public static void Flood(string dir, int count, int parallel)
    {
        Directory.CreateDirectory(dir);
        Run(count, parallel, i =>
        {
            string path = Path.Combine(dir, i + (i % 2 == 0 ? ".tmp" : ".obj"));
            File.WriteAllText(path, "x");
            File.ReadAllText(path);
            File.Delete(path);
        });
    }

    [DllImport("user32.dll")]
    static extern void keybd_event(byte key, byte scan, uint flags, IntPtr extra);

    // F13 types nothing, but is timed like every other key: held for 60 ms, 90 ms between keys.
    public static void Keys(int count)
    {
        for (int i = 0; i < count; i++)
        {
            keybd_event(0x7C, 0, 0, IntPtr.Zero); Thread.Sleep(60);
            keybd_event(0x7C, 0, 2, IntPtr.Zero); Thread.Sleep(90);
            Add("key", "F13", Me, DateTime.UtcNow);
        }
    }

    // Files copied to a cloud folder, one after the other.
    public static void Copies(string marker, string from, string cloud, int count)
    {
        for (int i = 0; i < count; i++)
        {
            string name = marker + "-" + i + ".docx";
            string source = Path.Combine(from, name);
            File.WriteAllText(source, "document " + i);
            File.Copy(source, Path.Combine(cloud, name));
            Add("cloud file", Path.Combine(cloud, name), Me, DateTime.UtcNow);
            Thread.Sleep(200);
        }
    }

    // Everything at the same time.
    public static void Burst(string marker, string address, string dir, string from, string cloud, int size)
    {
        ThreadPool.SetMinThreads(64, 64); // or the pool would grow by one thread a second
        Parallel.Invoke(
            () => Flood(dir, size * 20, 6),
            () => Programs(marker, size, 8),
            () => Lookups(marker, size, 16),
            () => FailedLogons(marker, size / 5, 4),
            () => Copies(marker, from, cloud, size / 20),
            () => Connections(marker, address, size / 2, 8));
    }
}
