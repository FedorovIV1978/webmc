// mc-web Windows agent — no third-party dependencies, compiled with built-in .NET csc.exe.
// Outbound WSS + mTLS client certificate, auto-reconnect, interactive PowerShell, files, exec.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.WebSockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

class McWebAgent
{
    static string ServerUrl = "";
    static string AgentId = "";
    static string LogPath = @"C:\ProgramData\mc-web\agent.log";
    static X509Certificate2 Cert;
    static ClientWebSocket Ws;
    static readonly object SendLock = new object();
    static readonly object ShellLock = new object();
    static readonly Dictionary<string, Process> Shells = new Dictionary<string, Process>();
    static readonly JavaScriptSerializer Ser = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
    static readonly CancellationTokenSource StopCts = new CancellationTokenSource();

    static void Log(string msg)
    {
        try
        {
            var line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " [" + AgentId + "] " + msg;
            Directory.CreateDirectory(Path.GetDirectoryName(LogPath));
            File.AppendAllText(LogPath, line + Environment.NewLine, Encoding.UTF8);
        }
        catch { }
    }

    static void LoadConfig(string confPath)
    {
        var cfg = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (File.Exists(confPath))
        {
            foreach (var raw in File.ReadAllLines(confPath, Encoding.UTF8))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#") || !line.Contains("=")) continue;
                var p = line.Split(new[] { '=' }, 2);
                cfg[p[0].Trim()] = p[1].Trim();
            }
        }
        ServerUrl = Environment.GetEnvironmentVariable("MCWEB_URL") ??
                    (cfg.ContainsKey("url") ? cfg["url"] : "");
        AgentId = Environment.GetEnvironmentVariable("MCWEB_AGENT_ID") ??
                  (cfg.ContainsKey("agent_id") ? cfg["agent_id"] : Environment.MachineName.ToLowerInvariant());
        if (cfg.ContainsKey("log")) LogPath = cfg["log"];
        if (string.IsNullOrEmpty(ServerUrl))
            throw new Exception("url not configured in " + confPath);

        string thumb = cfg.ContainsKey("thumbprint") ? cfg["thumbprint"].Replace(" ", "").ToUpperInvariant() : "";
        var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        try
        {
            if (!string.IsNullOrEmpty(thumb))
            {
                var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, false);
                if (found.Count == 0) throw new Exception("certificate not found, thumbprint=" + thumb);
                Cert = found[0];
            }
            else
            {
                foreach (var c in store.Certificates)
                    if (c.Subject.IndexOf("mc-web-agent", StringComparison.OrdinalIgnoreCase) >= 0) { Cert = c; break; }
                if (Cert == null) throw new Exception("mc-web-agent certificate not found in LocalMachine\\My");
            }
        }
        finally { store.Close(); }
    }

    static void Send(object obj)
    {
        var json = Ser.Serialize(obj);
        var bytes = Encoding.UTF8.GetBytes(json);
        lock (SendLock)
        {
            if (Ws == null || Ws.State != WebSocketState.Open) return;
            Ws.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, true, StopCts.Token)
              .GetAwaiter().GetResult();
        }
    }

    static string NormalizePath(string p)
    {
        if (string.IsNullOrEmpty(p)) return p;
        // Windows accepts "/" too, but convert for consistency
        return p.Replace('/', '\\');
    }

    static int Main(string[] args)
    {
        try
        {
            LoadConfig(args.Length > 0 ? args[0] : @"C:\ProgramData\mc-web\agent.conf");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Config error: " + ex.Message);
            Log("config error: " + ex.Message);
            return 1;
        }

        Log("agent starting -> " + ServerUrl + " (cert=" + Cert.Subject + ")");
        int backoff = 3;
        while (true)
        {
            try
            {
                RunSession().GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                Log("session error: " + ex.GetType().Name + ": " + ex.Message);
            }
            CloseAllShells();
            Ws = null;
            Log("reconnect in " + backoff + "s");
            Thread.Sleep(backoff * 1000);
            if (backoff < 30) backoff = Math.Min(30, backoff * 2);
        }
    }

    static async Task RunSession()
    {
        var ws = new ClientWebSocket();
        ws.Options.ClientCertificates.Add(Cert);
        ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
        await ws.ConnectAsync(new Uri(ServerUrl), StopCts.Token);
        Ws = ws;
        Log("connected");
        Send(new
        {
            type = "hello",
            agent_id = AgentId,
            hostname = Environment.MachineName,
            username = Environment.UserName,
            os = "windows",
            version = "1.0"
        });

        var cts = CancellationTokenSource.CreateLinkedTokenSource(StopCts.Token);
        var recv = ReceiveLoop(ws, cts.Token);
        var hb = HeartbeatLoop(cts.Token);
        await Task.WhenAny(recv, hb);
        cts.Cancel();
        try { await Task.WhenAll(recv, hb); } catch { }
        try { await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, "bye", CancellationToken.None); } catch { }
        Log("disconnected");
    }

    static async Task HeartbeatLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(15000, ct);
            Send(new { type = "heartbeat" });
        }
    }

    static async Task ReceiveLoop(ClientWebSocket ws, CancellationToken ct)
    {
        var buf = new byte[65536];
        var sb = new StringBuilder();
        while (ws.State == WebSocketState.Open && !ct.IsCancellationRequested)
        {
            WebSocketReceiveResult r;
            do
            {
                r = await ws.ReceiveAsync(new ArraySegment<byte>(buf), ct);
                if (r.MessageType == WebSocketMessageType.Close) return;
                sb.Append(Encoding.UTF8.GetString(buf, 0, r.Count));
            } while (!r.EndOfMessage);
            var text = sb.ToString();
            sb.Clear();
            try
            {
                var msg = Ser.Deserialize<Dictionary<string, object>>(text);
                Handle(msg);
            }
            catch (Exception ex)
            {
                Log("message error: " + ex.Message);
                Send(new { type = "log", message = "message error: " + ex.Message });
            }
        }
    }

    static string Str(Dictionary<string, object> m, string key)
    {
        object v;
        return m.TryGetValue(key, out v) && v != null ? Convert.ToString(v) : "";
    }

    static void Handle(Dictionary<string, object> m)
    {
        var type = Str(m, "type");
        var id = Str(m, "id");
        switch (type)
        {
            case "hello_ack":
                Log("registered on server");
                break;
            case "ping":
                Send(new { type = "pong" });
                break;
            case "exec":
                HandleExec(id, Str(m, "script"));
                break;
            case "shell_open":
                HandleShellOpen(id, Str(m, "sid"));
                break;
            case "shell_in":
                HandleShellIn(Str(m, "sid"), Str(m, "data"));
                break;
            case "shell_close":
                HandleShellClose(Str(m, "sid"));
                break;
            case "file_stat":
                HandleFileStat(id, Str(m, "path"));
                break;
            case "file_list":
                HandleFileList(id, Str(m, "path"));
                break;
            case "file_read":
                HandleFileRead(id, Str(m, "path"));
                break;
            case "file_write":
                HandleFileWrite(id, Str(m, "path"), Str(m, "data"));
                break;
            case "file_mkdir":
                HandleFileMkdir(id, Str(m, "path"));
                break;
            default:
                Send(new { type = "log", message = "unknown type: " + type });
                break;
        }
    }

    static void HandleExec(string id, string script)
    {
        if (string.IsNullOrEmpty(script)) { Send(new { type = "result", id, ok = false, error = "empty script" }); return; }
        try
        {
            var enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -NonInteractive -EncodedCommand " + enc,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                StandardOutputEncoding = new UTF8Encoding(false),
                StandardErrorEncoding = new UTF8Encoding(false),
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi))
            {
                p.StandardInput.Close();
                var outTask = p.StandardOutput.ReadToEndAsync();
                var errTask = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(120000)) { p.Kill(); p.WaitForExit(3000); }
                Send(new
                {
                    type = "result",
                    id,
                    ok = true,
                    rc = p.ExitCode,
                    @out = outTask.GetAwaiter().GetResult(),
                    err = errTask.GetAwaiter().GetResult()
                });
            }
        }
        catch (Exception ex)
        {
            Send(new { type = "result", id, ok = false, error = ex.Message });
        }
    }

    static void HandleShellOpen(string id, string sid)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoLogo -NoProfile -Command -",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                StandardOutputEncoding = new UTF8Encoding(false),
                StandardErrorEncoding = new UTF8Encoding(false),
                StandardInputEncoding = new UTF8Encoding(false),
                CreateNoWindow = true
            };
            var p = Process.Start(psi);
            // prime UTF-8 console output
            p.StandardInput.WriteLine("$OutputEncoding=[Console]::OutputEncoding=[Text.UTF8Encoding]::new(); [Console]::InputEncoding=[Text.UTF8Encoding]::new(); Clear-Host");
            p.StandardInput.Flush();

            lock (ShellLock) Shells[sid] = p;
            Send(new { type = "shell_ready", id, ok = true, sid });

            var pump = Task.Run(() =>
            {
                try
                {
                    var buf = new char[4096];
                    int n;
                    while ((n = p.StandardOutput.Read(buf, 0, buf.Length)) > 0)
                        Send(new { type = "shell_out", sid, data = new string(buf, 0, n) });
                }
                catch { }
            });
            var errPump = Task.Run(() =>
            {
                try
                {
                    var buf = new char[4096];
                    int n;
                    while ((n = p.StandardError.Read(buf, 0, buf.Length)) > 0)
                        Send(new { type = "shell_out", sid, data = new string(buf, 0, n) });
                }
                catch { }
            });
            Task.Run(() =>
            {
                try { p.WaitForExit(); } catch { }
                Task.WaitAll(new[] { pump, errPump }, 1000);
                lock (ShellLock) Shells.Remove(sid);
                Send(new { type = "shell_exit", sid });
                try { p.Dispose(); } catch { }
            });
        }
        catch (Exception ex)
        {
            Send(new { type = "shell_ready", id, ok = false, error = ex.Message });
        }
    }

    static void HandleShellIn(string sid, string data)
    {
        Process p;
        lock (ShellLock) { if (!Shells.TryGetValue(sid, out p)) return; }
        try
        {
            if (!p.HasExited) { p.StandardInput.Write(data); p.StandardInput.Flush(); }
        }
        catch { }
    }

    static void HandleShellClose(string sid)
    {
        Process p;
        lock (ShellLock)
        {
            if (!Shells.TryGetValue(sid, out p)) return;
            Shells.Remove(sid);
        }
        try { if (!p.HasExited) p.Kill(); } catch { }
    }

    static void CloseAllShells()
    {
        Process[] list;
        lock (ShellLock) { list = Shells.Values.ToArray(); Shells.Clear(); }
        foreach (var p in list) { try { if (!p.HasExited) p.Kill(); } catch { } }
    }

    static void HandleFileStat(string id, string path)
    {
        try
        {
            path = NormalizePath(path);
            bool isDir = Directory.Exists(path);
            bool isFile = File.Exists(path);
            if (!isDir && !isFile) { Send(new { type = "result", id, ok = false, error = "not found: " + path }); return; }
            long size = isFile ? new FileInfo(path).Length : 0;
            Send(new { type = "result", id, ok = true, is_dir = isDir, size = size });
        }
        catch (Exception ex) { Send(new { type = "result", id, ok = false, error = ex.Message }); }
    }

    static void HandleFileList(string id, string path)
    {
        try
        {
            path = NormalizePath(path);
            var items = new List<object>();
            foreach (var entry in Directory.GetFileSystemEntries(path))
            {
                bool dir = Directory.Exists(entry);
                long size = dir ? 0 : new FileInfo(entry).Length;
                items.Add(new { name = Path.GetFileName(entry), is_dir = dir, size = size });
            }
            Send(new { type = "result", id, ok = true, items = items });
        }
        catch (Exception ex) { Send(new { type = "result", id, ok = false, error = ex.Message }); }
    }

    static void HandleFileRead(string id, string path)
    {
        try
        {
            path = NormalizePath(path);
            var bytes = File.ReadAllBytes(path);
            if (bytes.Length > 20 * 1024 * 1024)
                throw new Exception("file too large for single transfer (>20MB): " + path);
            Send(new { type = "result", id, ok = true, data = Convert.ToBase64String(bytes) });
        }
        catch (Exception ex) { Send(new { type = "result", id, ok = false, error = ex.Message }); }
    }

    static void HandleFileWrite(string id, string path, string b64)
    {
        try
        {
            path = NormalizePath(path);
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllBytes(path, Convert.FromBase64String(b64));
            Send(new { type = "result", id, ok = true });
        }
        catch (Exception ex) { Send(new { type = "result", id, ok = false, error = ex.Message }); }
    }

    static void HandleFileMkdir(string id, string path)
    {
        try
        {
            Directory.CreateDirectory(NormalizePath(path));
            Send(new { type = "result", id, ok = true });
        }
        catch (Exception ex) { Send(new { type = "result", id, ok = false, error = ex.Message }); }
    }
}
