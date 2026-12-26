using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Web.WebView2.Core;
using Newtonsoft.Json;

namespace TailBrowser {
    sealed class PendingPairView {
        [JsonProperty("id")] public string Id { get; set; }
        [JsonProperty("client_name")] public string ClientName { get; set; }
        [JsonProperty("client_ip")] public string ClientIP { get; set; }
        [JsonProperty("sas")] public string SAS { get; set; }
        [JsonProperty("client_fingerprint")] public string ClientFingerprint { get; set; }
        [JsonProperty("remaining_sec")] public int RemainingSec { get; set; }
    }

    sealed class TailscaleStatusView {
        [JsonProperty("state")] public string State { get; set; }
        [JsonProperty("registered")] public bool Registered { get; set; }
        [JsonProperty("connected")] public bool Connected { get; set; }
        [JsonProperty("has_exit")] public bool HasExit { get; set; }
        [JsonProperty("exit_ip")] public string ExitIP { get; set; }
        [JsonProperty("exit_online")] public bool ExitOnline { get; set; }
        [JsonProperty("route_ready")] public bool RouteReady { get; set; }
        [JsonProperty("generation")] public long Generation { get; set; }
        [JsonProperty("stability")] public string Stability { get; set; }
        [JsonProperty("failure_kind")] public string FailureKind { get; set; }
        [JsonProperty("message")] public string Message { get; set; }
        [JsonProperty("hint")] public string Hint { get; set; }
        [JsonProperty("recovery_attempt")] public int RecoveryAttempt { get; set; }
        [JsonProperty("recovery_max")] public int RecoveryMax { get; set; }
        [JsonProperty("auto_recovering")] public bool AutoRecovering { get; set; }
    }

    sealed class UiSnapshot {
        [JsonProperty("seq")] public ulong Seq { get; set; }
        [JsonProperty("lan_ready")] public bool LANReady { get; set; }
        [JsonProperty("lan_port")] public string LANPort { get; set; }
        [JsonProperty("lan_addresses")] public string[] LANAddresses { get; set; }
        [JsonProperty("lan_error")] public string LANError { get; set; }
        [JsonProperty("cert_fingerprint")] public string CertFingerprint { get; set; }
        [JsonProperty("trusted_count")] public int TrustedCount { get; set; }
        [JsonProperty("pairing_open")] public bool PairingOpen { get; set; }
        [JsonProperty("pairing_code")] public string PairingCode { get; set; }
        [JsonProperty("pairing_remaining_sec")] public int PairingRemainingSec { get; set; }
        [JsonProperty("pending_pair")] public PendingPairView PendingPair { get; set; }
        [JsonProperty("tailscale")] public TailscaleStatusView Tailscale { get; set; }
    }

    static class Bridge {
        static readonly SemaphoreSlim transfers = new SemaphoreSlim(4);
        static readonly SemaphoreSlim mediaTransfers = new SemaphoreSlim(2);

        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr ConnectV3(byte[] dir, byte[] authKey, byte[] exitIP, out long generation);
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr RepairTunnel();
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr StartLAN(byte[] stateDir, byte[] port);
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern ulong StateSeq();
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr StateSnapshot();
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr OpenPairing(int ttlSeconds);
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern void ClosePairing();
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern int ApprovePairing(byte[] pairId);
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern int RejectPairing(byte[] pairId);
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern int RevokeAllTrusted();
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr FetchV2(byte[] request, out IntPtr body, out int length);
        [DllImport("tailbridge.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern void Release(IntPtr result);

        public static byte[] Utf8(string value) => Encoding.UTF8.GetBytes((value ?? "") + "\0");
        public static string Connect(string path, byte[] key, string ip, out long generation) =>
            TakeString(ConnectV3(Utf8(path), key, Utf8(ip), out generation));
        public static string Repair() => TakeString(RepairTunnel());
        public static string StartLanServer(string stateDir, string port) =>
            TakeString(StartLAN(Utf8(stateDir), Utf8(port)));
        public static ulong SnapshotSeq() => StateSeq();
        public static UiSnapshot Snapshot() {
            var json = TakeString(StateSnapshot());
            return JsonConvert.DeserializeObject<UiSnapshot>(json) ?? new UiSnapshot();
        }
        public static string OpenPairingWindow(int ttlSeconds) => TakeString(OpenPairing(ttlSeconds));
        public static void ClosePairingWindow() => ClosePairing();
        public static bool ApprovePair(string pairId) => ApprovePairing(Utf8(pairId)) == 1;
        public static bool RejectPair(string pairId) => RejectPairing(Utf8(pairId)) == 1;
        public static int RevokeAll() => RevokeAllTrusted();

        static string TakeString(IntPtr ptr) {
            if (ptr == IntPtr.Zero) throw new IOException("Нет ответа от tailbridge.dll");
            try {
                int length = 0;
                while (Marshal.ReadByte(ptr, length) != 0) length++;
                var bytes = new byte[length];
                Marshal.Copy(ptr, bytes, 0, length);
                return Encoding.UTF8.GetString(bytes);
            } finally { Release(ptr); }
        }

        sealed class Reply {
            public int Status { get; set; }
            public Dictionary<string, string[]> Headers { get; set; }
            public string Error { get; set; }
            public byte[] Body { get; set; }
        }

        static Reply Fetch(object payload) {
            var ptr = FetchV2(Utf8(JsonConvert.SerializeObject(payload)), out var body, out var length);
            try {
                var reply = JsonConvert.DeserializeObject<Reply>(TakeString(ptr));
                if (reply == null) throw new IOException("Пустой ответ от tailbridge.dll");
                if (!string.IsNullOrEmpty(reply.Error)) throw new IOException(reply.Error);
                if (reply.Headers == null || length < 0 || (length != 0 && body == IntPtr.Zero))
                    throw new IOException("Некорректный ответ от tailbridge.dll");
                reply.Body = new byte[length];
                if (length != 0) Marshal.Copy(body, reply.Body, 0, length);
                return reply;
            } finally { if (body != IntPtr.Zero) Release(body); }
        }

        public static async void Forward(CoreWebView2 core, CoreWebView2WebResourceRequestedEventArgs e,
            string origin, long generation, Func<bool> current, Action<string> report) {
            // A renderer can exit while setting the response or completing the deferral.
            try {
                var pending = e.GetDeferral();
                try {
                    await Respond(core, e, origin, generation, current, report);
                } finally { pending.Complete(); }
            } catch (Exception ex) {
                if (current()) report("Сбой WebView2 при передаче ответа. " + ex.Message);
            }
        }

        static async Task Respond(CoreWebView2 core, CoreWebView2WebResourceRequestedEventArgs e,
            string origin, long generation, Func<bool> current, Action<string> report) {
            var environment = core.Environment;
            var media = e.ResourceContext == CoreWebView2WebResourceContext.Media ||
                e.Request.Headers.Contains("Range");
            var slots = media ? mediaTransfers : transfers;
            await slots.WaitAsync();
            try {
                if (!current()) return;
                var req = e.Request;
                if (origin != null && new Uri(req.Uri).GetLeftPart(UriPartial.Authority) != origin)
                    throw new IOException("Внешний ресурс заблокирован");
                byte[] body = null;
                if (req.Content != null) {
                    using (var input = req.Content.AsStreamForRead())
                    using (var buffer = new MemoryStream()) {
                        var chunk = new byte[8192];
                        int read;
                        while ((read = await input.ReadAsync(chunk, 0, chunk.Length)) > 0) {
                            if (buffer.Length + read > 1024 * 1024) throw new IOException("Запрос больше 1 МиБ");
                            buffer.Write(chunk, 0, read);
                        }
                        body = buffer.ToArray();
                    }
                }
                if (!current()) return;
                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var header in req.Headers) headers[header.Key] = header.Value;
                var payload = new {
                    Method = req.Method,
                    URL = req.Uri,
                    Headers = headers,
                    Body = body,
                    Private = origin != null,
                    Generation = generation
                };
                var reply = await Task.Run(() => Fetch(payload));
                if (!current()) return;
                var lines = reply.Headers.SelectMany(h => h.Value.Select(v => h.Key + ": " + v));
                e.Response = environment.CreateWebResourceResponse(
                    new MemoryStream(reply.Body).AsRandomAccessStream(), reply.Status, "Response", string.Join("\r\n", lines));
            } catch (Exception ex) {
                if (!current()) return;
                if (e.ResourceContext == CoreWebView2WebResourceContext.Document || media) report(ex.Message);
                e.Response = environment.CreateWebResourceResponse(
                    new MemoryStream(Encoding.UTF8.GetBytes(ex.Message)).AsRandomAccessStream(),
                    502, "Tunnel error", "Content-Type: text/plain; charset=utf-8");
            } finally { slots.Release(); }
        }
    }
}
