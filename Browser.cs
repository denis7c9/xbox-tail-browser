using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Web.WebView2.Core;
using Windows.Foundation;
using Windows.Storage;
using Windows.UI;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media;
using WebView = Microsoft.UI.Xaml.Controls.WebView2;

namespace TailBrowser {
    sealed class Browser : Page {
        const string DefaultLanPort = "8744";
        const int DefaultPairWindowSec = 120;
        const int CdpTimeoutMs = 5000;

        sealed class Tab {
            public WebView View;
            public CancellationTokenSource Lifetime;
            public string Address;
            public string Status = "";
            public string PrivateOrigin;
            public long Generation;
            public bool Failed;

            public void CancelLifetime() {
                var cts = Lifetime;
                Lifetime = null;
                if (cts != null) {
                    try { cts.Cancel(); } catch { }
                    try { cts.Dispose(); } catch { }
                }
            }
        }

        readonly Tab direct = new Tab { Address = "https://okko.ru/" };
        readonly Tab tunnel = new Tab { Address = "https://www.youtube.com/" };
        readonly TextBox address = new TextBox { PlaceholderText = "https://…" };
        readonly PasswordBox key = new PasswordBox { PlaceholderText = "Одноразовый ключ (первый вход)", Width = 290 };
        readonly TextBox exit = new TextBox { PlaceholderText = "IP Exit Node • 100.x.y.z", Width = 230 };
        readonly Button connect = new Button { Content = "Подключить Tailscale" };
        readonly Button open = new Button { Content = "Открыть" };
        readonly Button directTab = new Button();
        readonly Button tunnelTab = new Button();
        readonly Button network = new Button { Content = "Exit Node" };
        readonly Button pcSetup = new Button { Content = "Настроить с ПК" };
        readonly Button repair = new Button { Content = "Восстановить Tailscale", Visibility = Visibility.Collapsed };
        readonly TextBlock status = new TextBlock { TextWrapping = TextWrapping.Wrap };
        readonly StackPanel setup = Row();
        readonly Border pcPanel;
        readonly TextBlock pcInfo = new TextBlock { TextWrapping = TextWrapping.Wrap };
        readonly TextBlock pcCode = new TextBlock { FontSize = 24, TextWrapping = TextWrapping.Wrap };
        readonly Border pairConfirmCard;
        readonly TextBlock pairConfirmText = new TextBlock { TextWrapping = TextWrapping.Wrap };
        readonly Button pairApprove = new Button { Content = "Разрешить ПК" };
        readonly Button pairReject = new Button { Content = "Отклонить" };
        readonly Button pcReopen = new Button { Content = "Новый код (120 с)" };
        readonly Button pcClose = new Button { Content = "Закрыть" };
        readonly Button pcRevoke = new Button { Content = "Отозвать доверенные ПК" };
        readonly StackPanel toolbar = new StackPanel { Spacing = 6, Padding = new Thickness(12) };
        readonly Grid layout = new Grid();
        readonly DispatcherTimer stateTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
        readonly SemaphoreSlim snapshotGate = new SemaphoreSlim(1, 1);

        Tab active;
        bool connected, hasExit, registered, autoRecovering, hasFailure;
        bool manualSetupOpen;
        bool legacyAutoConnectPending;
        bool pcPanelVisible;
        bool pairingOpen;
        bool lanStarted;
        bool? lastSavedRegistered;
        string lastSavedExit;
        string lastGoMessage = "";
        string activeExit = "";
        string activePairId = "";
        long tunnelGeneration;
        ulong lastSeq;
        int tickCount;
        int trustedCount;
        DateTime revokeConfirmUntil = DateTime.MinValue;

        static StackPanel Row() => new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };

        public Browser() {
            var tabs = Row();
            var youtube = new Button { Content = "YouTube через Tailscale" };
            var okko = new Button { Content = "Okko напрямую" };
            tabs.Children.Add(directTab);
            tabs.Children.Add(tunnelTab);
            tabs.Children.Add(youtube);
            tabs.Children.Add(okko);
            tabs.Children.Add(network);
            tabs.Children.Add(pcSetup);
            tabs.Children.Add(repair);
            setup.Children.Add(key);
            setup.Children.Add(exit);
            setup.Children.Add(connect);

            // Explicit TV confirmation card for mutually authenticated PC pairing.
            var confirmButtons = Row();
            confirmButtons.Children.Add(pairApprove);
            confirmButtons.Children.Add(pairReject);
            var confirmStack = new StackPanel { Spacing = 6 };
            confirmStack.Children.Add(pairConfirmText);
            confirmStack.Children.Add(confirmButtons);
            pairConfirmCard = new Border {
                BorderThickness = new Thickness(2),
                BorderBrush = new SolidColorBrush(Color.FromArgb(255, 86, 174, 255)),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10),
                Visibility = Visibility.Collapsed,
                Child = confirmStack
            };

            var pcButtons = Row();
            pcButtons.Children.Add(pcReopen);
            pcButtons.Children.Add(pcClose);
            pcButtons.Children.Add(pcRevoke);
            var pcStack = new StackPanel { Spacing = 6 };
            pcStack.Children.Add(pcInfo);
            pcStack.Children.Add(pcCode);
            pcStack.Children.Add(pairConfirmCard);
            pcStack.Children.Add(pcButtons);
            pcPanel = new Border {
                BorderThickness = new Thickness(1),
                BorderBrush = new SolidColorBrush(Color.FromArgb(255, 96, 112, 130)),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10),
                Visibility = Visibility.Collapsed,
                Child = pcStack
            };

            var bar = new Grid { ColumnSpacing = 8 };
            bar.ColumnDefinitions.Add(new ColumnDefinition());
            bar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Grid.SetColumn(open, 1);
            bar.Children.Add(address);
            bar.Children.Add(open);
            toolbar.Children.Add(new ScrollViewer {
                Content = tabs,
                HorizontalScrollMode = ScrollMode.Enabled,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                VerticalScrollMode = ScrollMode.Disabled,
                VerticalScrollBarVisibility = ScrollBarVisibility.Disabled
            });
            toolbar.Children.Add(setup);
            toolbar.Children.Add(pcPanel);
            toolbar.Children.Add(bar);
            toolbar.Children.Add(status);
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            layout.RowDefinitions.Add(new RowDefinition());
            layout.Children.Add(toolbar);
            Content = layout;

            var settings = ApplicationData.Current.LocalSettings.Values;
            if (settings.ContainsKey("exit")) {
                lastSavedExit = settings["exit"] as string ?? "";
                exit.Text = lastSavedExit;
            }
            if (settings.ContainsKey("registered")) {
                registered = true;
                lastSavedRegistered = true;
            }
            Select(direct);

            directTab.Click += (s, e) => Select(direct);
            tunnelTab.Click += (s, e) => Select(tunnel);
            network.Click += (s, e) => {
                Select(tunnel);
                manualSetupOpen = !manualSetupOpen || !hasExit;
                UpdateVisibility();
            };
            pcSetup.Click += async (s, e) => await OpenPcSetup();
            pcReopen.Click += async (s, e) => await OpenPcSetup();
            pcClose.Click += async (s, e) => await ClosePcSetup();
            pcRevoke.Click += async (s, e) => await RequestOrConfirmRevoke();
            pairApprove.Click += async (s, e) => await ApproveActivePair();
            pairReject.Click += async (s, e) => await RejectActivePair();
            okko.Click += async (s, e) => await Shortcut(direct, "https://okko.ru/");
            youtube.Click += async (s, e) => await Shortcut(tunnel, "https://www.youtube.com/");
            connect.Click += async (s, e) => await ConnectNode();
            repair.Click += async (s, e) => await RepairTunnel();
            stateTimer.Tick += (s, e) => PollState();
            Loaded += async (s, e) => await OnLoaded();
            Unloaded += (s, e) => {
                stateTimer.Stop();
                tunnel.CancelLifetime();
                direct.CancelLifetime();
            };
            open.Click += async (s, e) => await Navigate();
            address.KeyDown += async (s, e) => {
                if (e.Key == Windows.System.VirtualKey.Enter) await Navigate();
            };
        }

        void CloseTabView(Tab tab) {
            tab.CancelLifetime();
            if (tab.View != null) {
                var view = tab.View;
                tab.View = null;
                try { layout.Children.Remove(view); } catch { }
                try { view.Close(); } catch { Bridge.TraceUI("CloseTabView:CloseError"); }
            }
        }

        async Task OnLoaded() {
            var path = ApplicationData.Current.LocalFolder.Path;
            var settings = ApplicationData.Current.LocalSettings.Values;
            bool hadLegacyRegistered = settings.ContainsKey("registered");
            legacyAutoConnectPending = hadLegacyRegistered;
            if (!lanStarted) {
                lanStarted = true;
                try {
                    string lanErr = await Task.Run(() => Bridge.StartLanServer(path, DefaultLanPort));
                    if (lanErr.Length > 0) pcInfo.Text = "Ошибка LAN-управления: " + lanErr;
                } catch (Exception ex) {
                    pcInfo.Text = "Ошибка запуска LAN-управления: " + ex.Message;
                }
            }
            await RefreshSnapshotAsync(true, true);
            stateTimer.Start();
            if (!connected && (registered || hadLegacyRegistered)) await ConnectNode();
            legacyAutoConnectPending = false;
        }

        void UpdateVisibility() {
            bool onTunnel = active == tunnel;
            var setupVis = onTunnel && (!hasExit || manualSetupOpen || !registered) ? Visibility.Visible : Visibility.Collapsed;
            if (setup.Visibility != setupVis) setup.Visibility = setupVis;
            var keyVis = registered ? Visibility.Collapsed : Visibility.Visible;
            if (key.Visibility != keyVis) key.Visibility = keyVis;
            // Manual retry must be available on Xbox both before first connect and after a drop.
            bool showRepair = onTunnel && (connected || registered || hasFailure || autoRecovering);
            var repairVis = showRepair ? Visibility.Visible : Visibility.Collapsed;
            if (repair.Visibility != repairVis) repair.Visibility = repairVis;
            var pcVis = pcPanelVisible ? Visibility.Visible : Visibility.Collapsed;
            if (pcPanel.Visibility != pcVis) pcPanel.Visibility = pcVis;
        }

        static void SetMutedSafe(Tab tab, bool muted) {
            try {
                if (!tab.Failed && tab.View != null && tab.View.CoreWebView2 != null)
                    tab.View.CoreWebView2.IsMuted = muted;
            } catch { }
        }

        void Select(Tab tab) {
            if (active == tab) return;
            if (active != null) {
                active.Address = address.Text;
                if (active.View != null) {
                    active.View.Visibility = Visibility.Collapsed;
                    SetMutedSafe(active, true);
                }
            }
            active = tab;
            if (tab.View != null) {
                tab.View.Visibility = Visibility.Visible;
                SetMutedSafe(tab, false);
            }
            directTab.Content = tab == direct ? "● Напрямую" : "Напрямую";
            tunnelTab.Content = tab == tunnel ? "● Tailscale" : "Tailscale";
            address.Text = tab.Address;
            status.Text = tab.Status;
            UpdateVisibility();
        }

        void Report(Tab tab, string message) {
            tab.Status = message ?? "";
            if (active == tab) status.Text = tab.Status;
        }

        async Task OpenPcSetup() {
            Select(tunnel);
            pcPanelVisible = true;
            UpdateVisibility();
            try {
                string err = await Task.Run(() => Bridge.OpenPairingWindow(DefaultPairWindowSec));
                if (err.Length > 0) pcInfo.Text = "Не удалось открыть сопряжение: " + err;
            } catch (Exception ex) {
                pcInfo.Text = "Ошибка сопряжения: " + ex.Message;
            }
            await RefreshSnapshotAsync(true, false);
        }

        async Task ClosePcSetup() {
            pcPanelVisible = false;
            pairingOpen = false;
            activePairId = "";
            UpdateVisibility();
            try { await Task.Run(Bridge.ClosePairingWindow); } catch { }
        }

        async Task ApproveActivePair() {
            var id = activePairId;
            if (string.IsNullOrEmpty(id)) return;
            activePairId = "";
            try { await Task.Run(() => Bridge.ApprovePair(id)); } catch { }
            await RefreshSnapshotAsync(true, false);
        }

        async Task RejectActivePair() {
            var id = activePairId;
            if (string.IsNullOrEmpty(id)) return;
            activePairId = "";
            try { await Task.Run(() => Bridge.RejectPair(id)); } catch { }
            await RefreshSnapshotAsync(true, false);
        }

        async Task RequestOrConfirmRevoke() {
            if (DateTime.UtcNow <= revokeConfirmUntil) {
                revokeConfirmUntil = DateTime.MinValue;
                int revoked = -1;
                try { revoked = await Task.Run(Bridge.RevokeAll); } catch { }
                pcRevoke.Content = "Отозвать доверенные ПК";
                Report(tunnel, revoked >= 0
                    ? "Доверие отозвано (" + revoked + " ПК). Для нового подключения нажмите «Настроить с ПК»."
                    : "Не удалось отозвать доверенные ПК.");
                await RefreshSnapshotAsync(true, false);
                return;
            }
            revokeConfirmUntil = DateTime.UtcNow.AddSeconds(6);
            pcRevoke.Content = "Подтвердить отзыв всех ПК";
        }

        async void PollState() {
            tickCount++;
            // Record UI timer heartbeat unconditionally so a live UI is never masked
            // by an in-flight snapshot, and a frozen UI stops advancing ui_heartbeat_at.
            if (tickCount % 5 == 0) Bridge.HeartbeatUI();
            if (revokeConfirmUntil != DateTime.MinValue && DateTime.UtcNow > revokeConfirmUntil) {
                revokeConfirmUntil = DateTime.MinValue;
                pcRevoke.Content = trustedCount > 0
                    ? "Отозвать доверенные ПК (" + trustedCount + ")"
                    : "Отозвать доверенные ПК";
            }
            if (!snapshotGate.Wait(0)) return;
            try {
                bool forceTick = pcPanelVisible && pairingOpen && (tickCount % 3 == 0);
                ulong seq = await Task.Run(Bridge.SnapshotSeq);
                if (seq != lastSeq || forceTick) {
                    var snap = await Task.Run(Bridge.Snapshot);
                    if (snap != null && snap.Seq >= lastSeq) {
                        lastSeq = snap.Seq;
                        ApplySnapshot(snap, false);
                    }
                }
            } catch { }
            finally { snapshotGate.Release(); }
        }

        async Task RefreshSnapshotAsync(bool force, bool forceStatus) {
            await snapshotGate.WaitAsync();
            try {
                var snap = await Task.Run(Bridge.Snapshot);
                if (snap == null || snap.Seq < lastSeq) return;
                if (!force && snap.Seq == lastSeq && !(pcPanelVisible && pairingOpen)) return;
                lastSeq = snap.Seq;
                ApplySnapshot(snap, forceStatus);
            } catch { }
            finally { snapshotGate.Release(); }
        }

        void ApplySnapshot(UiSnapshot snap, bool forceStatus) {
            trustedCount = snap.TrustedCount;
            pairingOpen = snap.PairingOpen;
            if (revokeConfirmUntil == DateTime.MinValue) {
                string label = trustedCount > 0
                    ? "Отозвать доверенные ПК (" + trustedCount + ")"
                    : "Отозвать доверенные ПК";
                if ((pcRevoke.Content as string) != label) pcRevoke.Content = label;
            }

            if (snap.PendingPair != null && !string.IsNullOrEmpty(snap.PendingPair.Id)) {
                pcPanelVisible = true;
                activePairId = snap.PendingPair.Id;
                pairConfirmText.Text =
                    "Запрос сопряжения от ПК: " + snap.PendingPair.ClientName + " (" + snap.PendingPair.ClientIP + ")\n" +
                    "Код сверки (SAS): " + snap.PendingPair.SAS + "  •  Отпечаток ПК: " + snap.PendingPair.ClientFingerprint + "\n" +
                    "Сверьте код на ПК и нажмите «Разрешить ПК» (осталось " + snap.PendingPair.RemainingSec + " с).";
                pairConfirmCard.Visibility = Visibility.Visible;
            } else {
                activePairId = "";
                if (pairConfirmCard.Visibility != Visibility.Collapsed)
                    pairConfirmCard.Visibility = Visibility.Collapsed;
            }

            if (snap.LANReady) {
                string addrs = (snap.LANAddresses != null && snap.LANAddresses.Length > 0)
                    ? string.Join(", ", snap.LANAddresses.Select(a => a + ":" + snap.LANPort))
                    : "локальный IPv4 не найден — проверьте сеть в системных настройках Xbox";
                string infoText =
                    "Управление с ПК (LAN TLS 1.3): " + addrs + "\n" +
                    "Отпечаток Xbox: " + (snap.CertFingerprint ?? "—") + "  •  Доверенных ПК: " + snap.TrustedCount;
                if (pcInfo.Text != infoText) pcInfo.Text = infoText;
                string codeText = (snap.PairingOpen && !string.IsNullOrEmpty(snap.PairingCode))
                    ? "Код сопряжения: " + snap.PairingCode + "  (осталось " + snap.PairingRemainingSec + " с)"
                    : "Окно сопряжения закрыто. Нажмите «Новый код (120 с)», чтобы подключить новый ПК.";
                if (pcCode.Text != codeText) pcCode.Text = codeText;
                if (pcCode.Visibility != Visibility.Visible) pcCode.Visibility = Visibility.Visible;
            } else if (!string.IsNullOrEmpty(snap.LANError)) {
                pcInfo.Text = "LAN-управление недоступно: " + snap.LANError;
                pcCode.Visibility = Visibility.Collapsed;
            }

            var ts = snap.Tailscale;
            if (ts != null) {
                var settings = ApplicationData.Current.LocalSettings.Values;
                registered = ts.Registered;
                if (registered) {
                    if (lastSavedRegistered != true) {
                        settings["registered"] = true;
                        lastSavedRegistered = true;
                    }
                } else if (ts.FailureKind == "registration_required" || ts.FailureKind == "auth_failed" || !legacyAutoConnectPending) {
                    if (lastSavedRegistered != false) {
                        settings.Remove("registered");
                        lastSavedRegistered = false;
                    }
                }
                string snapExit = ts.ExitIP ?? "";
                if (snapExit != activeExit) {
                    activeExit = snapExit;
                    hasExit = snapExit.Length > 0;
                    if (lastSavedExit != snapExit) {
                        settings["exit"] = snapExit;
                        lastSavedExit = snapExit;
                    }
                    if (exit.FocusState == FocusState.Unfocused) exit.Text = snapExit;
                } else {
                    hasExit = ts.HasExit;
                }

                // If a PC CLI setup/exit-node switch changed generation, tear down the old
                // tunnel WebView so stale requests cannot leak across exit nodes.
                if (ts.Generation != tunnelGeneration) {
                    CloseTabView(tunnel);
                    tunnelGeneration = ts.Generation;
                }

                connected = ts.Connected;
                autoRecovering = ts.AutoRecovering;
                hasFailure = !string.IsNullOrEmpty(ts.FailureKind) || ts.State == "error" || ts.State == "degraded";

                string combined = ts.Message ?? "";
                if (!string.IsNullOrEmpty(ts.Hint)) {
                    combined = combined.Length > 0 ? combined + " " + ts.Hint : ts.Hint;
                }
                if (combined.Length > 0 && (forceStatus || combined != lastGoMessage)) {
                    lastGoMessage = combined;
                    Report(tunnel, combined);
                }
            }

            UpdateVisibility();
        }

        async Task Shortcut(Tab tab, string url) {
            if (!open.IsEnabled) return;
            Select(tab);
            address.Text = url;
            await Navigate();
        }

        async Task RepairTunnel() {
            if (!repair.IsEnabled || !connect.IsEnabled) return;
            repair.IsEnabled = connect.IsEnabled = false;
            Report(tunnel, "Восстанавливаю соединение Tailscale…");
            try {
                string error = await Task.Run(Bridge.Repair);
                await RefreshSnapshotAsync(true, true);
                if (error.Length > 0) {
                    hasFailure = true;
                    Report(tunnel, error);
                } else if (string.IsNullOrEmpty(tunnel.Status) || tunnel.Status == "Восстанавливаю соединение Tailscale…") {
                    Report(tunnel,
                        (hasExit ? "Exit Node отвечает. " : "Соединения Tailscale обновлены. ") +
                        "Если страница не загрузилась, нажмите «Открыть».");
                }
            } catch (Exception ex) {
                hasFailure = true;
                Report(tunnel, ex.Message);
            } finally {
                repair.IsEnabled = connect.IsEnabled = true;
                UpdateVisibility();
            }
        }

        async Task ConnectNode() {
            if (!connect.IsEnabled || (connected && !open.IsEnabled)) return;
            connect.IsEnabled = repair.IsEnabled = key.IsEnabled = exit.IsEnabled = false;
            string ip = exit.Text.Trim();
            var secret = Bridge.Utf8(key.Password);
            key.Password = "";
            try {
                connected = hasExit = false;
                tunnelGeneration = 0;
                CloseTabView(tunnel);
                var path = ApplicationData.Current.LocalFolder.Path;
                Report(tunnel, "Подключение к Tailscale (ожидание сети до 30 с)…");
                long generation = 0;
                string error = await Task.Run(() => Bridge.Connect(path, secret, ip, out generation));
                await RefreshSnapshotAsync(true, true);
                if (error.Length != 0) {
                    hasFailure = true;
                    if (string.IsNullOrEmpty(tunnel.Status) || tunnel.Status.StartsWith("Подключение к Tailscale"))
                        Report(tunnel, error);
                    return;
                }
                var settings = ApplicationData.Current.LocalSettings.Values;
                settings["registered"] = true;
                settings["exit"] = ip;
                lastSavedRegistered = true;
                lastSavedExit = ip;
                registered = true;
                activeExit = ip;
                hasExit = ip.Length > 0;
                if (hasExit) manualSetupOpen = false;
                tunnelGeneration = generation;
                connected = true;
                hasFailure = false;
                if (string.IsNullOrEmpty(tunnel.Status) || tunnel.Status.StartsWith("Подключение к Tailscale")) {
                    Report(tunnel, hasExit ? "Подключено через " + ip + ". Нажмите «Открыть»." :
                        "Подключено только к tailnet. Для YouTube укажите Exit Node и подключитесь снова.");
                }
            } catch (Exception ex) {
                hasFailure = true;
                Report(tunnel, ex.Message);
            } finally {
                Array.Clear(secret, 0, secret.Length);
                connect.IsEnabled = repair.IsEnabled = key.IsEnabled = exit.IsEnabled = true;
                UpdateVisibility();
            }
        }

        static bool IsTailHost(Uri uri) {
            if (uri.Host.EndsWith(".ts.net", StringComparison.OrdinalIgnoreCase)) return true;
            if (!System.Net.IPAddress.TryParse(uri.DnsSafeHost, out var ip)) return false;
            byte[] b = ip.GetAddressBytes();
            return b.Length == 4 ? b[0] == 100 && b[1] >= 64 && b[1] <= 127 :
                b.Take(6).SequenceEqual(new byte[] { 0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0 });
        }

        static bool Valid(Uri uri) =>
            (uri.Scheme == "https" || uri.Scheme == "http") && uri.UserInfo.Length == 0;

        static async Task<string> WithTimeout(IAsyncOperation<string> op, int timeoutMs, string label) {
            var task = op.AsTask();
            var done = await Task.WhenAny(task, Task.Delay(timeoutMs));
            if (done != task) throw new TimeoutException("Таймаут " + label + " (" + timeoutMs + " мс)");
            return await task;
        }

        async Task Navigate() {
            if (!open.IsEnabled) return;
            var tab = active;
            if (!Uri.TryCreate(address.Text.Trim(), UriKind.Absolute, out var target) || !Valid(target)) {
                Report(tab, "Введите полный адрес http:// или https://"); return;
            }
            bool local = IsTailHost(target);
            if (tab == direct && local) { Report(tab, "Используйте вкладку Tailscale"); return; }
            if (tab == tunnel && (!connected || (!local && !hasExit))) {
                manualSetupOpen = true;
                UpdateVisibility();
                if (connect.IsEnabled)
                    Report(tab, "Подключите Tailscale (или нажмите «Настроить с ПК» / «Восстановить Tailscale»). Для публичных сайтов нужен IP Exit Node.");
                return;
            }
            open.IsEnabled = false;
            try {
                string origin = local ? target.GetLeftPart(UriPartial.Authority) : null;
                long generation = tab == tunnel ? tunnelGeneration : 0;
                if (tab.View == null || tab.Failed || tab.Lifetime == null || tab.PrivateOrigin != origin || tab.Generation != generation) {
                    CloseTabView(tab);
                    tab.PrivateOrigin = origin;
                    tab.Generation = generation;
                    tab.Failed = true;
                    tab.Lifetime = new CancellationTokenSource();
                    tab.View = new WebView();
                    Grid.SetRow(tab.View, 1);
                    layout.Children.Add(tab.View);
                    Bridge.TraceUI(tab == tunnel ? "Navigate:Tunnel:EnsureWV2" : "Navigate:Direct:EnsureWV2");
                    await tab.View.EnsureCoreWebView2Async();
                    Bridge.TraceUI(tab == tunnel ? "Navigate:Tunnel:Configure" : "Navigate:Direct:Configure");
                    await Configure(tab, tab.View.CoreWebView2, origin, generation, tab.Lifetime.Token);
                    tab.Failed = false;
                }
                Report(tab, tab == direct ? "Напрямую" : local ? "Внутри tailnet" : "Exit Node " + activeExit);
                Bridge.TraceUI(tab == tunnel ? "Navigate:Tunnel:Go" : "Navigate:Direct:Go");
                tab.View.CoreWebView2.Navigate(target.AbsoluteUri);
                Bridge.TraceUI(tab == tunnel ? "Navigate:Tunnel:Started" : "Navigate:Direct:Started");
            } catch (Exception ex) {
                Bridge.TraceUI("Navigate:Error");
                Report(tab, ex.Message);
            } finally { open.IsEnabled = true; }
        }

        async Task Configure(Tab tab, CoreWebView2 core, string origin, long generation, CancellationToken ct) {
            var owner = tab.View;
            core.NewWindowRequested += (s, e) => { e.Handled = true; };
            core.NavigationStarting += (s, e) => {
                if (ct.IsCancellationRequested || tab.View != owner) {
                    e.Cancel = true;
                    return;
                }
                if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out var u) || !Valid(u) ||
                    (origin != null ? u.GetLeftPart(UriPartial.Authority) != origin : IsTailHost(u))) {
                    e.Cancel = true;
                    Report(tab, "Откройте другой узел через адресную строку");
                } else {
                    tab.Address = e.Uri;
                    if (active == tab) address.Text = e.Uri;
                }
            };
            if (tab == tunnel) {
                // Service/shared worker filters are profile-wide and could capture
                // Okko requests from the direct tab. Intercept this document only.
                try {
                    Bridge.TraceUI("Configure:CDP:Network.enable");
                    await WithTimeout(core.CallDevToolsProtocolMethodAsync("Network.enable", "{}"), CdpTimeoutMs, "CDP Network.enable");
                    Bridge.TraceUI("Configure:CDP:BypassSW");
                    await WithTimeout(core.CallDevToolsProtocolMethodAsync("Network.setBypassServiceWorker", "{\"bypass\":true}"), CdpTimeoutMs, "CDP BypassSW");
                    Bridge.TraceUI("Configure:CDP:CacheDisabled");
                    await WithTimeout(core.CallDevToolsProtocolMethodAsync("Network.setCacheDisabled", "{\"cacheDisabled\":true}"), CdpTimeoutMs, "CDP CacheDisabled");
                } catch (Exception ex) {
                    Bridge.TraceUI("Configure:CDP:Error");
                    throw new InvalidOperationException("Не удалось настроить сеть WebView2 для Tailscale. " + ex.Message, ex);
                }
                Bridge.TraceUI("Configure:Filter");
                foreach (string filter in new[] { "https://*", "http://*" })
                    core.AddWebResourceRequestedFilter(filter, CoreWebView2WebResourceContext.All,
                        CoreWebView2WebResourceRequestSourceKinds.Document);
                bool ownerClosed = false;
                Action abortOwner = () => {
                    if (ownerClosed) return;
                    ownerClosed = true;
                    if (tab.View == owner) {
                        CloseTabView(tab);
                        tab.Failed = true;
                    } else {
                        try { layout.Children.Remove(owner); } catch { }
                        try { owner.Close(); } catch { Bridge.TraceUI("AbortOwner:CloseError"); }
                    }
                };
                core.WebResourceRequested += (s, e) => Bridge.Forward(core, e, origin, generation, ct,
                    () => tab.View == owner && tunnelGeneration == generation, abortOwner, msg => Report(tab, msg));
                Bridge.TraceUI("Configure:Tunnel:Done");
            }
            core.IsMuted = tab != active;
            core.ContainsFullScreenElementChanged += (s, e) => {
                if (!ct.IsCancellationRequested && tab.View == owner && active == tab)
                    toolbar.Visibility = core.ContainsFullScreenElement ? Visibility.Collapsed : Visibility.Visible;
            };
            core.ProcessFailed += (s, e) => {
                if (ct.IsCancellationRequested || tab.View != owner) return;
                tab.Failed = true;
                tab.CancelLifetime();
                if (active == tab) toolbar.Visibility = Visibility.Visible;
                Report(tab, "Сбой WebView. Нажмите «Открыть» для перезапуска.");
            };
        }
    }
}
