using System;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Web.WebView2.Core;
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

        sealed class Tab {
            public WebView View;
            public string Address;
            public string Status = "";
            public string PrivateOrigin;
            public long Generation;
            public bool Failed;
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

        Tab active;
        bool connected, hasExit, registered, autoRecovering, hasFailure;
        bool manualSetupOpen;
        bool legacyAutoConnectPending;
        bool pcPanelVisible;
        bool lanStarted;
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
            if (settings.ContainsKey("exit")) exit.Text = settings["exit"] as string ?? "";
            if (settings.ContainsKey("registered")) registered = true;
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
            pcClose.Click += (s, e) => ClosePcSetup();
            pcRevoke.Click += (s, e) => RequestOrConfirmRevoke();
            pairApprove.Click += (s, e) => ApproveActivePair();
            pairReject.Click += (s, e) => RejectActivePair();
            okko.Click += async (s, e) => await Shortcut(direct, "https://okko.ru/");
            youtube.Click += async (s, e) => await Shortcut(tunnel, "https://www.youtube.com/");
            connect.Click += async (s, e) => await ConnectNode();
            repair.Click += async (s, e) => await RepairTunnel();
            stateTimer.Tick += (s, e) => PollState();
            Loaded += async (s, e) => await OnLoaded();
            Unloaded += (s, e) => stateTimer.Stop();
            open.Click += async (s, e) => await Navigate();
            address.KeyDown += async (s, e) => {
                if (e.Key == Windows.System.VirtualKey.Enter) await Navigate();
            };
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
            RefreshSnapshot(true);
            stateTimer.Start();
            if (!connected && (registered || hadLegacyRegistered)) await ConnectNode();
            legacyAutoConnectPending = false;
        }

        void UpdateVisibility() {
            bool onTunnel = active == tunnel;
            setup.Visibility = onTunnel && (!hasExit || manualSetupOpen || !registered) ? Visibility.Visible : Visibility.Collapsed;
            key.Visibility = registered ? Visibility.Collapsed : Visibility.Visible;
            // Manual retry must be available on Xbox both before first connect and after a drop.
            bool showRepair = onTunnel && (connected || registered || hasFailure || autoRecovering);
            repair.Visibility = showRepair ? Visibility.Visible : Visibility.Collapsed;
            pcPanel.Visibility = pcPanelVisible ? Visibility.Visible : Visibility.Collapsed;
        }

        void Select(Tab tab) {
            if (active == tab) return;
            if (active != null) {
                active.Address = address.Text;
                if (active.View != null) {
                    active.View.Visibility = Visibility.Collapsed;
                    if (!active.Failed && active.View.CoreWebView2 != null)
                        active.View.CoreWebView2.IsMuted = true;
                }
            }
            active = tab;
            if (tab.View != null) {
                tab.View.Visibility = Visibility.Visible;
                if (!tab.Failed && tab.View.CoreWebView2 != null)
                    tab.View.CoreWebView2.IsMuted = false;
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
            RefreshSnapshot(true);
        }

        void ClosePcSetup() {
            try { Bridge.ClosePairingWindow(); } catch { }
            pcPanelVisible = false;
            activePairId = "";
            UpdateVisibility();
        }

        void ApproveActivePair() {
            if (string.IsNullOrEmpty(activePairId)) return;
            try { Bridge.ApprovePair(activePairId); } catch { }
            activePairId = "";
            RefreshSnapshot(true);
        }

        void RejectActivePair() {
            if (string.IsNullOrEmpty(activePairId)) return;
            try { Bridge.RejectPair(activePairId); } catch { }
            activePairId = "";
            RefreshSnapshot(true);
        }

        void RequestOrConfirmRevoke() {
            if (DateTime.UtcNow <= revokeConfirmUntil) {
                revokeConfirmUntil = DateTime.MinValue;
                int revoked = -1;
                try { revoked = Bridge.RevokeAll(); } catch { }
                pcRevoke.Content = "Отозвать доверенные ПК";
                Report(tunnel, revoked >= 0
                    ? "Доверие отозвано (" + revoked + " ПК). Для нового подключения нажмите «Настроить с ПК»."
                    : "Не удалось отозвать доверенные ПК.");
                RefreshSnapshot(true);
                return;
            }
            revokeConfirmUntil = DateTime.UtcNow.AddSeconds(6);
            pcRevoke.Content = "Подтвердить отзыв всех ПК";
        }

        void PollState() {
            tickCount++;
            if (revokeConfirmUntil != DateTime.MinValue && DateTime.UtcNow > revokeConfirmUntil) {
                revokeConfirmUntil = DateTime.MinValue;
                pcRevoke.Content = trustedCount > 0
                    ? "Отозвать доверенные ПК (" + trustedCount + ")"
                    : "Отозвать доверенные ПК";
            }
            try {
                ulong seq = Bridge.SnapshotSeq();
                bool forceTick = pcPanelVisible && (tickCount % 3 == 0);
                if (seq != lastSeq || forceTick) RefreshSnapshot(false);
            } catch { }
        }

        void RefreshSnapshot(bool force) {
            try {
                var snap = Bridge.Snapshot();
                if (snap == null) return;
                if (!force && snap.Seq == lastSeq && !pcPanelVisible) return;
                lastSeq = snap.Seq;
                ApplySnapshot(snap);
            } catch { }
        }

        void ApplySnapshot(UiSnapshot snap) {
            trustedCount = snap.TrustedCount;
            if (revokeConfirmUntil == DateTime.MinValue) {
                pcRevoke.Content = trustedCount > 0
                    ? "Отозвать доверенные ПК (" + trustedCount + ")"
                    : "Отозвать доверенные ПК";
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
                pairConfirmCard.Visibility = Visibility.Collapsed;
            }

            if (snap.LANReady) {
                string addrs = (snap.LANAddresses != null && snap.LANAddresses.Length > 0)
                    ? string.Join(", ", snap.LANAddresses.Select(a => a + ":" + snap.LANPort))
                    : "локальный IPv4 не найден — проверьте сеть в системных настройках Xbox";
                pcInfo.Text =
                    "Управление с ПК (LAN TLS 1.3): " + addrs + "\n" +
                    "Отпечаток Xbox: " + (snap.CertFingerprint ?? "—") + "  •  Доверенных ПК: " + snap.TrustedCount;
                if (snap.PairingOpen && !string.IsNullOrEmpty(snap.PairingCode)) {
                    pcCode.Text = "Код сопряжения: " + snap.PairingCode + "  (осталось " + snap.PairingRemainingSec + " с)";
                    pcCode.Visibility = Visibility.Visible;
                } else {
                    pcCode.Text = "Окно сопряжения закрыто. Нажмите «Новый код (120 с)», чтобы подключить новый ПК.";
                    pcCode.Visibility = Visibility.Visible;
                }
            } else if (!string.IsNullOrEmpty(snap.LANError)) {
                pcInfo.Text = "LAN-управление недоступно: " + snap.LANError;
                pcCode.Visibility = Visibility.Collapsed;
            }

            var ts = snap.Tailscale;
            if (ts != null) {
                var settings = ApplicationData.Current.LocalSettings.Values;
                registered = ts.Registered;
                if (registered) {
                    settings["registered"] = true;
                } else if (ts.FailureKind == "registration_required" || ts.FailureKind == "auth_failed" || !legacyAutoConnectPending) {
                    settings.Remove("registered");
                }
                string snapExit = ts.ExitIP ?? "";
                if (snapExit != activeExit) {
                    activeExit = snapExit;
                    hasExit = snapExit.Length > 0;
                    settings["exit"] = snapExit;
                    if (exit.FocusState == FocusState.Unfocused) exit.Text = snapExit;
                } else {
                    hasExit = ts.HasExit;
                }

                // If a PC CLI setup/exit-node switch changed generation, tear down the old
                // tunnel WebView so stale requests cannot leak across exit nodes.
                if (ts.Generation != tunnelGeneration) {
                    if (tunnel.View != null) {
                        layout.Children.Remove(tunnel.View);
                        tunnel.View.Close();
                        tunnel.View = null;
                    }
                    tunnelGeneration = ts.Generation;
                }

                connected = ts.Connected;
                autoRecovering = ts.AutoRecovering;
                hasFailure = !string.IsNullOrEmpty(ts.FailureKind) || ts.State == "error" || ts.State == "degraded";

                string combined = ts.Message ?? "";
                if (!string.IsNullOrEmpty(ts.Hint)) {
                    combined = combined.Length > 0 ? combined + " " + ts.Hint : ts.Hint;
                }
                if (combined.Length > 0) Report(tunnel, combined);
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
                RefreshSnapshot(true);
                if (error.Length > 0) {
                    hasFailure = true;
                    Report(tunnel, error);
                } else if (string.IsNullOrEmpty(tunnel.Status)) {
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
                if (tunnel.View != null) {
                    layout.Children.Remove(tunnel.View);
                    tunnel.View.Close();
                    tunnel.View = null;
                }
                var path = ApplicationData.Current.LocalFolder.Path;
                Report(tunnel, "Подключение к Tailscale (ожидание сети до 30 с)…");
                long generation = 0;
                string error = await Task.Run(() => Bridge.Connect(path, secret, ip, out generation));
                RefreshSnapshot(true);
                if (error.Length != 0) {
                    hasFailure = true;
                    if (string.IsNullOrEmpty(tunnel.Status)) Report(tunnel, error);
                    return;
                }
                var settings = ApplicationData.Current.LocalSettings.Values;
                settings["registered"] = true;
                settings["exit"] = ip;
                registered = true;
                activeExit = ip;
                hasExit = ip.Length > 0;
                if (hasExit) manualSetupOpen = false;
                tunnelGeneration = generation;
                connected = true;
                hasFailure = false;
                if (string.IsNullOrEmpty(tunnel.Status)) {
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
                if (tab.View == null || tab.Failed || tab.PrivateOrigin != origin || tab.Generation != generation) {
                    if (tab.View != null) {
                        layout.Children.Remove(tab.View);
                        tab.View.Close();
                    }
                    tab.PrivateOrigin = origin;
                    tab.Generation = generation;
                    tab.Failed = true;
                    tab.View = new WebView();
                    Grid.SetRow(tab.View, 1);
                    layout.Children.Add(tab.View);
                    await tab.View.EnsureCoreWebView2Async();
                    await Configure(tab, tab.View.CoreWebView2, origin, generation);
                    tab.Failed = false;
                }
                Report(tab, tab == direct ? "Напрямую" : local ? "Внутри tailnet" : "Exit Node " + activeExit);
                tab.View.CoreWebView2.Navigate(target.AbsoluteUri);
            } catch (Exception ex) { Report(tab, ex.Message); }
            finally { open.IsEnabled = true; }
        }

        async Task Configure(Tab tab, CoreWebView2 core, string origin, long generation) {
            core.NewWindowRequested += (s, e) => { e.Handled = true; };
            core.NavigationStarting += (s, e) => {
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
                    await core.CallDevToolsProtocolMethodAsync("Network.enable", "{}");
                    await core.CallDevToolsProtocolMethodAsync("Network.setBypassServiceWorker", "{\"bypass\":true}");
                    await core.CallDevToolsProtocolMethodAsync("Network.setCacheDisabled", "{\"cacheDisabled\":true}");
                } catch (Exception ex) {
                    throw new InvalidOperationException("Не удалось настроить сеть WebView2 для Tailscale. " + ex.Message, ex);
                }
                foreach (string filter in new[] { "https://*", "http://*" })
                    core.AddWebResourceRequestedFilter(filter, CoreWebView2WebResourceContext.All,
                        CoreWebView2WebResourceRequestSourceKinds.Document);
                var owner = tab.View;
                core.WebResourceRequested += (s, e) => Bridge.Forward(core, e, origin, generation,
                    () => tab.View == owner && tunnelGeneration == generation, msg => Report(tab, msg));
            }
            core.IsMuted = tab != active;
            core.ContainsFullScreenElementChanged += (s, e) => {
                if (active == tab)
                    toolbar.Visibility = core.ContainsFullScreenElement ? Visibility.Collapsed : Visibility.Visible;
            };
            core.ProcessFailed += (s, e) => {
                tab.Failed = true;
                if (active == tab) toolbar.Visibility = Visibility.Visible;
                Report(tab, "Сбой WebView. Нажмите «Открыть» для перезапуска.");
            };
        }
    }
}
