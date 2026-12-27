// Command xbox-tail is the Linux CLI for pairing with and managing Xbox Tail Browser
// over a mutually authenticated, pinned TLS 1.3 LAN channel.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
	"xbox-tail-browser/native/internal/client"
	"xbox-tail-browser/native/internal/lan"
	"xbox-tail-browser/native/internal/tailscale"
)

const cliVersion = "0.3.0"

// Exit codes for predictable automation and agent consumption.
const (
	exitOK          = 0
	exitGeneral     = 1
	exitUsage       = 2
	exitAuthLAN     = 3
	exitNetwork     = 4
	exitTailscale   = 5
	exitExitNode    = 6
	exitInterrupted = 130
)

type cliOptions struct {
	Host       string
	Port       string
	ConfigPath string
	JSON       bool
}

type cliDeps struct {
	Secrets      tailscale.SecretStore
	StatusRunner tailscale.StatusRunner
	OAuthClient  *tailscale.OAuthClient
	PollInterval time.Duration
	ReadSecret   func(prompt string, stdin io.Reader, stderr io.Writer, isTTY bool) (string, error)
}

func defaultDeps() cliDeps {
	return cliDeps{
		Secrets:      tailscale.DefaultSecretStore(),
		StatusRunner: tailscale.DefaultStatusRunner,
		OAuthClient:  &tailscale.OAuthClient{},
		PollInterval: 1 * time.Second,
		ReadSecret:   readSecretLine,
	}
}

type jsonEnvelope struct {
	OK       bool   `json:"ok"`
	Command  string `json:"command"`
	Code     string `json:"code"`
	Message  string `json:"message,omitempty"`
	Error    string `json:"error,omitempty"`
	Hint     string `json:"hint,omitempty"`
	ExitCode int    `json:"exit_code"`
	Data     any    `json:"data,omitempty"`
}

func main() {
	stdinTTY := isTTYFile(os.Stdin)
	stdoutTTY := isTTYFile(os.Stdout)
	code := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, stdinTTY, stdoutTTY, defaultDeps())
	os.Exit(code)
}

func isTTYFile(f *os.File) bool {
	if f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func readSecretLine(prompt string, stdin io.Reader, stderr io.Writer, isTTY bool) (string, error) {
	if isTTY {
		if f, ok := stdin.(*os.File); ok {
			fmt.Fprint(stderr, prompt)
			b, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(stderr)
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(b)), nil
		}
	}
	r := bufio.NewReader(stdin)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `xbox-tail — управление Xbox Tail Browser по локальной сети (TLS 1.3)

Использование:
  xbox-tail pair <IP> [--name ИМЯ] [--pair-code-stdin] [--allow-plaintext-token] [--json]
      Первое сопряжение с Xbox (требует открыть «Настроить с ПК» на ТВ и подтвердить на Xbox)
      Токен ПК сохраняется в системном хранилище (secret-tool); без него сопряжение отклоняется,
      если не указан явный флаг --allow-plaintext-token (хранение в 0600 config.json)

  xbox-tail oauth set --client-id <ID> [--tag tag:xbox-browser] [--tailnet -] [--secret-stdin] [--json]
      Сохранить OAuth client_secret в системное хранилище (keyring) для выпуска одноразовых auth key
  xbox-tail oauth status [--json]
  xbox-tail oauth clear [--json]

  xbox-tail setup [--exit-node IP|ИМЯ | --no-exit-node] [--auth-key-stdin] [--json]
      Настроить Tailscale на Xbox: найти единственный онлайн Exit Node (или выбрать из списка),
      выпустить одноразовый не-ephemeral auth key через OAuth только если нужна регистрация

  xbox-tail status [--json]
      Показать состояние Tailscale, Exit Node, маршрута и стабильности (работает и без Tailscale)

  xbox-tail exit-node [list] [--source auto|xbox|local] [--json]
      Показать доступные Exit Node
  xbox-tail exit-node set <IP|ИМЯ|--none> [--json]
      Сменить или отключить Exit Node на Xbox (сохраняет выбор на консоли)

  xbox-tail reconnect [--json]
      Повторно подключить или восстановить Tailscale на Xbox (до первого входа и после обрыва)

  xbox-tail devices [--json]
      Список доверенных ПК на Xbox
  xbox-tail revoke [--id ID | --all | --local-only] [--json]
      Отозвать доступ ПК на Xbox и удалить локальную привязку

Общие флаги:
  --host <IP>       Переопределить локальный IPv4 Xbox
  --port <PORT>     Порт LAN-управления Xbox (по умолчанию 8744)
  --config <PATH>   Путь к config.json (или XBOX_TAIL_CONFIG)
  --json            Предсказуемый JSON-вывод для скриптов и агентов
  --version         Показать версию
  -h, --help        Показать справку

Коды возврата:
  0   Успех
  1   Общая ошибка
  2   Ошибка аргументов CLI
  3   Нет сопряжения / ошибка подлинности LAN / сертификат не совпал
  4   Сеть недоступна (Xbox или сеть Tailscale)
  5   Ошибка регистрации / авторизации / OAuth / ожидания одобрения устройства / keyring
  6   Exit Node или маршрут недоступен / несколько Exit Node в неинтерактивном режиме
  130 Прервано сигналом

Безопасность:
  - Секреты никогда не передаются в аргументах CLI и не печатаются в вывод/логи
  - OAuth-секрет хранится только в системном хранилище (secret-tool / OS keyring)
  - LAN-соединение использует TLS 1.3 с проверкой отпечатка сертификата Xbox (SHA-256)`)
}

func extractGlobalFlags(args []string) (cliOptions, []string, bool, bool, error) {
	var opts cliOptions
	var rest []string
	var showHelp, showVersion bool

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			showHelp = true
		case a == "--version":
			showVersion = true
		case a == "--json":
			opts.JSON = true
		case a == "--host":
			if i+1 >= len(args) {
				return opts, nil, false, false, errors.New("--host требует локальный IPv4-адрес")
			}
			i++
			opts.Host = args[i]
		case strings.HasPrefix(a, "--host="):
			opts.Host = strings.TrimPrefix(a, "--host=")
		case a == "--port":
			if i+1 >= len(args) {
				return opts, nil, false, false, errors.New("--port требует номер порта")
			}
			i++
			opts.Port = args[i]
		case strings.HasPrefix(a, "--port="):
			opts.Port = strings.TrimPrefix(a, "--port=")
		case a == "--config":
			if i+1 >= len(args) {
				return opts, nil, false, false, errors.New("--config требует путь к файлу")
			}
			i++
			opts.ConfigPath = args[i]
		case strings.HasPrefix(a, "--config="):
			opts.ConfigPath = strings.TrimPrefix(a, "--config=")
		default:
			rest = append(rest, a)
		}
	}
	return opts, rest, showHelp, showVersion, nil
}

func emitSuccess(opts cliOptions, stdout io.Writer, cmd, message string, data any) int {
	if opts.JSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(jsonEnvelope{
			OK:       true,
			Command:  cmd,
			Code:     "ok",
			Message:  lan.RedactSecrets(message),
			ExitCode: exitOK,
			Data:     data,
		})
		return exitOK
	}
	if message != "" {
		fmt.Fprintln(stdout, lan.RedactSecrets(message))
	}
	return exitOK
}

func emitError(opts cliOptions, stdout, stderr io.Writer, cmd string, exitCode int, code, msg, hint string, data any) int {
	cleanMsg := lan.RedactSecrets(msg)
	cleanHint := lan.RedactSecrets(hint)
	if opts.JSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(jsonEnvelope{
			OK:       false,
			Command:  cmd,
			Code:     code,
			Error:    cleanMsg,
			Hint:     cleanHint,
			ExitCode: exitCode,
			Data:     data,
		})
		return exitCode
	}
	fmt.Fprintf(stderr, "xbox-tail %s: %s\n", cmd, cleanMsg)
	if cleanHint != "" {
		fmt.Fprintf(stderr, "Подсказка: %s\n", cleanHint)
	}
	return exitCode
}

func classifyCLIError(err error) (exitCode int, code, msg, hint string, status *lan.TailscaleStatus) {
	if err == nil {
		return exitOK, "ok", "", "", nil
	}
	if errors.Is(err, context.Canceled) {
		return exitInterrupted, "canceled", "Операция отменена", "", nil
	}
	if errors.Is(err, tailscale.ErrKeyringUnavailable) {
		return exitTailscale, "keyring_unavailable", err.Error(), "Установите libsecret-tools и убедитесь, что системный keyring разблокирован.", nil
	}
	if errors.Is(err, tailscale.ErrSecretNotFound) {
		return exitTailscale, "oauth_not_configured", "OAuth-секрет Tailscale не найден в системном хранилище", "Выполните: xbox-tail oauth set --client-id <ID> --tag tag:xbox-browser", nil
	}
	var apiErr *lan.APIError
	if errors.As(err, &apiErr) {
		code = apiErr.Code
		msg = apiErr.Message
		hint = apiErr.Hint
		status = apiErr.Status
		switch code {
		case "not_paired", "unauthorized", "invalid_pin", "pairing_closed", "server_auth_failed", "sas_mismatch", "pair_verify_failed", "lan_only":
			return exitAuthLAN, code, msg, hint, status
		case "invalid_host", "invalid_pair_code", "invalid_request", "invalid_json", lan.FailureInvalidExitNode:
			return exitUsage, code, msg, hint, status
		case lan.FailureNetworkUnreachable:
			return exitNetwork, code, msg, hint, status
		case lan.FailureRegistrationRequired, lan.FailureAuthFailed, lan.FailureApprovalPending:
			return exitTailscale, code, msg, hint, status
		case lan.FailureExitNodeUnavailable, lan.FailureRouteUnavailable:
			return exitExitNode, code, msg, hint, status
		case lan.FailureCanceled:
			return exitInterrupted, code, msg, hint, status
		default:
			if apiErr.HTTPStatus == 401 || apiErr.HTTPStatus == 403 {
				return exitAuthLAN, code, msg, hint, status
			}
			return exitGeneral, code, msg, hint, status
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return exitNetwork, "lan_unreachable", "Не удалось подключиться к Xbox по LAN: " + err.Error(), "Проверьте, что Xbox Tail Browser открыт и ПК находится в одной локальной сети с консолью.", nil
	}
	raw := err.Error()
	if strings.Contains(raw, "сертификат Xbox") {
		return exitAuthLAN, "cert_mismatch", raw, "Если приложение переустанавливалось, выполните xbox-tail revoke --local-only и повторно выполните xbox-tail pair <IP>.", nil
	}
	return exitGeneral, "error", raw, "", nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool, deps cliDeps) int {
	opts, rest, showHelp, showVersion, err := extractGlobalFlags(args)
	if err != nil {
		return emitError(opts, stdout, stderr, "cli", exitUsage, "invalid_args", err.Error(), "", nil)
	}
	if showVersion {
		if opts.JSON {
			return emitSuccess(opts, stdout, "version", "", map[string]string{"version": cliVersion})
		}
		fmt.Fprintf(stdout, "xbox-tail %s\n", cliVersion)
		return exitOK
	}
	if showHelp || len(rest) == 0 {
		printUsage(stdout)
		if len(rest) == 0 && !showHelp {
			return exitUsage
		}
		return exitOK
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := rest[0]
	subArgs := rest[1:]

	switch cmd {
	case "help":
		printUsage(stdout)
		return exitOK
	case "pair":
		return cmdPair(ctx, opts, subArgs, stdin, stdout, stderr, stdinIsTTY, deps)
	case "oauth":
		return cmdOAuth(ctx, opts, subArgs, stdin, stdout, stderr, stdinIsTTY, deps)
	case "setup":
		return cmdSetup(ctx, opts, subArgs, stdin, stdout, stderr, stdinIsTTY, stdoutIsTTY, deps)
	case "status":
		return cmdStatus(ctx, opts, subArgs, stdout, stderr, deps)
	case "exit-node":
		return cmdExitNode(ctx, opts, subArgs, stdout, stderr, deps)
	case "reconnect":
		return cmdReconnect(ctx, opts, subArgs, stdout, stderr, deps)
	case "devices":
		return cmdDevices(ctx, opts, subArgs, stdout, stderr, deps)
	case "revoke", "unpair":
		return cmdRevoke(ctx, opts, subArgs, stdout, stderr, deps)
	default:
		return emitError(opts, stdout, stderr, cmd, exitUsage, "unknown_command", fmt.Sprintf("неизвестная команда %q", cmd), "Выполните xbox-tail --help для списка команд.", nil)
	}
}

func cmdPair(ctx context.Context, opts cliOptions, args []string, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY bool, deps cliDeps) int {
	var host, name string
	var codeFromStdin, allowPlaintext bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--name":
			if i+1 >= len(args) {
				return emitError(opts, stdout, stderr, "pair", exitUsage, "invalid_args", "--name требует значение", "", nil)
			}
			i++
			name = args[i]
		case strings.HasPrefix(a, "--name="):
			name = strings.TrimPrefix(a, "--name=")
		case a == "--pair-code-stdin":
			codeFromStdin = true
		case a == "--allow-plaintext-token":
			allowPlaintext = true
		case a == "--pair-code" || strings.HasPrefix(a, "--pair-code="):
			return emitError(opts, stdout, stderr, "pair", exitUsage, "secret_in_args", "передача кода сопряжения через аргументы запрещена", "Используйте интерактивный ввод или --pair-code-stdin.", nil)
		case strings.HasPrefix(a, "-"):
			return emitError(opts, stdout, stderr, "pair", exitUsage, "invalid_args", "неизвестный флаг "+a, "", nil)
		default:
			if host == "" {
				host = a
			} else {
				return emitError(opts, stdout, stderr, "pair", exitUsage, "invalid_args", "лишний аргумент "+a, "", nil)
			}
		}
	}
	if host == "" {
		host = strings.TrimSpace(opts.Host)
	}
	if host == "" {
		return emitError(opts, stdout, stderr, "pair", exitUsage, "invalid_args", "укажите локальный IPv4 Xbox: xbox-tail pair <IP>", "", nil)
	}
	if !lan.IsLocalIP(host) {
		return emitError(opts, stdout, stderr, "pair", exitUsage, "invalid_host", "укажите локальный IPv4-адрес Xbox (10.x / 172.16-31.x / 192.168.x)", "", nil)
	}
	// Refuse BEFORE starting pairing if no OS keyring is available unless explicitly opted in.
	if !allowPlaintext && (deps.Secrets == nil || !deps.Secrets.Available()) {
		return emitError(opts, stdout, stderr, "pair", exitTailscale, "keyring_unavailable",
			tailscale.ErrKeyringUnavailable.Error(),
			"Установите libsecret-tools (secret-tool) и разблокируйте keyring, либо передайте --allow-plaintext-token для явного сохранения LAN-токена в 0600 config.json.",
			nil)
	}
	port := strings.TrimSpace(opts.Port)
	if port == "" {
		port = lan.DefaultPort
	}
	if name == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			name = h
		} else {
			name = "linux-pc"
		}
	}

	if !codeFromStdin && !stdinIsTTY {
		return emitError(opts, stdout, stderr, "pair", exitUsage, "pair_code_required", "нужен 6-значный код сопряжения с экрана Xbox", "Нажмите «Настроить с ПК» на Xbox и передайте код через TTY или --pair-code-stdin.", nil)
	}
	readFn := deps.ReadSecret
	if readFn == nil {
		readFn = readSecretLine
	}
	code, err := readFn("Введите 6-значный код сопряжения с экрана Xbox: ", stdin, stderr, stdinIsTTY && !codeFromStdin)
	if err != nil {
		return emitError(opts, stdout, stderr, "pair", exitGeneral, "read_error", "не удалось прочитать код сопряжения: "+err.Error(), "", nil)
	}
	if len(lan.NormalizePairCode(code)) != 6 {
		return emitError(opts, stdout, stderr, "pair", exitUsage, "invalid_pair_code", "код сопряжения должен содержать 6 цифр", "", nil)
	}

	addr := net.JoinHostPort(host, port)
	sess, err := lan.StartAndVerifyPair(ctx, addr, name, code)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "pair", ec, c, m, h, st)
	}

	// Always display the SAS code and fingerprints on stderr BEFORE waiting for
	// TV confirmation (including in --json mode, keeping stdout clean for JSON).
	fmt.Fprintf(stderr, "Подлинность Xbox и ПК подтверждена (%s)\n", addr)
	fmt.Fprintf(stderr, "  Код сверки (SAS): %s\n", sess.SAS)
	fmt.Fprintf(stderr, "  Отпечаток Xbox:   %s\n", lan.FormatFingerprint(sess.CertSHA256))
	fmt.Fprintf(stderr, "  Отпечаток ПК:     %s\n", sess.ClientFingerprint)
	fmt.Fprintf(stderr, "Сверьте код на ТВ и нажмите «Разрешить ПК» на Xbox (ожидание до %d с)…\n", sess.ExpiresInSec)

	pollInterval := deps.PollInterval
	if pollInterval <= 0 {
		pollInterval = time.Second
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	deadline := time.Now().Add(time.Duration(sess.ExpiresInSec+10) * time.Second)

	for {
		res, perr := sess.Poll(ctx)
		if perr != nil {
			ec, c, m, h, st := classifyCLIError(perr)
			return emitError(opts, stdout, stderr, "pair", ec, c, m, h, st)
		}
		switch res.Status {
		case "approved":
			cfg, lerr := client.Load(opts.ConfigPath)
			if lerr != nil {
				cfg = &client.Config{}
			}
			cfg.Host = host
			cfg.Port = port
			cfg.CertSHA256 = sess.CertSHA256
			cfg.DeviceID = res.DeviceID
			cfg.DeviceName = lan.SanitizeClientName(name)
			cfg.PairedAt = time.Now().UTC()
			inKeyring, serr := client.SavePairedToken(ctx, deps.Secrets, cfg, res.Token, allowPlaintext)
			if serr != nil {
				ec, c, m, h, _ := classifyCLIError(serr)
				if h == "" {
					h = "Разблокируйте keyring или повторите с --allow-plaintext-token для явного сохранения LAN-токена в 0600 config.json."
				}
				return emitError(opts, stdout, stderr, "pair", ec, c, m, h, nil)
			}
			if err := client.Save(opts.ConfigPath, cfg); err != nil {
				return emitError(opts, stdout, stderr, "pair", exitGeneral, "config_save_error", "не удалось сохранить конфигурацию: "+err.Error(), "", nil)
			}
			data := map[string]any{
				"host":              host,
				"port":              port,
				"device_id":         res.DeviceID,
				"device_name":       cfg.DeviceName,
				"cert_fingerprint":  lan.FormatFingerprint(sess.CertSHA256),
				"sas":               sess.SAS,
				"token_in_keyring":  inKeyring,
				"plaintext_storage": !inKeyring,
			}
			msg := fmt.Sprintf("Сопряжение завершено: %s (%s). Отпечаток Xbox: %s", addr, res.DeviceID, lan.FormatFingerprint(sess.CertSHA256))
			return emitSuccess(opts, stdout, "pair", msg, data)
		case "denied":
			return emitError(opts, stdout, stderr, "pair", exitAuthLAN, "pair_denied", "сопряжение отклонено на Xbox", "", nil)
		case "expired":
			return emitError(opts, stdout, stderr, "pair", exitAuthLAN, "pair_expired", "время подтверждения на Xbox истекло", "Нажмите «Настроить с ПК» на Xbox и повторите попытку.", nil)
		}

		if time.Now().After(deadline) {
			return emitError(opts, stdout, stderr, "pair", exitAuthLAN, "pair_expired", "время ожидания подтверждения на Xbox истекло", "", nil)
		}
		select {
		case <-ctx.Done():
			return emitError(opts, stdout, stderr, "pair", exitInterrupted, "canceled", "сопряжение отменено", "", nil)
		case <-ticker.C:
		}
	}
}

func cmdOAuth(ctx context.Context, opts cliOptions, args []string, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY bool, deps cliDeps) int {
	if len(args) == 0 {
		return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_args", "использование: xbox-tail oauth <set|status|clear>", "", nil)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "set":
		var clientID, tag, tailnet string
		var secretFromStdin bool
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--client-id":
				if i+1 >= len(rest) {
					return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_args", "--client-id требует значение", "", nil)
				}
				i++
				clientID = rest[i]
			case strings.HasPrefix(a, "--client-id="):
				clientID = strings.TrimPrefix(a, "--client-id=")
			case a == "--tag":
				if i+1 >= len(rest) {
					return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_args", "--tag требует значение", "", nil)
				}
				i++
				tag = rest[i]
			case strings.HasPrefix(a, "--tag="):
				tag = strings.TrimPrefix(a, "--tag=")
			case a == "--tailnet":
				if i+1 >= len(rest) {
					return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_args", "--tailnet требует значение", "", nil)
				}
				i++
				tailnet = rest[i]
			case strings.HasPrefix(a, "--tailnet="):
				tailnet = strings.TrimPrefix(a, "--tailnet=")
			case a == "--secret-stdin":
				secretFromStdin = true
			case a == "--client-secret" || strings.HasPrefix(a, "--client-secret=") || a == "--secret" || strings.HasPrefix(a, "--secret="):
				return emitError(opts, stdout, stderr, "oauth", exitUsage, "secret_in_args", "передача OAuth-секрета в аргументах CLI запрещена", "Используйте скрытый ввод в TTY или --secret-stdin.", nil)
			default:
				return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_args", "неизвестный аргумент "+a, "", nil)
			}
		}
		clientID = strings.TrimSpace(clientID)
		if clientID == "" {
			return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_args", "укажите --client-id <Tailscale OAuth client ID>", "", nil)
		}
		if tag == "" {
			tag = tailscale.DefaultDeviceTag
		}
		validTag, err := tailscale.ValidateTag(tag)
		if err != nil {
			return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_tag", err.Error(), "", nil)
		}
		if tailnet == "" {
			tailnet = tailscale.DefaultTailnetSlug
		}
		if deps.Secrets == nil || !deps.Secrets.Available() {
			ec, c, m, h, _ := classifyCLIError(tailscale.ErrKeyringUnavailable)
			return emitError(opts, stdout, stderr, "oauth", ec, c, m, h, nil)
		}
		if !secretFromStdin && !stdinIsTTY {
			return emitError(opts, stdout, stderr, "oauth", exitUsage, "secret_required", "передайте OAuth client_secret через TTY или --secret-stdin", "", nil)
		}
		readFn := deps.ReadSecret
		if readFn == nil {
			readFn = readSecretLine
		}
		secret, err := readFn("Введите Tailscale OAuth client_secret (ввод скрыт): ", stdin, stderr, stdinIsTTY && !secretFromStdin)
		if err != nil {
			return emitError(opts, stdout, stderr, "oauth", exitGeneral, "read_error", "не удалось прочитать OAuth client_secret", "", nil)
		}
		if secret == "" {
			return emitError(opts, stdout, stderr, "oauth", exitUsage, "empty_secret", "OAuth client_secret не может быть пустым", "", nil)
		}
		label := "Xbox Tail Browser Tailscale OAuth (" + clientID + ")"
		if err := deps.Secrets.Store(ctx, tailscale.KeyringServiceOAuth, clientID, label, secret); err != nil {
			ec, c, m, h, _ := classifyCLIError(err)
			return emitError(opts, stdout, stderr, "oauth", ec, c, m, h, nil)
		}
		cfg, lerr := client.Load(opts.ConfigPath)
		if lerr != nil {
			cfg = &client.Config{}
		}
		cfg.OAuthClientID = clientID
		cfg.OAuthTag = validTag
		cfg.OAuthTailnet = tailnet
		if err := client.Save(opts.ConfigPath, cfg); err != nil {
			return emitError(opts, stdout, stderr, "oauth", exitGeneral, "config_save_error", err.Error(), "", nil)
		}
		return emitSuccess(opts, stdout, "oauth",
			fmt.Sprintf("OAuth настроен (client_id=%s, tag=%s). Секрет сохранён в системном хранилище.", clientID, validTag),
			map[string]any{
				"configured":        true,
				"client_id":         clientID,
				"tag":               validTag,
				"tailnet":           tailnet,
				"secret_in_keyring": true,
			})

	case "status":
		cfg, err := client.Load(opts.ConfigPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return emitError(opts, stdout, stderr, "oauth", exitGeneral, "config_error", err.Error(), "", nil)
		}
		keyringAvail := deps.Secrets != nil && deps.Secrets.Available()
		hasSecret := false
		clientID := ""
		tag := tailscale.DefaultDeviceTag
		tailnet := tailscale.DefaultTailnetSlug
		if cfg != nil && cfg.OAuthClientID != "" {
			clientID = cfg.OAuthClientID
			tag = cfg.OAuthTag
			tailnet = cfg.OAuthTailnet
			if keyringAvail {
				if _, lerr := deps.Secrets.Lookup(ctx, tailscale.KeyringServiceOAuth, clientID); lerr == nil {
					hasSecret = true
				}
			}
		}
		data := map[string]any{
			"configured":        clientID != "" && hasSecret,
			"client_id":         clientID,
			"tag":               tag,
			"tailnet":           tailnet,
			"keyring_available": keyringAvail,
			"secret_in_keyring": hasSecret,
		}
		if opts.JSON {
			return emitSuccess(opts, stdout, "oauth", "", data)
		}
		if clientID != "" && hasSecret {
			fmt.Fprintf(stdout, "Tailscale OAuth: настроен (client_id=%s, tag=%s, секрет в системном хранилище)\n", clientID, tag)
		} else {
			fmt.Fprintf(stdout, "Tailscale OAuth: не настроен (keyring доступен: %v)\n", keyringAvail)
		}
		return exitOK

	case "clear":
		cfg, err := client.Load(opts.ConfigPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return emitError(opts, stdout, stderr, "oauth", exitGeneral, "config_error", err.Error(), "", nil)
		}
		if cfg != nil && cfg.OAuthClientID != "" {
			if deps.Secrets != nil && deps.Secrets.Available() {
				_ = deps.Secrets.Clear(ctx, tailscale.KeyringServiceOAuth, cfg.OAuthClientID)
			}
			cfg.OAuthClientID = ""
			cfg.OAuthTag = ""
			cfg.OAuthTailnet = ""
			_ = client.Save(opts.ConfigPath, cfg)
		}
		return emitSuccess(opts, stdout, "oauth", "Данные Tailscale OAuth удалены из конфигурации и системного хранилища.", map[string]any{"cleared": true})

	default:
		return emitError(opts, stdout, stderr, "oauth", exitUsage, "invalid_args", "использование: xbox-tail oauth <set|status|clear>", "", nil)
	}
}

func cmdSetup(ctx context.Context, opts cliOptions, args []string, stdin io.Reader, stdout, stderr io.Writer, stdinIsTTY, stdoutIsTTY bool, deps cliDeps) int {
	var exitSelector string
	var noExitNode, authKeyStdin bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--exit-node":
			if i+1 >= len(args) {
				return emitError(opts, stdout, stderr, "setup", exitUsage, "invalid_args", "--exit-node требует IP или имя узла", "", nil)
			}
			i++
			exitSelector = args[i]
		case strings.HasPrefix(a, "--exit-node="):
			exitSelector = strings.TrimPrefix(a, "--exit-node=")
		case a == "--no-exit-node":
			noExitNode = true
		case a == "--auth-key-stdin":
			authKeyStdin = true
		case a == "--auth-key" || strings.HasPrefix(a, "--auth-key="):
			return emitError(opts, stdout, stderr, "setup", exitUsage, "secret_in_args", "передача auth key в аргументах CLI запрещена", "Настройте OAuth в системном хранилище (xbox-tail oauth set) или используйте --auth-key-stdin.", nil)
		default:
			return emitError(opts, stdout, stderr, "setup", exitUsage, "invalid_args", "неизвестный аргумент "+a, "", nil)
		}
	}
	if noExitNode && exitSelector != "" {
		return emitError(opts, stdout, stderr, "setup", exitUsage, "invalid_args", "нельзя одновременно указать --exit-node и --no-exit-node", "", nil)
	}

	authCfg, savedCfg, err := client.ResolveAuth(ctx, opts.ConfigPath, opts.Host, opts.Port, deps.Secrets)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "setup", ec, c, m, h, st)
	}

	// 1. Check current Xbox status over LAN BEFORE deciding whether registration is needed.
	currentStatus, err := lan.FetchStatus(ctx, authCfg)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "setup", ec, c, m, h, st)
	}

	// 2. Discover or resolve Exit Node via local `tailscale status --json`.
	var selectedExitIP string
	var selectedExitInfo *lan.ExitNodeInfo
	if !noExitNode {
		candidates, discErr := tailscale.DiscoverExitNodes(ctx, deps.StatusRunner, true)
		if exitSelector != "" {
			if match, ok := tailscale.MatchExitNode(candidates, exitSelector); ok {
				selectedExitIP = match.IP
				selectedExitInfo = &match
			} else if addr, perr := netip.ParseAddr(strings.TrimSpace(exitSelector)); perr == nil {
				selectedExitIP = addr.Unmap().String()
			} else {
				hint := "Проверьте доступные узлы командой xbox-tail exit-node list."
				if discErr != nil {
					hint = discErr.Error()
				}
				return emitError(opts, stdout, stderr, "setup", exitExitNode, "exit_node_not_found", fmt.Sprintf("Exit Node %q не найден среди активных узлов", exitSelector), hint, map[string]any{"candidates": candidates})
			}
		} else {
			if discErr != nil {
				return emitError(opts, stdout, stderr, "setup", exitExitNode, "local_tailscale_error", discErr.Error(), "Убедитесь, что tailscale запущен на этом ПК, или укажите --exit-node <IP> / --no-exit-node.", nil)
			}
			switch len(candidates) {
			case 0:
				return emitError(opts, stdout, stderr, "setup", exitExitNode, "no_exit_node", tailscale.ErrNoActiveExitNodes.Error(), "Включите и одобрите Exit Node в Tailscale или используйте --no-exit-node.", map[string]any{"candidates": []lan.ExitNodeInfo{}})
			case 1:
				selectedExitIP = candidates[0].IP
				selectedExitInfo = &candidates[0]
			default:
				if opts.JSON || !stdinIsTTY || !stdoutIsTTY {
					return emitError(opts, stdout, stderr, "setup", exitExitNode, "multiple_exit_nodes",
						fmt.Sprintf("найдено несколько активных Exit Node (%d) — укажите нужный через --exit-node <IP|имя>", len(candidates)),
						"Передайте --exit-node <IP> из списка data.candidates.",
						map[string]any{"candidates": candidates})
				}
				chosen, cerr := promptExitNodeChoice(candidates, stdin, stderr)
				if cerr != nil {
					return emitError(opts, stdout, stderr, "setup", exitUsage, "selection_failed", cerr.Error(), "", nil)
				}
				selectedExitIP = chosen.IP
				selectedExitInfo = &chosen
			}
		}
	}

	// 3. Mint a single-use non-ephemeral auth key via OAuth ONLY if Xbox is not yet registered.
	acquireAuthKey := func() (keyVal, source string, minted bool, failCode int) {
		if authKeyStdin {
			readFn := deps.ReadSecret
			if readFn == nil {
				readFn = readSecretLine
			}
			k, rerr := readFn("", stdin, stderr, false)
			if rerr != nil || strings.TrimSpace(k) == "" {
				return "", "", false, emitError(opts, stdout, stderr, "setup", exitUsage, "empty_auth_key", "не получен auth key из stdin", "", nil)
			}
			return strings.TrimSpace(k), "stdin", false, -1
		}
		if savedCfg == nil || strings.TrimSpace(savedCfg.OAuthClientID) == "" {
			return "", "", false, emitError(opts, stdout, stderr, "setup", exitTailscale, "oauth_not_configured",
				"Xbox ещё не зарегистрирован в Tailscale, а OAuth на ПК не настроен",
				"Настройте OAuth: xbox-tail oauth set --client-id <ID> --tag tag:xbox-browser (секрет хранится в системном хранилище) или введите ключ вручную на Xbox.",
				map[string]any{"registered": false, "selected_exit_ip": selectedExitIP})
		}
		if deps.Secrets == nil || !deps.Secrets.Available() {
			ec, c, m, h, _ := classifyCLIError(tailscale.ErrKeyringUnavailable)
			return "", "", false, emitError(opts, stdout, stderr, "setup", ec, c, m, h, nil)
		}
		clientSecret, lerr := deps.Secrets.Lookup(ctx, tailscale.KeyringServiceOAuth, savedCfg.OAuthClientID)
		if lerr != nil {
			ec, c, m, h, _ := classifyCLIError(lerr)
			return "", "", false, emitError(opts, stdout, stderr, "setup", ec, c, m, h, nil)
		}
		oauthClient := deps.OAuthClient
		if oauthClient == nil {
			oauthClient = &tailscale.OAuthClient{}
		}
		_, keyVal, merr := oauthClient.MintOneTimeAuthKey(ctx, savedCfg.OAuthClientID, clientSecret, savedCfg.OAuthTailnet, savedCfg.OAuthTag)
		clientSecret = ""
		if merr != nil {
			return "", "", false, emitError(opts, stdout, stderr, "setup", exitTailscale, "oauth_mint_failed", merr.Error(),
				"Проверьте, что у OAuth-клиента есть scope auth_keys и право на выбранный тег.", nil)
		}
		return keyVal, "oauth", true, -1
	}

	var authKey string
	mintedKey := false
	keySource := "none"
	if !currentStatus.Registered {
		var failCode int
		authKey, keySource, mintedKey, failCode = acquireAuthKey()
		if failCode >= 0 {
			return failCode
		}
	}

	// 4. Send setup request to Xbox over pinned TLS 1.3 LAN.
	req := lan.SetupRequest{
		AuthKey:   authKey,
		ExitIP:    selectedExitIP,
		ClearExit: noExitNode,
	}
	resp, err := lan.Setup(ctx, authCfg, req)
	authKey = ""
	req.AuthKey = ""

	// If Xbox had a stale registered=true flag and tsnet reported NeedsLogin
	// (clearing Registered to false), acquire a fresh key ONCE and retry setup.
	// Never mint on approval_pending, exit_node_unavailable, route_unavailable, or network errors.
	if err != nil && currentStatus.Registered && !mintedKey {
		var apiErr *lan.APIError
		if errors.As(err, &apiErr) && apiErr.Code == lan.FailureRegistrationRequired && apiErr.Status != nil && !apiErr.Status.Registered {
			var failCode int
			authKey, keySource, mintedKey, failCode = acquireAuthKey()
			if failCode >= 0 {
				return failCode
			}
			req = lan.SetupRequest{
				AuthKey:   authKey,
				ExitIP:    selectedExitIP,
				ClearExit: noExitNode,
			}
			resp, err = lan.Setup(ctx, authCfg, req)
			authKey = ""
			req.AuthKey = ""
		}
	}
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		data := map[string]any{
			"selected_exit_ip": selectedExitIP,
			"minted_auth_key":  mintedKey,
			"key_source":       keySource,
		}
		if st != nil {
			data["status"] = st
		}
		return emitError(opts, stdout, stderr, "setup", ec, c, m, h, data)
	}

	data := map[string]any{
		"status":           resp.Status,
		"selected_exit_ip": selectedExitIP,
		"exit_node":        selectedExitInfo,
		"minted_auth_key":  mintedKey,
		"key_source":       keySource,
	}
	msg := resp.Status.Message
	if msg == "" {
		if selectedExitIP != "" {
			msg = "Xbox настроен и подключён через Exit Node " + selectedExitIP
		} else {
			msg = "Xbox настроен и подключён к tailnet (без Exit Node)"
		}
	}
	return emitSuccess(opts, stdout, "setup", msg, data)
}

func promptExitNodeChoice(candidates []lan.ExitNodeInfo, stdin io.Reader, stderr io.Writer) (lan.ExitNodeInfo, error) {
	fmt.Fprintln(stderr, "Найдено несколько активных Exit Node:")
	for i, c := range candidates {
		label := c.Hostname
		if label == "" {
			label = c.DNSName
		}
		if label == "" {
			label = c.IP
		}
		fmt.Fprintf(stderr, "  %d) %s (%s)\n", i+1, label, c.IP)
	}
	fmt.Fprintf(stderr, "Выберите номер [1-%d]: ", len(candidates))
	r := bufio.NewReader(stdin)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return lan.ExitNodeInfo{}, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 1 || n > len(candidates) {
		return lan.ExitNodeInfo{}, errors.New("некорректный номер Exit Node")
	}
	return candidates[n-1], nil
}

func cmdStatus(ctx context.Context, opts cliOptions, args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) > 0 {
		return emitError(opts, stdout, stderr, "status", exitUsage, "invalid_args", "неизвестный аргумент "+args[0], "", nil)
	}
	authCfg, cfg, err := client.ResolveAuth(ctx, opts.ConfigPath, opts.Host, opts.Port, deps.Secrets)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "status", ec, c, m, h, st)
	}
	st, err := lan.FetchStatus(ctx, authCfg)
	if err != nil {
		ec, c, m, h, sst := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "status", ec, c, m, h, sst)
	}
	data := map[string]any{
		"xbox_lan":  authCfg.Address,
		"device_id": cfg.DeviceID,
		"tailscale": st,
	}
	if opts.JSON {
		return emitSuccess(opts, stdout, "status", "", data)
	}
	fmt.Fprintf(stdout, "Xbox LAN:       %s (доверенный ПК %s)\n", authCfg.Address, cfg.DeviceID)
	fmt.Fprintf(stdout, "Tailscale:      %s (registered=%v, connected=%v, generation=%d)\n", st.State, st.Registered, st.Connected, st.Generation)
	if st.Hostname != "" {
		fmt.Fprintf(stdout, "Узел Xbox:      %s (%s)\n", st.Hostname, strings.Join(st.TailscaleIPs, ", "))
	}
	if st.HasExit {
		fmt.Fprintf(stdout, "Exit Node:      %s (online=%v, route=%v)\n", st.ExitIP, st.ExitOnline, st.RouteReady)
	} else {
		fmt.Fprintf(stdout, "Exit Node:      не задан (только tailnet)\n")
	}
	if st.Stability != "" {
		fmt.Fprintf(stdout, "Стабильность:   %s\n", st.Stability)
	}
	if st.FailureKind != "" {
		fmt.Fprintf(stdout, "Причина сбоя:   %s\n", st.FailureKind)
	}
	if st.Message != "" {
		fmt.Fprintf(stdout, "Сообщение:      %s\n", lan.RedactSecrets(st.Message))
	}
	if st.Hint != "" {
		fmt.Fprintf(stdout, "Подсказка:      %s\n", lan.RedactSecrets(st.Hint))
	}
	if st.UIStage != "" || st.WorkerStage != "" || st.FetchCount > 0 {
		fmt.Fprintf(stdout, "UI/Fetch:       ui=%s worker=%s fetch=%d (inflight=%d last=%d err=%s)\n",
			st.UIStage, st.WorkerStage, st.FetchCount, st.FetchInflight, st.FetchLastStatus, st.FetchLastError)
	}
	return exitOK
}

func cmdExitNode(ctx context.Context, opts cliOptions, args []string, stdout, stderr io.Writer, deps cliDeps) int {
	sub := "list"
	rest := args
	if len(args) > 0 {
		switch args[0] {
		case "list", "ls":
			sub = "list"
			rest = args[1:]
		case "set", "use":
			sub = "set"
			rest = args[1:]
		case "--none":
			sub = "set"
			rest = args
		default:
			if !strings.HasPrefix(args[0], "-") {
				sub = "set"
				rest = args
			}
		}
	}

	switch sub {
	case "list":
		source := "auto"
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--source":
				if i+1 >= len(rest) {
					return emitError(opts, stdout, stderr, "exit-node", exitUsage, "invalid_args", "--source требует auto|xbox|local", "", nil)
				}
				i++
				source = rest[i]
			case strings.HasPrefix(a, "--source="):
				source = strings.TrimPrefix(a, "--source=")
			default:
				return emitError(opts, stdout, stderr, "exit-node", exitUsage, "invalid_args", "неизвестный аргумент "+a, "", nil)
			}
		}
		if source != "auto" && source != "xbox" && source != "local" {
			return emitError(opts, stdout, stderr, "exit-node", exitUsage, "invalid_args", "допустимые значения --source: auto, xbox, local", "", nil)
		}

		var nodes []lan.ExitNodeInfo
		var activeIP string
		usedSource := source

		if source == "xbox" || source == "auto" {
			authCfg, _, aerr := client.ResolveAuth(ctx, opts.ConfigPath, opts.Host, opts.Port, deps.Secrets)
			if aerr != nil {
				if source == "xbox" {
					ec, c, m, h, st := classifyCLIError(aerr)
					return emitError(opts, stdout, stderr, "exit-node", ec, c, m, h, st)
				}
			} else {
				resp, lerr := lan.ListExitNodes(ctx, authCfg)
				if lerr == nil {
					nodes = resp.ExitNodes
					activeIP = resp.ActiveIP
					usedSource = "xbox"
				} else if source == "xbox" {
					ec, c, m, h, st := classifyCLIError(lerr)
					return emitError(opts, stdout, stderr, "exit-node", ec, c, m, h, st)
				} else {
					// Record active IP from Xbox status if available, then fall back to local tailscale.
					if st, serr := lan.FetchStatus(ctx, authCfg); serr == nil {
						activeIP = st.ExitIP
					}
				}
			}
		}
		if usedSource != "xbox" {
			localNodes, lerr := tailscale.DiscoverExitNodes(ctx, deps.StatusRunner, false)
			if lerr != nil {
				return emitError(opts, stdout, stderr, "exit-node", exitExitNode, "local_tailscale_error", lerr.Error(), "", nil)
			}
			for i := range localNodes {
				if activeIP != "" {
					localNodes[i].Active = localNodes[i].IP == activeIP
				}
			}
			nodes = localNodes
			usedSource = "local"
		}
		if nodes == nil {
			nodes = []lan.ExitNodeInfo{}
		}
		data := map[string]any{
			"source":     usedSource,
			"active_ip":  activeIP,
			"exit_nodes": nodes,
		}
		if opts.JSON {
			return emitSuccess(opts, stdout, "exit-node", "", data)
		}
		if len(nodes) == 0 {
			fmt.Fprintf(stdout, "Доступные Exit Node не найдены (источник: %s).\n", usedSource)
			return exitOK
		}
		fmt.Fprintf(stdout, "Доступные Exit Node (источник: %s):\n", usedSource)
		for _, n := range nodes {
			mark := " "
			if n.Active {
				mark = "*"
			}
			state := "offline"
			if n.Online {
				state = "online"
			}
			name := n.Hostname
			if name == "" {
				name = n.DNSName
			}
			fmt.Fprintf(stdout, "  %s %-20s %-16s %s\n", mark, name, n.IP, state)
		}
		return exitOK

	case "set":
		var selector string
		var clearExit bool
		for _, a := range rest {
			if a == "--none" || a == "none" || a == "off" {
				clearExit = true
			} else if strings.HasPrefix(a, "-") {
				return emitError(opts, stdout, stderr, "exit-node", exitUsage, "invalid_args", "неизвестный флаг "+a, "", nil)
			} else if selector == "" {
				selector = a
			} else {
				return emitError(opts, stdout, stderr, "exit-node", exitUsage, "invalid_args", "лишний аргумент "+a, "", nil)
			}
		}
		if !clearExit && selector == "" {
			return emitError(opts, stdout, stderr, "exit-node", exitUsage, "invalid_args", "укажите IP/имя узла или --none: xbox-tail exit-node set <IP|имя|--none>", "", nil)
		}

		authCfg, _, err := client.ResolveAuth(ctx, opts.ConfigPath, opts.Host, opts.Port, deps.Secrets)
		if err != nil {
			ec, c, m, h, st := classifyCLIError(err)
			return emitError(opts, stdout, stderr, "exit-node", ec, c, m, h, st)
		}

		targetIP := ""
		if !clearExit {
			if addr, perr := netip.ParseAddr(strings.TrimSpace(selector)); perr == nil {
				targetIP = addr.Unmap().String()
			} else {
				// Resolve hostname/DNS name via Xbox or local Tailscale.
				var pool []lan.ExitNodeInfo
				if xresp, xerr := lan.ListExitNodes(ctx, authCfg); xerr == nil {
					pool = append(pool, xresp.ExitNodes...)
				}
				if lnodes, lerr := tailscale.DiscoverExitNodes(ctx, deps.StatusRunner, false); lerr == nil {
					pool = append(pool, lnodes...)
				}
				match, ok := tailscale.MatchExitNode(pool, selector)
				if !ok {
					return emitError(opts, stdout, stderr, "exit-node", exitExitNode, "exit_node_not_found", fmt.Sprintf("Exit Node %q не найден", selector), "Выполните xbox-tail exit-node list для просмотра доступных узлов.", nil)
				}
				targetIP = match.IP
			}
		}

		resp, err := lan.SetExitNode(ctx, authCfg, targetIP)
		if err != nil {
			ec, c, m, h, st := classifyCLIError(err)
			return emitError(opts, stdout, stderr, "exit-node", ec, c, m, h, st)
		}
		msg := "Exit Node отключён (режим только tailnet)"
		if targetIP != "" {
			msg = "Exit Node переключён на " + targetIP
		}
		return emitSuccess(opts, stdout, "exit-node", msg, map[string]any{
			"exit_ip": targetIP,
			"status":  resp.Status,
		})
	}
	return exitUsage
}

func cmdReconnect(ctx context.Context, opts cliOptions, args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) > 0 {
		return emitError(opts, stdout, stderr, "reconnect", exitUsage, "invalid_args", "неизвестный аргумент "+args[0], "", nil)
	}
	authCfg, _, err := client.ResolveAuth(ctx, opts.ConfigPath, opts.Host, opts.Port, deps.Secrets)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "reconnect", ec, c, m, h, st)
	}
	resp, err := lan.Reconnect(ctx, authCfg)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "reconnect", ec, c, m, h, st)
	}
	msg := resp.Status.Message
	if msg == "" {
		msg = "Соединение Tailscale восстановлено"
	}
	return emitSuccess(opts, stdout, "reconnect", msg, map[string]any{"status": resp.Status})
}

func cmdDevices(ctx context.Context, opts cliOptions, args []string, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) > 0 {
		return emitError(opts, stdout, stderr, "devices", exitUsage, "invalid_args", "неизвестный аргумент "+args[0], "", nil)
	}
	authCfg, cfg, err := client.ResolveAuth(ctx, opts.ConfigPath, opts.Host, opts.Port, deps.Secrets)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "devices", ec, c, m, h, st)
	}
	devices, err := lan.ListDevices(ctx, authCfg)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "devices", ec, c, m, h, st)
	}
	if opts.JSON {
		return emitSuccess(opts, stdout, "devices", "", map[string]any{
			"current_device_id": cfg.DeviceID,
			"devices":           devices,
		})
	}
	if len(devices) == 0 {
		fmt.Fprintln(stdout, "На Xbox нет доверенных ПК.")
		return exitOK
	}
	for _, d := range devices {
		mark := " "
		if d.ID == cfg.DeviceID {
			mark = "*"
		}
		fmt.Fprintf(stdout, "%s %s  %s (%s)  paired=%s\n", mark, d.ID, d.Name, d.IP, d.PairedAt.Format(time.RFC3339))
	}
	return exitOK
}

func cmdRevoke(ctx context.Context, opts cliOptions, args []string, stdout, stderr io.Writer, deps cliDeps) int {
	var targetID string
	var all, localOnly bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--all":
			all = true
		case a == "--local-only":
			localOnly = true
		case a == "--id":
			if i+1 >= len(args) {
				return emitError(opts, stdout, stderr, "revoke", exitUsage, "invalid_args", "--id требует device_id", "", nil)
			}
			i++
			targetID = args[i]
		case strings.HasPrefix(a, "--id="):
			targetID = strings.TrimPrefix(a, "--id=")
		default:
			return emitError(opts, stdout, stderr, "revoke", exitUsage, "invalid_args", "неизвестный аргумент "+a, "", nil)
		}
	}
	if localOnly {
		if err := client.ClearLocalPairing(ctx, opts.ConfigPath, deps.Secrets); err != nil {
			return emitError(opts, stdout, stderr, "revoke", exitGeneral, "clear_error", err.Error(), "", nil)
		}
		return emitSuccess(opts, stdout, "revoke", "Локальная привязка к Xbox удалена.", map[string]any{"local_cleared": true})
	}
	authCfg, cfg, err := client.ResolveAuth(ctx, opts.ConfigPath, opts.Host, opts.Port, deps.Secrets)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "revoke", ec, c, m, h, st)
	}
	revoked, err := lan.RevokeDevice(ctx, authCfg, targetID, all)
	if err != nil {
		ec, c, m, h, st := classifyCLIError(err)
		return emitError(opts, stdout, stderr, "revoke", ec, c, m, h, st)
	}
	clearedLocal := false
	if all || targetID == "" || (cfg != nil && targetID == cfg.DeviceID) {
		_ = client.ClearLocalPairing(ctx, opts.ConfigPath, deps.Secrets)
		clearedLocal = true
	}
	return emitSuccess(opts, stdout, "revoke",
		fmt.Sprintf("Отозвано доверенных ПК на Xbox: %d", revoked),
		map[string]any{"revoked": revoked, "local_cleared": clearedLocal})
}
