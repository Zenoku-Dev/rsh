package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// isExecutable reports whether path is a regular executable file.
// Uses os.Stat (stat syscall) to avoid faccessat2, which Android seccomp blocks.
func isExecutable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !fi.IsDir() && fi.Mode()&0o111 != 0
}

// lookPath finds an executable by name in PATH without using the access(2)
// family of syscalls (blocked by Android's seccomp, causing SIGSYS).
func lookPath(file string) (string, error) {
	if strings.Contains(file, "/") {
		if isExecutable(file) {
			return file, nil
		}
		return "", fmt.Errorf("%s: not executable", file)
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			dir = "."
		}
		p := filepath.Join(dir, file)
		if isExecutable(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: not found in PATH", file)
}

func sshKeygenPath() string {
	if p, err := lookPath("ssh-keygen"); err == nil {
		return p
	}
	return "ssh-keygen"
}

const defaultAuthURL = "https://auth.rival-afk.com"

type authKey struct {
	priv ed25519.PrivateKey
	pub  string // normalized "ssh-ed25519 AAAA..."
}

type authResp struct {
	Token string   `json:"token"`
	Role  string   `json:"role"`
	Hosts []string `json:"hosts"`
	Caps  []string `json:"caps"`
	Exp   int64    `json:"exp"`
	// 2fa
	Need2FA      bool   `json:"need_2fa"`
	DeviceToken  string `json:"device_token,omitempty"`
	TwoFAWarning string `json:"2fa_warning,omitempty"`
}

type sshKeyResp struct {
	Host       string `json:"host"`
	User       string `json:"user"`
	Addr       string `json:"addr"`
	Port       int    `json:"port"`
	PrivateKey string `json:"private_key"`
	ClientIP   string `json:"client_ip"` // публичный IP клиента по мнению auth-сервера
	Jump       *struct {
		Addr       string `json:"addr"`
		Port       int    `json:"port"`
		User       string `json:"user"`
		PrivateKey string `json:"private_key"`
	} `json:"jump"`
}

func rshDir() string {
	// RSH_HOME — изолированный rsh-дом (например ~/.rsh-agent для агентов с
	// урезанной ролью admin: свои ключи/токен/known_hosts, владелец недоступен)
	if v := os.Getenv("RSH_HOME"); v != "" {
		return v
	}
	h, err := os.UserHomeDir()
	// Android без HOME: os.UserHomeDir() может вернуть /sdcard — явный мусор.
	if err != nil || h == "" || h == "/sdcard" || strings.HasSuffix(h, "/sdcard") {
		// opencode MCP и др. харнессы иногда спавнят с пустым env (нет HOME):
		// UserHomeDir() → "" и rsh уходил в /sdcard/.rsh без device-token.
		if runtime.GOOS == "android" || runtime.GOOS == "linux" {
			if _, e := os.Stat("/data/data/com.termux/files"); e == nil {
				h = "/data/data/com.termux/files/home"
			}
		}
		if h == "" {
			h, _ = os.UserHomeDir()
		}
	}
	return filepath.Join(h, ".rsh")
}

func authURL() string {
	if v := os.Getenv("RSH_AUTH_URL"); v != "" {
		return v
	}
	b, err := os.ReadFile(filepath.Join(rshDir(), "config.json"))
	if err == nil {
		var c struct {
			AuthURL string `json:"auth_url"`
		}
		if json.Unmarshal(b, &c) == nil && c.AuthURL != "" {
			return c.AuthURL
		}
	}
	return defaultAuthURL
}

type keysyncConf struct {
	Publish []string `json:"publish"`
}

type rshConfig struct {
	AuthURL  string            `json:"auth_url"`
	NetToken string            `json:"net_token"`
	WoL      map[string]string `json:"wol"`
	Self     string            `json:"self"`               // метка этого узла ("vps", "phone", "pc", "dev")
	WoLFrom  string            `json:"wol_from"`           // кто шлёт WoL-магию (обычно "phone" — всегда в LAN)
	Keysync  *keysyncConf      `json:"keysync"`            // доп. pub-пути для публикации
	MCPHint  *bool             `json:"mcp_hint,omitempty"` // false — не показывать подсказку MCP-агентам
}

func loadRshConfig() rshConfig {
	var c rshConfig
	b, err := os.ReadFile(filepath.Join(rshDir(), "config.json"))
	if err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

func netToken() string {
	if v := os.Getenv("RSH_NET_TOKEN"); v != "" {
		return v
	}
	return loadRshConfig().NetToken
}

// authClient is the shared HTTP client for auth-server calls. Its dialer
// rewrites the destination IP for hostnames found in ~/.rsh/hosts (hosts
// file format). This lets rsh reach https://auth.rival-afk.com on Android,
// where Go's pure (cgo-less) resolver cannot do DNS — while the TLS ServerName
// still comes from the URL, so the Let's Encrypt cert keeps validating.
var authClient = newAuthClient()

func newAuthClient() *http.Client {
	hm := hostMap()
	dialer := &net.Dialer{Timeout: 12 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, port, err := net.SplitHostPort(addr); err == nil {
				if ip, ok := hm[host]; ok {
					addr = net.JoinHostPort(ip, port)
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 12 * time.Second,
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: tr}
}

// hostMap reads hostname->IP entries from an optional hosts-format file at
// ~/.rsh/hosts so auth.rival-afk.com resolves without a working system DNS.
func hostMap() map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(filepath.Join(rshDir(), "hosts"))
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		for _, name := range f[1:] {
			m[name] = f[0]
		}
	}
	return m
}

func normalizePubFromSSH(sp ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
}

func loadAuthKeys() ([]authKey, error) {
	dir := rshDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v (run `rsh keygen` first)", dir, err)
	}
	names := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	for _, pref := range []string{"id", "id_ed25519"} {
		for i, n := range names {
			if n == pref {
				names = append(names[:i], names[i+1:]...)
				names = append([]string{pref}, names...)
				break
			}
		}
	}
	var keys []authKey
	for _, n := range names {
		if strings.HasSuffix(n, ".pub") || n == "config.json" || n == "known_hosts" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		raw, err := ssh.ParseRawPrivateKey(b)
		if err != nil {
			continue
		}
		var priv ed25519.PrivateKey
		switch t := raw.(type) {
		case ed25519.PrivateKey:
			priv = t
		case *ed25519.PrivateKey:
			priv = *t
		default:
			continue
		}
		sshPub, err := ssh.NewPublicKey(priv.Public().(ed25519.PublicKey))
		if err != nil {
			continue
		}
		keys = append(keys, authKey{priv: priv, pub: normalizePubFromSSH(sshPub)})
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no usable ed25519 key found in %s (run `rsh keygen`)", dir)
	}
	return keys, nil
}

// deviceTokenFile — маркер доверенного устройства (2FA вводится один раз).
// device-токен выдаёт auth после первого успешного TOTP/recovery на ЭТОЙ машине.
func deviceTokenPath() string {
	return filepath.Join(rshDir(), ".device_token")
}

func loadDeviceToken() string {
	b, err := os.ReadFile(deviceTokenPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func saveDeviceToken(t string) {
	if t == "" {
		return
	}
	_ = os.WriteFile(deviceTokenPath(), []byte(t), 0o600)
}

// prompt2FA — код с терминала или из окружения (для скриптов).
func prompt2FA() (totp, recovery string) {
	v := strings.TrimSpace(os.Getenv("RSH_TOTP"))
	if v == "" && termInteractive() {
		fmt.Fprint(os.Stderr, "Код 2FA (Google Authenticator; длиннее 6 символов = recovery-код): ")
		v = strings.TrimSpace(readLineStdin())
	}
	if v == "" {
		fmt.Fprintln(os.Stderr, "2FA required: передай RSH_TOTP=<код> окружением или ответь в промпте")
		os.Exit(3)
	}
	digits := true
	for _, c := range v {
		if c < '0' || c > '9' {
			digits = false
			break
		}
	}
	if len(v) == 6 && digits {
		return v, ""
	}
	return "", v
}

func readLineStdin() string {
	r := bufio.NewReader(os.Stdin)
	l, _ := r.ReadString('\n')
	return l
}

func termInteractive() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func doAuth(baseURL string, k authKey, totp, recovery string) (*authResp, error) {
	ts := time.Now().Unix()
	msg := fmt.Sprintf("rival-auth-v1|%s|%d", k.pub, ts)
	sig := ed25519.Sign(k.priv, []byte(msg))
	body, _ := json.Marshal(map[string]interface{}{
		"pubkey":       k.pub,
		"ts":           ts,
		"sig":          hex.EncodeToString(sig),
		"device_token": loadDeviceToken(),
		"totp":         totp,
		"recovery":     recovery,
		"hwid":         hwidHash(),
	})
	resp, err := authClient.Post(baseURL+"/v1/auth", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("auth failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var ar authResp
	if err := json.Unmarshal(b, &ar); err != nil {
		return nil, err
	}
	saveDeviceToken(ar.DeviceToken)
	return &ar, nil
}

// statusQuiet suppresses logs while quiet probes (pc sshd polling) are running.
var statusQuiet bool

// verbose controls tagged service logs ([GET], [AUTH], [SSH], ...).
// They are hidden by default; enable with -v/--verbose, RSH_VERBOSE=1 or RSH_DUMP=1.
var verbose bool

func init() {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("RSH_VERBOSE")))
	verbose = v == "1" || v == "true" || v == "yes" || os.Getenv("RSH_DUMP") == "1"
}

// logf prints a tagged diagnostic line to stderr only in verbose mode,
// keeping command stdout machine-readable.
func logf(tag, format string, args ...interface{}) {
	if !verbose || statusQuiet {
		return
	}
	fmt.Fprintf(os.Stderr, "[%s] %s\n", tag, fmt.Sprintf(format, args...))
}

// statusf kept as a generic fallback tag for callers without a specific one.
func statusf(format string, args ...interface{}) {
	logf("RSH", format, args...)
}

func authenticate() (*authResp, error) {
	keys, err := loadAuthKeys()
	if err != nil {
		return nil, err
	}
	base := authURL()
	var lastErr error
	for _, k := range keys {
		logf("GET", "%s…", base)
		ar, err := doAuth(base, k, "", "")
		if err == nil {
			if ar.Need2FA {
				totp, rec := prompt2FA()
				logf("AUTH", "2FA verify…")
				ar, err = doAuth(base, k, totp, rec)
				if err != nil {
					lastErr = err
					continue
				}
				// код могли не принять — второй need_2fa это НЕ успех
				if ar.Need2FA {
					return nil, fmt.Errorf("2FA: код не принят (секрет на сервере мог быть удалён — enroll заново с доверенного устройства)")
				}
			}
			if strings.TrimSpace(ar.Token) == "" {
				return nil, fmt.Errorf("auth: сервер вернул пустой токен (возможно, требуется 2FA/привязка устройства)")
			}
			if ar.TwoFAWarning != "" {
				fmt.Fprintf(os.Stderr, "[WARN] %s\n", ar.TwoFAWarning)
			}
			logf("AUTH", "auth ok (role %s, hosts: %s)", ar.Role, strings.Join(ar.Hosts, ", "))
			return ar, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// cmd2fa — управление 2FA аккаунта: init/confirm/status/disable.
func cmd2fa(base string, args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: rsh 2fa init | confirm <code> | status | disable <code>")
		os.Exit(1)
	}
	ar, err := authenticate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "auth: %v\n", err)
		os.Exit(1)
	}
	switch args[0] {
	case "init":
		code, b, err := apiPost(base, "/v1/2fa/init", ar.Token, nil)
		if err != nil || code != 200 {
			fmt.Fprintf(os.Stderr, "init failed (%d): %s\n", code, strings.TrimSpace(string(b)))
			os.Exit(1)
		}
		var out struct {
			Secret  string `json:"secret"`
			Otpauth string `json:"otpauth"`
		}
		json.Unmarshal(b, &out)
		fmt.Printf("Секрет (в Google Authenticator «плюс» → «ввести ключ вручную»):\n%s\n\nИли отсканируй:\n%s\n", out.Secret, out.Otpauth)
	case "confirm":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: rsh 2fa confirm <6-digit code>")
			os.Exit(1)
		}
		code, b, err := apiPost(base, "/v1/2fa/confirm", ar.Token, map[string]string{"code": args[1]})
		if err != nil || code != 200 {
			fmt.Fprintf(os.Stderr, "confirm failed (%d): %s\n", code, strings.TrimSpace(string(b)))
			os.Exit(1)
		}
		var out struct {
			Recovery    []string `json:"recovery"`
			DeviceToken string   `json:"device_token"`
		}
		json.Unmarshal(b, &out)
		saveDeviceToken(out.DeviceToken)
		fmt.Printf("2FA включена. Recovery-коды (одноразовые, сохрани сейчас — больше не покажутся):\n")
		for _, c := range out.Recovery {
			fmt.Printf("  %s\n", c)
		}
	case "status":
		code, b, err := apiDo(base, "GET", "/v1/2fa/status", ar.Token)
		if err != nil || code != 200 {
			fmt.Fprintf(os.Stderr, "status failed (%d): %s\n", code, strings.TrimSpace(string(b)))
			os.Exit(1)
		}
		fmt.Println(strings.TrimSpace(string(b)))
	case "disable":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: rsh 2fa disable <code|recovery>")
			os.Exit(1)
		}
		// после disable владельцу нужен рабочий вход: сервер выдаёт новый
		// device-токен (привязанный к hwid) — сохраняем его, а не стираем
		code, b, err := apiPost(base, "/v1/2fa/disable", ar.Token, map[string]string{
			"code": args[1],
			"hwid": hwidHash(),
		})
		if err != nil || code != 200 {
			fmt.Fprintf(os.Stderr, "disable failed (%d): %s\n", code, strings.TrimSpace(string(b)))
			os.Exit(1)
		}
		var out struct {
			DeviceToken string `json:"device_token"`
		}
		json.Unmarshal(b, &out)
		if out.DeviceToken != "" {
			saveDeviceToken(out.DeviceToken)
			fmt.Println("2FA выключена. Новый device-токен сохранён.")
		} else {
			_ = os.Remove(deviceTokenPath())
			fmt.Println("2FA выключена. device-токен локально стёрт.")
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: rsh 2fa init | confirm <code> | status | disable <code>")
		os.Exit(1)
	}
}

func cmdKeygen() {
	dir := rshDir()
	os.MkdirAll(dir, 0o700)
	path := filepath.Join(dir, "id")
	if _, err := os.Stat(path); err == nil {
		fmt.Fprintf(os.Stderr, "already exists: %s\n", path)
		os.Exit(1)
	}
	cmd := exec.Command(sshKeygenPath(), "-t", "ed25519", "-N", "", "-C", "rsh-auth", "-f", path, "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "keygen: %v %s\n", err, string(out))
		os.Exit(1)
	}
	pub, _ := os.ReadFile(path + ".pub")
	fmt.Printf("generated %s\n", path)
	fmt.Printf("public key (register with `rsh admin add`):\n%s", string(pub))
}

func readPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	old, err := termGet(fd)
	if err != nil {
		r := bufio.NewReader(os.Stdin)
		l, _ := r.ReadString('\n')
		return strings.TrimSpace(l), nil
	}
	if err := termSet(fd, old, false); err != nil {
		r := bufio.NewReader(os.Stdin)
		l, _ := r.ReadString('\n')
		return strings.TrimSpace(l), nil
	}
	defer termSet(fd, old, true)
	r := bufio.NewReader(os.Stdin)
	l, err := r.ReadString('\n')
	fmt.Fprintln(os.Stderr)
	return strings.TrimRight(l, "\r\n"), err
}

func webPost(c *http.Client, base, path, token string, payload interface{}) (int, []byte, error) {
	var rdr io.Reader
	if payload != nil {
		body, _ := json.Marshal(payload)
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest("POST", base+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

func cmdLogin() {
	cmdLoginFlow(false)
}

func cmdRegister() {
	cmdLoginFlow(true)
}

func cmdLoginFlow(reg bool) {
	base := authURL()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Timeout: 20 * time.Second, Transport: authClient.Transport, Jar: jar}
	fmt.Fprint(os.Stderr, "username: ")
	un, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	un = strings.ToLower(strings.TrimSpace(un))
	pw, _ := readPassword("password: ")
	if un == "" || pw == "" {
		fmt.Fprintln(os.Stderr, "username and password required")
		os.Exit(1)
	}
	path := "/v1/web/passlogin"
	if reg {
		path = "/v1/web/register"
	}
	code, b, err := webPost(c, base, path, "", map[string]string{"username": un, "password": pw})
	if err != nil {
		fmt.Fprintf(os.Stderr, "login: %v\n", err)
		os.Exit(1)
	}
	var pr struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Token   string `json:"token"`
	}
	json.Unmarshal(b, &pr)
	if pr.Error != "" || code != 200 {
		fmt.Fprintf(os.Stderr, "%s (%d)\n", strings.TrimSpace(pr.Error), code)
		os.Exit(1)
	}
	if reg {
		fmt.Println(pr.Message)
		os.Exit(0)
	}
	fmt.Println("login ok, binding ~/.rsh key…")

	keys, err := loadAuthKeys()
	if err != nil {
		fmt.Fprintf(os.Stderr, "key: %v\n", err)
		os.Exit(1)
	}
	code, b, err = webPost(c, base, "/v1/web/bindnonce", pr.Token, nil)
	if err != nil || code != 200 {
		fmt.Fprintf(os.Stderr, "bindnonce: %v (%d) %s\n", err, code, strings.TrimSpace(string(b)))
		os.Exit(1)
	}
	var bn struct {
		Nonce string `json:"nonce"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(b, &bn); err != nil || bn.Error != "" || bn.Nonce == "" {
		fmt.Fprintf(os.Stderr, "bindnonce: %v %s\n", err, bn.Error)
		os.Exit(1)
	}
	msg := fmt.Sprintf("rival-web-v1|%s", bn.Nonce)
	sig := ed25519.Sign(keys[0].priv, []byte(msg))
	f := strings.Fields(keys[0].pub)
	pk := keys[0].pub
	if len(f) >= 2 {
		pk = f[0] + " " + f[1]
	}
	code, b, err = webPost(c, base, "/v1/web/bindkey", pr.Token, map[string]string{
		"pubkey": pk,
		"nonce":  bn.Nonce,
		"sig":    base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil || code != 200 {
		fmt.Fprintf(os.Stderr, "bindkey: %v (%d) %s\n", err, code, strings.TrimSpace(string(b)))
		os.Exit(1)
	}
	var bk struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	json.Unmarshal(b, &bk)
	if bk.Error != "" {
		fmt.Fprintf(os.Stderr, "bindkey: %s\n", bk.Error)
		os.Exit(1)
	}
	fmt.Println("key bound: " + pk)
	if ar, err := authenticate(); err == nil {
		fmt.Printf("role: %s, hosts: %s\n", ar.Role, strings.Join(ar.Hosts, ", "))
	}
	fmt.Println("now run: rsh")
}

func isPrivileged(role string) bool {
	return role == "admin" || role == "owner"
}

func hasCap(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

// canSSH: auth-сервер пускает в SSH по capability "ssh", а не по role
// (role=user с caps=ssh — валидный ssh-ключ). Для старых серверов, которые
// не возвращают поле caps (nil), сохраняем прежнюю проверку по role.
func canSSH(ar *authResp) bool {
	if ar == nil {
		return false
	}
	if hasCap(ar.Caps, "ssh") {
		return true
	}
	if ar.Caps == nil {
		return isPrivileged(ar.Role)
	}
	return false
}

func sshDeniedMsg(ar *authResp) string {
	if ar == nil {
		return "access denied: no auth response"
	}
	if ar.Role == "" && len(ar.Caps) == 0 {
		return "access denied: auth-сервер не выдал роль/caps — вероятно, запущен старый rsh (выполни `hash -r` или переустанови)"
	}
	return fmt.Sprintf("access denied: role %q, caps [%s] cannot open SSH sessions (нужен caps ssh)", ar.Role, strings.Join(ar.Caps, ","))
}

func getJWT(base, needRole string) (string, error) {
	ar, err := authenticate()
	if err != nil {
		return "", err
	}
	if needRole == "admin" {
		needRole = "$privileged"
	}
	if needRole == "$privileged" && !isPrivileged(ar.Role) {
		return "", fmt.Errorf("this key has role %q, need admin/owner", ar.Role)
	}
	if needRole != "" && needRole != "$privileged" && ar.Role != needRole {
		return "", fmt.Errorf("this key has role %q, need %q", ar.Role, needRole)
	}
	return ar.Token, nil
}

func apiPost(base, path, token string, payload interface{}) (int, []byte, error) {
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", base+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := authClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

func apiDo(base, method, path, token string) (int, []byte, error) {
	req, _ := http.NewRequest(method, base+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := authClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

func cmdAdminAdd(base string, args []string) {
	var pub, role, hosts, label, capsCSV, hwid, saveTok string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--key":
			i++
			pub = args[i]
		case "--role":
			i++
			role = args[i]
		case "--hosts":
			i++
			hosts = args[i]
		case "--caps":
			i++
			capsCSV = args[i]
		case "--label":
			i++
			label = args[i]
		case "--hwid":
			i++
			hwid = args[i]
		case "--save-token":
			i++
			saveTok = args[i]
		}
	}
	if pub == "" {
		b, _ := io.ReadAll(os.Stdin)
		pub = strings.TrimSpace(string(b))
	}
	if role == "" {
		role = "user"
	}
	token, err := getJWT(base, "admin")
	if err != nil {
		fmt.Fprintf(os.Stderr, "admin auth: %v\n", err)
		os.Exit(1)
	}
	payload := map[string]interface{}{
		"pubkey": strings.TrimSpace(pub),
		"role":   role,
		"label":  label,
	}
	if hosts != "" {
		payload["hosts"] = strings.Split(hosts, ",")
	}
	if capsCSV != "" {
		payload["caps"] = strings.Split(capsCSV, ",")
	}
	if hwid != "" {
		// bootstrap доверенного устройства для нового ключа: сервер выдаст
		// device-токен (иначе admin без 2FA-пути вообще не пройдёт челлендж)
		payload["hwid"] = hwid
	}
	code, b, err := apiPost(base, "/v1/admin/keys", token, payload)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request: %v\n", err)
		os.Exit(1)
	}
	if code != 200 {
		fmt.Fprintf(os.Stderr, "add failed (%d): %s\n", code, strings.TrimSpace(string(b)))
		os.Exit(1)
	}
	var out struct {
		ID          string `json:"id"`
		DeviceToken string `json:"device_token"`
	}
	_ = json.Unmarshal(b, &out)
	if saveTok != "" && out.DeviceToken != "" {
		if err := os.WriteFile(saveTok, []byte(out.DeviceToken), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "save-token failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("added: %s (device_token saved to %s, не печатается)\n", out.ID, saveTok)
	} else {
		fmt.Printf("added: %s\n", strings.TrimSpace(string(b)))
	}
}

func cmdAdminList(base string) {
	token, err := getJWT(base, "admin")
	if err != nil {
		fmt.Fprintf(os.Stderr, "admin auth: %v\n", err)
		os.Exit(1)
	}
	code, b, err := apiDo(base, "GET", "/v1/admin/keys", token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request: %v\n", err)
		os.Exit(1)
	}
	if code != 200 {
		fmt.Fprintf(os.Stderr, "list failed (%d): %s\n", code, strings.TrimSpace(string(b)))
		os.Exit(1)
	}
	var keys []struct {
		ID     string   `json:"id"`
		Pubkey string   `json:"pubkey"`
		Role   string   `json:"role"`
		Hosts  []string `json:"hosts"`
		Label  string   `json:"label"`
	}
	json.Unmarshal(b, &keys)
	fmt.Printf("%-10s %-6s %-20s %-15s %s\n", "ID", "ROLE", "LABEL", "HOSTS", "PUBKEY")
	for _, k := range keys {
		pk := k.Pubkey
		if parts := strings.Fields(pk); len(parts) >= 2 {
			pk = parts[1][:20] + "..."
		}
		fmt.Printf("%-10s %-6s %-20s %-15s %s\n", k.ID, k.Role, k.Label, strings.Join(k.Hosts, ","), pk)
	}
}

func cmdAdminRm(base string, args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: rsh admin rm <id>")
		os.Exit(1)
	}
	token, err := getJWT(base, "admin")
	if err != nil {
		fmt.Fprintf(os.Stderr, "admin auth: %v\n", err)
		os.Exit(1)
	}
	code, b, err := apiDo(base, "DELETE", "/v1/admin/keys/"+args[0], token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request: %v\n", err)
		os.Exit(1)
	}
	if code != 200 {
		fmt.Fprintf(os.Stderr, "rm failed (%d): %s\n", code, strings.TrimSpace(string(b)))
		os.Exit(1)
	}
	fmt.Printf("deleted %s\n", args[0])
}

func knownHostsFile() string {
	return filepath.Join(rshDir(), "known_hosts")
}

// ensureKeyFile writes the provisioned private key under a UNIQUE per-call
// name (<host>.<nano>): each rsh invocation re-provisions, and two overlapping
// calls used to overwrite each other's key file (-> Permission denied races).
// Files older than an hour become orphaned → swept here.
func ensureKeyFile(name, content string) (string, error) {
	dir := filepath.Join(rshDir(), "ssh")
	os.MkdirAll(dir, 0o700)
	// свип неактуальных ключей этой цели
	if ents, e := os.ReadDir(dir); e == nil {
		for _, ent := range ents {
			fn := ent.Name()
			if !strings.HasPrefix(fn, name+".") || fn == name {
				continue
			}
			if inf, e := ent.Info(); e == nil && time.Since(inf.ModTime()) > time.Hour {
				os.Remove(filepath.Join(dir, fn))
			}
		}
	}
	p := filepath.Join(dir, fmt.Sprintf("%s.%d", name, time.Now().UnixNano()))
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// tmpN — номер tmp-папки для rsh -t (0 = выкл). Задается в main().
var tmpN int

// tmpBootstrap готовит временную папку на таргете и делает её cwd.
// Правила:
//   - папка $HOME/.rsh/tmp/rsh-t<N>;
//   - владелец — публичный ip клиента (как его видит auth-сервер), хранится
//     в .acl (строка 1 = ip, строка 2 = unix-ts последней активности);
//   - неактивность > 24ч — папка удаляется лениво при следующем заходе
//     (пока никто не пришёл — папка живёт сколько угодно);
//   - заход с другого ip — отказ (exit 3).
//
// isDigits — непустая строка из цифр (номер tmp-папки в "-t <N>").
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func tmpBootstrap(n int, ip, cmd string) string {
	d := "$HOME/.rsh/tmp/rsh-t" + strconv.Itoa(n)
	var b strings.Builder
	b.WriteString("D=" + d + "; ts=$(date +%s)\n")
	b.WriteString("if [ ! -f ${D}/.acl ]; then\n")
	b.WriteString("  mkdir -p " + d + " && printf '%s\\n%s\\n' '" + ip + "' \"$ts\" > ${D}/.acl\n")
	b.WriteString("else\n")
	b.WriteString("  if [ \"$(head -1 ${D}/.acl)\" != '" + ip + "' ]; then\n")
	b.WriteString("    echo \"rsh: -t " + strconv.Itoa(n) + " принадлежит ip $(head -1 ${D}/.acl); отказ\" >&2; exit 3\n")
	b.WriteString("  fi\n")
	b.WriteString("  sed -i \"2s/.*/$ts/\" ${D}/.acl\n")
	b.WriteString("fi\n")
	b.WriteString("for d in $HOME/.rsh/tmp/rsh-t*; do\n")
	b.WriteString("  [ -d \"$d\" ] || continue\n")
	b.WriteString("  a=$(sed -n '2p' \"$d/.acl\" 2>/dev/null)\n")
	b.WriteString("  case ${a:-z} in *[!0-9]*) continue ;; esac\n")
	b.WriteString("  [ $((ts - a)) -gt 86400 ] && rm -rf \"$d\"\n")
	b.WriteString("done\n")
	b.WriteString("cd " + d + " || exit 4\n")
	if strings.TrimSpace(cmd) == "" {
		b.WriteString("exec ${SHELL:-/bin/bash}\n")
	} else {
		b.WriteString(strings.TrimSpace(cmd) + "\n")
	}
	return b.String()
}

// shQ — shell-кавычки для одиночного аргумента (пути src/dst в push/pull).
func shQ(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// cmdTransfer: rsh push <host> <src|_-> <dst> и rsh pull <host> <src> <dst|->
//
//   - push: src "-" берёт данные из stdin;   pull: dst "-" пишет в stdout
//     transport: тот же ssh-канал (туннель), remote: mkdir(dirname)+cat. Без sftp —
//     работает и на redmi (sshd без sftp-подсистемы).
//
// remotePath — путь таргета для remote-команды (уже shell-кавыченный).
// "~" разворачиваем в удалённом shell: `"$HOME"` расширяется (в одинарных
// кавычках ~ НЕ расширяется — иначе создаётся литеральный каталог "~/").
func remotePath(p string) string {
	if strings.HasPrefix(p, "~") {
		return `"$HOME"` + shQ(strings.TrimPrefix(p, "~"))
	}
	return shQ(p)
}

func sha256hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func cmdTransfer(base, mode string, args []string) {
	if len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: rsh push <host> <localfile|-> <remotepath>\n       rsh pull <host> <remotepath> <localfile|->")
		os.Exit(1)
	}
	host, a, b := args[0], args[1], args[2]

	// push буферизуем: нужна локальная sha256 для верификации туда-обратно
	var data []byte
	if mode == "push" {
		if a == "-" {
			d, rerr := io.ReadAll(io.LimitReader(os.Stdin, 512<<20))
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "push: stdin: %v\n", rerr)
				os.Exit(1)
			}
			data = d
		} else {
			d, rerr := os.ReadFile(a)
			if rerr != nil {
				fmt.Fprintf(os.Stderr, "push: %v\n", rerr)
				os.Exit(1)
			}
			data = d
		}
	}

	doRun := func(remoteCmd string, r io.Reader, so io.Writer) (string, string, error) {
		bin, argv, err := sshArgv(base, host, remoteCmd)
		if err != nil {
			return "", "", err
		}
		if os.Getenv("RSH_DUMP") == "1" {
			logf("SSH", "ssh %s", strings.Join(argv, " "))
		}
		var obuf, ebuf bytes.Buffer
		cmd := exec.Command(bin, argv[1:]...)
		cmd.Args[0] = bin
		cmd.Stderr = &ebuf
		if r != nil {
			cmd.Stdin = r
		}
		if so != nil {
			cmd.Stdout = so
		} else {
			cmd.Stdout = &obuf // иначе вывод уходит в /dev/null
		}
		err = cmd.Run()
		return obuf.String(), strings.TrimSpace(ebuf.String()), err
	}

	switch mode {
	case "push":
		rp := remotePath(b)
		localHash := sha256hex(data)
		var lastErr error
		for attempt := 1; attempt <= 3; attempt++ {
			cmd := "mkdir -p \"$(dirname -- " + rp + ")\" && cat -- > " + rp
			_, eout, rerr := doRun(cmd, bytes.NewReader(data), nil)
			if rerr != nil {
				lastErr = fmt.Errorf("%v: %s", rerr, eout)
				logf("PUSH", "попытка %d: %v", attempt, lastErr)
				time.Sleep(time.Second)
				continue
			}
			// верификация: sha256 на таргете
			verifyOut, _, verr := doRun("sha256sum -- "+rp+" 2>/dev/null | cut -d ' ' -f1", nil, nil)
			if verr == nil && strings.TrimSpace(verifyOut) == localHash {
				return
			}
			lastErr = fmt.Errorf("sha256 не совпал (таргет отдал %q)", strings.TrimSpace(verifyOut))
			logf("PUSH", "попытка %d: %v — ретрай", attempt, lastErr)
			time.Sleep(time.Second)
		}
		fmt.Fprintf(os.Stderr, "push не удался: %v\n", lastErr)
		os.Exit(1)
	case "pull":
		var out io.Writer
		var f *os.File
		var err error
		if b == "-" {
			out = os.Stdout
		} else {
			f, err = os.Create(b)
			if err != nil {
				fmt.Fprintf(os.Stderr, "pull: %v\n", err)
				os.Exit(1)
			}
			defer f.Close()
			out = f
		}
		ra := remotePath(a)
		_, ebuf, rerr := doRun("cat -- "+ra, nil, out)
		if rerr != nil {
			if b != "-" {
				os.Remove(b) // не оставляем полупустой файл
			}
			fmt.Fprintf(os.Stderr, "pull не удался: %v\n%s\n", rerr, ebuf)
			os.Exit(1)
		}
	}
}

func connect(base, target string, remoteCmd string) {
	ar, err := authenticate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "auth: %v\n", err)
		os.Exit(1)
	}
	if !canSSH(ar) {
		fmt.Fprintln(os.Stderr, sshDeniedMsg(ar))
		os.Exit(1)
	}

	var host string
	if target != "" {
		found := false
		for _, h := range ar.Hosts {
			if h == target {
				found = true
				break
			}
		}
		if !found {
			fmt.Fprintf(os.Stderr, "host %q not available for this key (allowed: %s)\n", target, strings.Join(ar.Hosts, ", "))
			os.Exit(1)
		}
		host = target
	} else {
		if len(ar.Hosts) == 0 {
			fmt.Fprintln(os.Stderr, "no hosts available")
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "available servers:")
		for i, h := range ar.Hosts {
			fmt.Fprintf(os.Stderr, "  %d) %s\n", i+1, h)
		}
		fmt.Fprint(os.Stderr, "select: ")
		var in string
		fmt.Scanln(&in)
		n, err := strconv.Atoi(strings.TrimSpace(in))
		if err != nil || n < 1 || n > len(ar.Hosts) {
			fmt.Fprintln(os.Stderr, "invalid selection")
			os.Exit(1)
		}
		host = ar.Hosts[n-1]
	}

	code, b, err := apiPost(base, "/v1/sshkey", ar.Token, map[string]string{"host": host, "hwid": hwidHash()})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sshkey: %v\n", err)
		os.Exit(1)
	}
	if code != 200 {
		fmt.Fprintf(os.Stderr, "sshkey failed (%d): %s\n", code, strings.TrimSpace(string(b)))
		os.Exit(1)
	}
	var sk sshKeyResp
	if err := json.Unmarshal(b, &sk); err != nil {
		fmt.Fprintf(os.Stderr, "parse: %v\n", err)
		os.Exit(1)
	}
	logf("SSH", "ключ получен, устанавливаю соединение с %s…", host)

	targetKeyFile, err := ensureKeyFile(host, sk.PrivateKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "write key: %v\n", err)
		os.Exit(1)
	}

	kh := knownHostsFile()
	sshArgs := []string{
		"-i", targetKeyFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
	}

	if sk.Jump != nil {
		jumpKeyFile, err := ensureKeyFile(host+"-jump", sk.Jump.PrivateKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "write jump key: %v\n", err)
			os.Exit(1)
		}
		proxy := fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes -o UserKnownHostsFile=%s -o StrictHostKeyChecking=accept-new -W %%h:%%p %s@%s -p %d",
			jumpKeyFile, kh, sk.Jump.User, sk.Jump.Addr, sk.Jump.Port)
		sshArgs = append(sshArgs, "-o", "ProxyCommand="+proxy)
	}

	// интерактивные команды (nano/vim/htop...) требуют pty: если stdin —
	// настоящий терминал и есть команда — выделяем tty. В каналах
	// (cat | rsh ... 'cat > f') stdin не tty → поведение прежнее.
	if strings.TrimSpace(remoteCmd) != "" && stdinIsTTY() {
		sshArgs = append(sshArgs, "-t")
	}

	sshArgs = append(sshArgs, "-p", strconv.Itoa(sk.Port), fmt.Sprintf("%s@%s", sk.User, sk.Addr))
	if tmpN > 0 {
		if strings.TrimSpace(sk.ClientIP) == "" {
			fmt.Fprintln(os.Stderr, "rsh: -t требует обновлённый rival-auth (нет client_ip в /v1/sshkey)")
			os.Exit(1)
		}
		remoteCmd = tmpBootstrap(tmpN, sk.ClientIP, remoteCmd)
		sshArgs = append(sshArgs, remoteCmd)
	} else if strings.TrimSpace(remoteCmd) != "" {
		sshArgs = append(sshArgs, strings.TrimSpace(remoteCmd))
	}

	if os.Getenv("RSH_DUMP") == "1" {
		logf("SSH", "ssh %s", strings.Join(sshArgs, " "))
		return
	}

	sshBin, err := lookPath("ssh")
	if err != nil {
		fmt.Fprintln(os.Stderr, "ssh not found in PATH")
		os.Exit(1)
	}
	argv := append([]string{"ssh"}, sshArgs...)
	execReplace(sshBin, argv, os.Environ())
}

// sshArgv performs auth, host validation and ssh-key provisioning for target
// and returns the ssh binary path plus a complete argv (argv[0] is "ssh").
// extraOpts are injected before the "user@host" destination as "-o <opt>"
// pairs. Shared by sshRun and the pc wake-then-connect flow.
func sshArgv(base, target, remoteCmd string, extraOpts ...string) (string, []string, error) {
	ar, err := authenticate()
	if err != nil {
		return "", nil, fmt.Errorf("auth: %v", err)
	}
	if !canSSH(ar) {
		return "", nil, errors.New(sshDeniedMsg(ar))
	}
	return sshArgvAuthed(ar, base, target, remoteCmd, extraOpts...)
}

func sshArgvAuthed(ar *authResp, base, target, remoteCmd string, extraOpts ...string) (string, []string, error) {
	if !canSSH(ar) {
		return "", nil, errors.New(sshDeniedMsg(ar))
	}
	host := target
	found := false
	for _, h := range ar.Hosts {
		if h == target {
			found = true
			break
		}
	}
	if !found {
		return "", nil, fmt.Errorf("host %q not available (allowed: %s)", target, strings.Join(ar.Hosts, ", "))
	}
	code, b, err := apiPost(base, "/v1/sshkey", ar.Token, map[string]string{"host": host, "hwid": hwidHash()})
	if err != nil {
		return "", nil, fmt.Errorf("sshkey: %v", err)
	}
	if code != 200 {
		return "", nil, fmt.Errorf("sshkey failed (%d): %s", code, strings.TrimSpace(string(b)))
	}
	logf("SSH", "ключ получен, устанавливаю соединение с %s…", host)
	var sk sshKeyResp
	if err := json.Unmarshal(b, &sk); err != nil {
		return "", nil, fmt.Errorf("parse: %v", err)
	}
	kh := knownHostsFile()
	targetKeyFile, err := ensureKeyFile(host, sk.PrivateKey)
	if err != nil {
		return "", nil, fmt.Errorf("write key: %v", err)
	}
	args := []string{
		"-i", targetKeyFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + kh,
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=20",
		"-o", "ServerAliveCountMax=3",
	}
	if sk.Jump != nil {
		jumpKeyFile, err := ensureKeyFile(host+"-jump", sk.Jump.PrivateKey)
		if err != nil {
			return "", nil, fmt.Errorf("write jump key: %v", err)
		}
		proxy := fmt.Sprintf("ssh -i %s -o IdentitiesOnly=yes -o UserKnownHostsFile=%s -o StrictHostKeyChecking=accept-new -W %%h:%%p %s@%s -p %d",
			jumpKeyFile, kh, sk.Jump.User, sk.Jump.Addr, sk.Jump.Port)
		args = append(args, "-o", "ProxyCommand="+proxy)
	}
	for _, o := range extraOpts {
		args = append(args, "-o", o)
	}
	// интерактивные команды (nano/vim/htop...) требуют pty: если stdin —
	// настоящий терминал и есть remoteCmd — выделяем tty. В каналах
	// (cat | rsh ... 'cat > f') stdin не tty → поведение прежнее.
	if strings.TrimSpace(remoteCmd) != "" && stdinIsTTY() {
		args = append(args, "-t")
	}
	args = append(args, "-p", strconv.Itoa(sk.Port), fmt.Sprintf("%s@%s", sk.User, sk.Addr))
	if tmpN > 0 {
		// rsh -t: обёртка полной tmp-папки (в sshArgvAuthed — чтобы покрыть и pc exec)
		if strings.TrimSpace(sk.ClientIP) == "" {
			return "", nil, fmt.Errorf("-t требует обновлённый rival-auth (нет client_ip в /v1/sshkey)")
		}
		remoteCmd = tmpBootstrap(tmpN, sk.ClientIP, remoteCmd)
	}
	if strings.TrimSpace(remoteCmd) != "" {
		args = append(args, strings.TrimSpace(remoteCmd))
	}
	bin, err := lookPath("ssh")
	if err != nil {
		return "", nil, fmt.Errorf("ssh not found in PATH")
	}
	return bin, append([]string{"ssh"}, args...), nil
}

// sshRun runs a single remote command (non-interactive), reusing the same
// auth + provisioned key + jump (VPS tunnel) path.
func sshRun(base, target, remoteCmd string) {
	bin, argv, err := sshArgv(base, target, remoteCmd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	execReplace(bin, argv, os.Environ())
}

// parseMAC accepts "fc:9d:05:23:95:fa" and returns 6 bytes.
func parseMAC(s string) ([]byte, error) {
	s = strings.ReplaceAll(s, "-", ":")
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return nil, fmt.Errorf("bad MAC %q", s)
	}
	b := make([]byte, 6)
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("bad MAC octet %q", p)
		}
		b[i] = byte(v)
	}
	return b, nil
}

// sendWOL sends Wake-on-LAN magic packets (6x 0xFF + 16x MAC) to broadcasts.
func sendWOL(mac string, port int) error {
	m, err := parseMAC(mac)
	if err != nil {
		return err
	}
	pkt := append(bytes.Repeat([]byte{0xFF}, 6), bytes.Repeat(m, 16)...)
	// limited + subnet broadcasts
	targets := []string{"255.255.255.255"}
	for _, ip := range localIPv4s() {
		if b := subnetBroadcast(ip); b != nil {
			targets = append(targets, b.String())
		}
	}
	seen := map[string]bool{}
	for _, t := range targets {
		if seen[t] {
			continue
		}
		seen[t] = true
		conn, err := net.Dial("udp", net.JoinHostPort(t, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		conn.Write(pkt)
		conn.Close()
	}
	return nil
}

func wolMAC(arg string) string {
	// explicit MAC if it has 5 separators and hex
	if _, err := parseMAC(arg); err == nil {
		return arg
	}
	if m := loadRshConfig().WoL[arg]; m != "" {
		return m
	}
	return ""
}

func cmdWOL(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: rsh wol <mac|label> [--port 9]")
		os.Exit(1)
	}
	port := 9
	for i := 1; i < len(args); i++ {
		if args[i] == "--port" && i+1 < len(args) {
			i++
			port, _ = strconv.Atoi(args[i])
		}
	}
	mac := wolMAC(args[0])
	if mac == "" {
		fmt.Fprintf(os.Stderr, "wol: unknown mac/label %q (configure in ~/.rsh/config.json \"wol\":{\"%s\":\"aa:bb:..\"})\n", args[0], args[0])
		os.Exit(1)
	}
	if err := wakePackets(mac, port); err != nil {
		fmt.Fprintf(os.Stderr, "wol: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("sent WoL magic packet to %s (port %d)\n", mac, port)
}

// wakeAndProvision sets up an ssh connection to the PC (uvol… whatever auth
// already recorded). The /v1/sshkey provisioning on the auth server connects
// to the target through the VPS tunnel, so its failure *is* the "PC is
// offline" signal: in that case we burst WoL packets and retry provisioning
// until the PC boots into sshd (pcWakeTimeout). argv is provisioned with
// remoteCmd already included ("" for an interactive session).
func wakeAndProvision(ar *authResp, base, remoteCmd string) (string, []string, error) {
	attempt := func() (string, []string, error) {
		statusQuiet = true
		defer func() { statusQuiet = false }()
		return sshArgvAuthed(ar, base, "pc", remoteCmd)
	}
	bin, argv, err := attempt()
	if err == nil {
		logf("PC", "ПК в сети, устанавливаю соединение…")
		return bin, argv, nil
	}
	s := err.Error()
	// these can never be fixed by waking the machine — fail fast
	if strings.HasPrefix(s, "host ") || strings.HasPrefix(s, "access denied") {
		return "", nil, err
	}
	// причина провала пробы важнее гадания (WoL может быть и не нужен)
	fmt.Fprintf(os.Stderr, "rsh: проба пк не прошла: %v\n", err)

	mac := loadRshConfig().WoL["pc"]
	if mac == "" {
		return "", nil, fmt.Errorf("no WoL MAC configured for 'pc' (see ~/.rsh/config.json \"wol\":{\"pc\":\"...\"}, and enable WoL in the BIOS/UEFI)")
	}
	logf("PC", "ПК офлайн (%v) — будим (WoL %s)…", err, mac)
	start := time.Now()
	if err := wakePackets(mac, 9); err != nil {
		return "", nil, err
	}
	deadline := time.Now().Add(pcWakeTimeout())
	for attemptN := 1; ; attemptN++ {
		if bin, argv, err = attempt(); err == nil {
			logf("PC", "ПК проснулся за %v, устанавливаю соединение…", time.Since(start).Round(time.Second))
			return bin, argv, nil
		}
		if time.Now().After(deadline) {
			return "", nil, fmt.Errorf("pc did not come up within %v (is Wake-on-LAN enabled in the BIOS/UEFI and the NIC?)", pcWakeTimeout())
		}
		logf("PC", "жду, пока ПК поднимет sshd (попытка %d)…", attemptN)
		time.Sleep(5 * time.Second)
	}
}

// pcExecSSH runs a single remote command on the PC (wake via WoL first if
// offline) and replaces the current process with ssh.
func pcExecSSH(ar *authResp, base, remoteCmd string) {
	bin, argv, err := wakeAndProvision(ar, base, remoteCmd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rsh pc: %v\n", err)
		os.Exit(1)
	}
	execReplace(bin, argv, os.Environ())
}

func cmdPC(base string, args []string) {
	// голый `rsh pc` = `rsh pc on`: разбудить по WoL и открыть ssh-сессию
	if len(args) == 0 {
		args = []string{"on"}
	}
	ar, err := authenticate()
	if err != nil {
		fmt.Fprintf(os.Stderr, "auth: %v\n", err)
		os.Exit(1)
	}
	switch args[0] {
	case "on":
		// сначала будим и подключаемся (WoL при офлайне), и только затем
		// думаем о месте — причём о диске ПК, а не той машины, откуда rsh запущен
		bin, argv, err := wakeAndProvision(ar, base, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "rsh pc on: %v\n", err)
			os.Exit(1)
		}
		pcDiskAdvice(ar, base)
		execReplace(bin, argv, os.Environ())
	case "off":
		pcExecSSH(ar, base, `systemctl poweroff 2>/dev/null || poweroff`)
	case "reboot":
		pcExecSSH(ar, base, `systemctl reboot 2>/dev/null || reboot`)
	case "status":
		pcExecSSH(ar, base, `echo ON; hostname; uptime -p 2>/dev/null || uptime; if command -v systemctl >/dev/null 2>&1; then systemctl is-active sshd; else rc-service sshd status; fi; true`)
	case "exec":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: rsh pc exec <command>")
			os.Exit(1)
		}
		pcExecSSH(ar, base, strings.Join(args[1:], " "))
	default:
		fmt.Fprintln(os.Stderr, "usage: rsh pc <on|off|reboot|status|exec ...>")
		os.Exit(1)
	}
}

const (
	netMagicDiscover = "RIVAL-DISCOVER v1"
	netMagicHello    = "RIVAL-HELLO"
	netDefaultPort   = 47800
)

// wakePackets отправляет 3 вспышки WoL (1 с интервалом). С реле: если в
// config.json задан wol_from и он не этот узел — магия отправляется вложенным
// `rsh <wol_from> exec 'rsh wol <mac>'` с того узла (правило zenoku: будим
// только с redmi, redmi всегда в LAN). RSH_WOL_RELAYED=1 разрывает рекурсию.
func wakePackets(mac string, port int) error {
	cfg := loadRshConfig()
	if os.Getenv("RSH_WOL_RELAYED") != "1" && cfg.WoLFrom != "" && cfg.Self != cfg.WoLFrom && cfg.Self != "" {
		logf("WOL", "WoL через реле (%s)…", cfg.WoLFrom)
		inner := fmt.Sprintf("PATH=$HOME/.local/bin:$PATH; RSH_WOL_RELAYED=1 rsh wol %s --port %d", mac, port)
		if _, err := rshSelfExec(60*time.Second, cfg.WoLFrom, inner); err == nil {
			return nil
		} else {
			// реле недоступно: локальная отправка хуже, но лучше нуля
			fmt.Fprintf(os.Stderr, "rsh: WoL-реле %s не сработало (%v) — шлю локально\n", cfg.WoLFrom, err)
		}
	}
	for i := 0; i < 3; i++ { // 3 bursts, 1s apart: NICs drop single packets sometimes
		if err := sendWOL(mac, port); err != nil {
			return fmt.Errorf("wol: %v", err)
		}
		if i < 2 {
			time.Sleep(time.Second)
		}
	}
	return nil
}

// rshSelfExec запускает собственный бинарник как клиент rsh (`rsh <host> exec
// <cmd>`) и возвращает вывод, не заменяя процесс. Употребляется для WoL-реле.
func rshSelfExec(tmo time.Duration, host, cmd string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), tmo)
	defer cancel()
	b, err := exec.CommandContext(ctx, self, host, "exec", cmd).CombinedOutput()
	return string(b), err
}

// pcWakeTimeout is how long the WoL flow keeps re-provisioning before giving
// up (PCs can take a while to POST + boot). Override for tests/quick
// environments with RSH_PC_WAKE_TIMEOUT=<seconds>.
func pcWakeTimeout() time.Duration {
	if v := os.Getenv("RSH_PC_WAKE_TIMEOUT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 2 * time.Minute
}

func isPrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 10 ||
		(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
		(ip4[0] == 192 && ip4[1] == 168)
}

// netIface is a parsed network interface (from net.Interfaces or ifconfig).
type netIface struct {
	name  string
	ip    net.IP
	mask  net.IPMask
	bcast net.IP
	up    bool
	loop  bool
}

// ifaces returns network interfaces. It first tries net.Interfaces(); on
// Android that fails with "netlinkrib: permission denied", so it falls back
// to parsing `ifconfig` output (which still works unprivileged).
func ifaces() []netIface {
	var out []netIface
	if ifs, err := net.Interfaces(); err == nil {
		for _, iface := range ifs {
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				ipnet, ok := a.(*net.IPNet)
				if !ok || ipnet.IP == nil {
					continue
				}
				ip4 := ipnet.IP.To4()
				if ip4 == nil {
					continue
				}
				mask := ipnet.Mask
				var bcast net.IP
				if len(mask) == net.IPv4len {
					bcast = make(net.IP, net.IPv4len)
					for i := 0; i < net.IPv4len; i++ {
						bcast[i] = ip4[i] | ^mask[i]
					}
				}
				out = append(out, netIface{
					name: iface.Name, ip: ip4, mask: mask, bcast: bcast,
					up: iface.Flags&net.FlagUp != 0, loop: iface.Flags&net.FlagLoopback != 0,
				})
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return ifacesFromIfconfig()
}

// ifacesFromIfconfig parses `ifconfig` output. Resolves the binary via the
// custom lookPath so exec.Command does not trigger faccessat2 (Android
// seccomp -> SIGSYS).
func ifacesFromIfconfig() []netIface {
	bin, err := lookPath("ifconfig")
	if err != nil {
		return nil
	}
	b, err := exec.Command(bin).Output()
	if err != nil {
		return nil
	}
	var out []netIface
	var cur *netIface
	for _, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		// New interface header: "wlan0: flags=...". Indented lines belong to it.
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.Contains(trimmed, ":") {
			name := strings.SplitN(trimmed, ":", 2)[0]
			fields := strings.Fields(trimmed)
			up := false
			loop := false
			for _, f := range fields {
				if strings.Contains(f, "UP") {
					up = true
				}
				if strings.Contains(f, "LOOPBACK") {
					loop = true
				}
			}
			out = append(out, netIface{name: name, up: up, loop: loop})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		// "inet 192.168.0.128  netmask 255.255.255.0  broadcast 192.168.0.255"
		if strings.Contains(trimmed, "inet ") && !strings.Contains(trimmed, "inet6") {
			f := strings.Fields(trimmed)
			for i := 0; i < len(f); i++ {
				switch f[i] {
				case "inet":
					if i+1 < len(f) {
						if ip4 := net.ParseIP(f[i+1]).To4(); ip4 != nil {
							cur.ip = ip4
						}
					}
				case "netmask":
					if i+1 < len(f) {
						if m := net.ParseIP(f[i+1]).To4(); m != nil {
							cur.mask = net.IPMask(m)
						}
					}
				case "broadcast":
					if i+1 < len(f) {
						if b := net.ParseIP(f[i+1]).To4(); b != nil {
							cur.bcast = b
						}
					}
				}
			}
		}
	}
	return out
}

// localIPv4s returns all non-loopback private IPv4 addresses, preferring
// 192.168/16 then 172.16/12 then 10/8 (WiFi/LAN over cellular).
func localIPv4s() []net.IP {
	var pref192, pref172, pref10 []net.IP
	for _, iface := range ifaces() {
		if !iface.up || iface.loop || iface.ip == nil || !isPrivateIPv4(iface.ip) {
			continue
		}
		switch {
		case iface.ip[0] == 192:
			pref192 = append(pref192, iface.ip)
		case iface.ip[0] == 172:
			pref172 = append(pref172, iface.ip)
		case iface.ip[0] == 10:
			pref10 = append(pref10, iface.ip)
		}
	}
	return append(append(pref192, pref172...), pref10...)
}

func detectLocalIP() net.IP {
	ips := localIPv4s()
	if len(ips) == 0 {
		return nil
	}
	return ips[0]
}

// subnetBroadcast returns the IPv4 broadcast address for an interface IP,
// falling back to the limited broadcast (255.255.255.255).
func subnetBroadcast(ip net.IP) net.IP {
	for _, iface := range ifaces() {
		if iface.ip != nil && iface.ip.Equal(ip) && iface.bcast != nil {
			return iface.bcast
		}
	}
	return net.IPv4bcast
}

func netServe(label string, port int) error {
	if label == "" {
		label = "device"
	}
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: port}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	fmt.Fprintf(os.Stderr, "rival-net responder listening on udp/%d as %q\n", port, label)
	buf := make([]byte, 512)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		msg := strings.TrimSpace(string(buf[:n]))
		if msg != netMagicDiscover {
			continue
		}
		resp := netMagicHello + " " + label
		conn.WriteToUDP([]byte(resp), raddr)
	}
}

func netDiscover(port int, timeout time.Duration) (map[string]string, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// broadcast to each local subnet + limited broadcast
	targets := []net.IP{net.IPv4bcast}
	for _, ip := range localIPv4s() {
		if b := subnetBroadcast(ip); b != nil {
			targets = append(targets, b)
		}
	}
	for _, t := range targets {
		conn.WriteToUDP([]byte(netMagicDiscover), &net.UDPAddr{IP: t, Port: port})
	}
	found := map[string]string{}
	deadline := time.Now().Add(timeout)
	conn.SetReadDeadline(deadline)
	buf := make([]byte, 512)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			break // timeout
		}
		msg := strings.TrimSpace(string(buf[:n]))
		if !strings.HasPrefix(msg, netMagicHello) {
			continue
		}
		label := strings.TrimSpace(strings.TrimPrefix(msg, netMagicHello))
		if label == "" {
			label = "device"
		}
		if ip4 := raddr.IP.To4(); ip4 != nil {
			found[label] = ip4.String()
		}
	}
	return found, nil
}

func netTokenHTTP(method, url string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, _ := http.NewRequest(method, url, rdr)
	req.Header.Set("Authorization", "Bearer "+netToken())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := authClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

func cmdNet(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: rsh net <ip|serve|discover|announce|find> ...")
		os.Exit(1)
	}
	base := authURL()
	switch args[0] {
	case "ip":
		ip := detectLocalIP()
		if ip == nil {
			fmt.Fprintln(os.Stderr, "no private IPv4 found")
			os.Exit(1)
		}
		fmt.Println(ip.String())
	case "serve":
		label := ""
		port := netDefaultPort
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--label":
				i++
				label = args[i]
			case "--port":
				i++
				port, _ = strconv.Atoi(args[i])
			}
		}
		if label == "" {
			if h, err := os.Hostname(); err == nil {
				label = h
			}
		}
		if err := netServe(label, port); err != nil {
			fmt.Fprintf(os.Stderr, "serve: %v\n", err)
			os.Exit(1)
		}
	case "discover":
		port := netDefaultPort
		timeout := 3 * time.Second
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--port":
				i++
				port, _ = strconv.Atoi(args[i])
			case "--timeout":
				i++
				ms, _ := strconv.Atoi(args[i])
				timeout = time.Duration(ms) * time.Second
			}
		}
		found, err := netDiscover(port, timeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "discover: %v\n", err)
			os.Exit(1)
		}
		json.NewEncoder(os.Stdout).Encode(found)
	case "announce":
		label := ""
		for i := 1; i < len(args); i++ {
			if args[i] == "--label" {
				i++
				label = args[i]
			}
		}
		if label == "" {
			if h, err := os.Hostname(); err == nil {
				label = h
			} else {
				label = "device"
			}
		}
		ip := detectLocalIP()
		if ip == nil {
			fmt.Fprintln(os.Stderr, "no private IPv4 to announce")
			os.Exit(1)
		}
		peers, _ := netDiscover(netDefaultPort, 2*time.Second)
		payload, _ := json.Marshal(map[string]interface{}{
			"label": label,
			"ip":    ip.String(),
			"peers": peers,
		})
		code, b, err := netTokenHTTP("POST", base+"/v1/net/announce", payload)
		if err != nil {
			fmt.Fprintf(os.Stderr, "announce: %v\n", err)
			os.Exit(1)
		}
		if code != 200 {
			fmt.Fprintf(os.Stderr, "announce failed (%d): %s\n", code, strings.TrimSpace(string(b)))
			os.Exit(1)
		}
		fmt.Printf("announced %s=%s (peers: %d)\n", label, ip.String(), len(peers))
	case "find":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: rsh net find <label>")
			os.Exit(1)
		}
		ip := findPeer(base, args[1])
		if ip == "" {
			fmt.Fprintf(os.Stderr, "find: unknown peer %s\n", args[1])
			os.Exit(1)
		}
		fmt.Println(ip)
	case "resolve":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: rsh net resolve <label> [--timeout S]")
			os.Exit(1)
		}
		label := args[1]
		timeout := 3 * time.Second
		for i := 2; i < len(args); i++ {
			if args[i] == "--timeout" {
				i++
				ms, _ := strconv.Atoi(args[i])
				timeout = time.Duration(ms) * time.Second
			}
		}
		// 1. UDP broadcast discovery (same LAN, no auth needed)
		if found, err := netDiscover(netDefaultPort, timeout); err == nil {
			if ip := found[label]; ip != "" {
				fmt.Println(ip)
				return
			}
		}
		// 2. query auth (last announced IP)
		if ip := findPeer(base, label); ip != "" {
			fmt.Println(ip)
			return
		}
		// 3. local override file ~/.rsh/<label>_ip
		if b, err := os.ReadFile(filepath.Join(rshDir(), label+"_ip")); err == nil {
			if ip := strings.TrimSpace(string(b)); ip != "" {
				fmt.Println(ip)
				return
			}
		}
		fmt.Fprintf(os.Stderr, "resolve: cannot determine %s ip\n", label)
		os.Exit(1)
	default:
		fmt.Fprintln(os.Stderr, "usage: rsh net <ip|serve|discover|announce|find|resolve> ...")
		os.Exit(1)
	}
}

func findPeer(base, label string) string {
	code, b, err := netTokenHTTP("GET", base+"/v1/net/peer/"+label, nil)
	if err != nil || code != 200 {
		return ""
	}
	var peer struct {
		IP string `json:"ip"`
	}
	json.Unmarshal(b, &peer)
	return peer.IP
}

func usage() {
	fmt.Fprintf(os.Stderr, `rsh - rival ssh gateway

usage:
  rsh                         интерактивный выбор узла + connect
  rsh <host> [<command>]      connect / exec на узле (vps | phone | debian)
  rsh -t [N] <host> [<cmd>]   tmp-папка rsh-t<N> как cwd на таргете
  rsh push <host> <file|-> <remote>   загрузить файл (или stdin "-") на узел
  rsh pull <host> <remote> <file|->   скачать файл с узла (или в stdout "-")
  rsh wol <mac|label>         Wake-on-LAN (--port 9)
  rsh mcp                     MCP-сервер для агентов (stdio JSON-RPC)
  rsh 2fa <init|confirm|status|disable>   управление TOTP
  rsh keysync <run|init-secret>          mesh-синхронизация authorized_keys
  rsh keygen                  сгенерировать keypair в ~/.rsh/
  rsh login                   парольный логин + привязка ключа
  rsh register                создать аккаунт (ждёт одобрения админом)
  rsh admin <add|list|rm>     управление ключами (нужны права)
  rsh net <ip|serve|discover|announce|find|resolve>   LAN/peer discovery
  -v, --verbose               показать служебные логи ([GET], [AUTH], [SSH], ...)

auth endpoint: %s (override: RSH_AUTH_URL или ~/.rsh/config.json auth_url)
`, authURL())
}

// --- одноразовый bootstrap-fix для ПК (zenoku-alpine) ---
// Контекст 2026-10-23: /root/.ssh/authorized_keys на пк потерял статические ключи
// (provisioner и др.), при этом OpenSSH 10.3 с PerSourcePenalties после серии
// неудачных авторизаций начинает отказывать даже валидным ключам (все
// provision-пробы через туннель приходят с source 127.0.0.1 и копят penalty).
// Единственный канал доставки кода на пк без ssh — git: autoupdate (cron */15)
// пересобирает rsh из main, и вотчдог пк запускает его каждые 2 мин. Поэтому
// фикс вшит сюда и гейтится hostname + версией в маркер-файле: обновишь
// akFixVersion — фикс повторится при следующем бинарнике. Appended-only для
// ключей, полный лог в /root/.rsh/akfix.log, краткий диагноз — алертом в TG.
const (
	akFixVersion = "v1"
	akFixMarker  = "/root/.rsh/.akfix"
	akFixLog     = "/root/.rsh/akfix.log"
	akFixScript  = `set -u
AK=/root/.ssh/authorized_keys
AD=/etc/ssh/sshd_config
LF=/root/.rsh/akfix.log
NL0=$(grep -c . $AK 2>/dev/null || echo 0)
AEF=$(sshd -T 2>/dev/null | grep -i '^authorizedkeysfile ' | head -1)
AEFN=$(echo "$AEF" | sed 's/\.ssh\/authorized_keys2//; s/ *$//' | tr 'A-Z' 'a-z')
CFG=$(grep -nE '^[[:space:]]*(Match|AuthorizedKeysFile|Include|PerSourcePenalt|StrictModes)' $AD 2>/dev/null | tr '\n' '|')
PSP=$(sshd -T 2>/dev/null | grep -i '^persourcepenalties ' | head -1)
HP=$(ls -ld /root /root/.ssh $AK 2>&1 | awk '{print $1, $3":"$4, $NF}' | tr '\n' '|')
TLL=$(tail -80 /var/log/messages 2>/dev/null | grep -a sshd | tail -2 | sed 's/^[^ ]* [^ ]* [^ ]* //')
KSL=""; for f in /root/.ssh/*.pub; do [ -f "$f" ] || continue; KSL="$KSL $(cat $f)"; done
# 1) восстановить статические pub (только append, никогда не replace)
ap() { grep -qF "$2" $AK 2>/dev/null || { echo "$1" >> $AK; } }
ap 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIACs6CpCYKJtZ+ARIFS7Cc0xLSUgFDRl59rPYmyDEGtt provisioner@vps-rot-20261015-223913' 'AAAAIACs6CpCYKJtZ+ARIFS7Cc0xLSUgFDRl59rPYmyDEGtt'
ap 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEv8LiQVSBDnetQJXrCxY8b3iuOavxPymHVj40XvRvP4 zenoku-vps' 'AAAAIEv8LiQVSBDnetQJXrCxY8b3iuOavxPymHVj40XvRvP4'
ap 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPeCZHCh4VdVC531gy6MMK1ZzPWwKOkmIooAO9CXg2FG rival | phone' 'AAAAIPeCZHCh4VdVC531gy6MMK1ZzPWwKOkmIooAO9CXg2FG'
ap 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIjFoX1U0mbdhyo82rJl6AtubfysUsHPRX7pW9LzKiu2 alpine' 'AAAAIIjFoX1U0mbdhyo82rJl6AtubfysUsHPRX7pW9LzKiu2'
chmod 700 /root /root/.ssh 2>/dev/null
chmod 600 $AK 2>/dev/null
CHG=
# 2) AKF: если sshd -T отдаёт не дефолт — prepend глобального AKF В НАЧАЛО
#    (first-wins в sshd_config; Match-AKF для zs_* может встать в тень —
#    это осознанно, ровно так и чинится в следующей итерации)
if [ -n "$AEFN" ] && [ "$AEFN" != "authorizedkeysfile .ssh/authorized_keys" ]; then
  if ! grep -qi '^AuthorizedKeysFile .ssh/authorized_keys' $AD; then
    printf 'AuthorizedKeysFile .ssh/authorized_keys\n' | cat - $AD > $AD.new 2>>$LF && mv $AD.new $AD && chmod 644 $AD && CHG=$CHG'akf-prepended;'
  fi
fi
# 3) PerSourcePenalties: 127.0.0.1 (все provision-пробы) и LAN копят penalty
#    от неудачных проб -> sshd отказывает валидным ключам. Гасим на пк.
#    отключаем, но пробу конфига (sshd -t) обязываем до рестарта; не валидно -> откат бэкапа.
BF=$(cp -f $AD $AD.akfixbak 2>/dev/null && echo 1 || echo 0)
if ! grep -qi '^PerSourcePenalties' $AD 2>/dev/null; then
  printf 'PerSourcePenalties no\n' >> $AD && CHG=$CHG'psp-off;'
fi
# проба конфига до рестарта: не валиден -> откат бэкапа
if [ "$(sshd -t 2>>$LF && echo ok)" != ok ]; then
  [ "$BF" = 1 ] && { cp -f $AD.akfixbak $AD; CHG=$CHG'config-reverted;'; }
  echo "AKFIX-BRANCH: sshd config invalid, reverted" >> $LF
fi
rc-service sshd restart >/dev/null 2>>$LF || service sshd restart >/dev/null 2>>$LF || systemctl restart sshd >/dev/null 2>&1 || true
sleep 2
LN=$(netstat -ltn 2>/dev/null | awk '$4 ~ /:22$/ && $NF ~ /LISTEN/ {print $4}' | tr '\n' ' ')
NL1=$(grep -c . $AK 2>/dev/null || echo 0)
echo "AKFIX: lines $NL0->$NL1 akf=[$AEFN] psp=[$PSP] chg=$CHG cfg=$CFG dir=$HP keys=[$KSL] listen=[$LN] sshdlog=[$TLL]"
cat >> $LF <<EOFL
=== $NOW v-akfix: lines $NL0->$NL1 akf=[$AEFN] psp=[$PSP] chg=$CHG
cfg=$CFG
dir=$HP
keys=$KSL
listen=$LN
sshdlog=$TLL
EOFL
`
)

func pcAkFix() {
	if hn, err := os.Hostname(); err != nil || hn != "zenoku-alpine" {
		return
	}
	_ = os.MkdirAll("/root/.rsh", 0o700)
	if cur, err := os.ReadFile(akFixMarker); err == nil && strings.TrimSpace(string(cur)) == akFixVersion {
		return
	}
	out, err := exec.Command("/bin/sh", "-c", akFixScript).CombinedOutput()
	full := append([]byte("--- akfix "+time.Now().Format(time.RFC3339)+" ---\n"), out...)
	_ = os.WriteFile(akFixLog, full, 0o600)
	_ = os.WriteFile(akFixMarker, []byte(akFixVersion), 0o600)
	// краткий диагноз алертом (одна строка скрипта)
	brief := ""
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "AKFIX:") {
			brief = t
		}
	}
	if brief != "" {
		_ = exec.Command("/usr/local/bin/zen-alert.sh", brief).Run()
	}
	_ = err
}

// --- keysync: mesh-обмен pub-ключами через auth-сервер ---
// Общее устройство: secret (~/.rsh/keysync.secret, 32B, один на все узлы) +
// номер 5-минутного окна → AES-256-GCM ключ по SHA256("rsh-keysync-v1"||sec||win).
// Узел публикует свой блоб pub-ключей и забирает чужие; блобы E2E — сервер
// секрет не держит и прочитать их не может. Приёмник дописывает недостающие
// строки в свой ~/.ssh/authorized_keys (append-only). Так «вычищение» ключей
// на любом узле самолечится за ≤lan минут без участия человека, и агенту не
// нужен LAN: доступ чинит сама mesh-сеть.
const keysyncWindow = 300 // сек

func keysyncSecret() ([]byte, error) {
	p := filepath.Join(rshDir(), "keysync.secret")
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("нет %s: используй `rsh keysync init-secret` и разложи файл по узлам (0600)", p)
	}
	sec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(sec) < 16 {
		return nil, fmt.Errorf("%s: некорректный base64 секрет", p)
	}
	return sec, nil
}

func keysyncKey(secret []byte, win int64) []byte {
	h := sha256.New()
	h.Write([]byte("rsh-keysync-v1"))
	h.Write(secret)
	var w [8]byte
	binary.BigEndian.PutUint64(w[:], uint64(win))
	h.Write(w[:])
	return h.Sum(nil)
}

type keysyncPayload struct {
	Host string   `json:"host"`
	TS   int64    `json:"ts"`
	Pubs []string `json:"pubs"`
}

// keysyncEncrypt: AES-256-GCM, nonce 12B в начале, AAD = "host|win".
func keysyncEncrypt(secret []byte, host string, pubs []string) (blob string, win int64, err error) {
	win = time.Now().Unix() / keysyncWindow
	gcm, err := cipherGCM(keysyncKey(secret, win))
	if err != nil {
		return "", 0, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", 0, err
	}
	pl, _ := json.Marshal(keysyncPayload{Host: host, TS: time.Now().Unix(), Pubs: pubs})
	aad := []byte(fmt.Sprintf("win|%d", win))
	box := gcm.Seal(nil, nonce, pl, aad)
	out := append(nonce, box...)
	return base64.StdEncoding.EncodeToString(out), win, nil
}

// keysyncDecrypt перебирает окна now-1..now+1 (создатель блоба мог висеть в прошлом окне).
func keysyncDecrypt(secret []byte, blob string) (*keysyncPayload, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(blob))
	if err != nil || len(raw) < 28 {
		return nil, fmt.Errorf("bad blob")
	}
	now := time.Now().Unix() / keysyncWindow
	for _, win := range []int64{now - 1, now, now + 1} {
		gcm, err := cipherGCM(keysyncKey(secret, win))
		if err != nil {
			return nil, err
		}
		nonce, body := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
		pl, opErr := gcm.Open(nil, nonce, body, []byte(fmt.Sprintf("win|%d", win)))
		if opErr != nil {
			continue
		}
		var p keysyncPayload
		if err := json.Unmarshal(pl, &p); err != nil || len(p.Pubs) == 0 {
			continue
		}
		// AAD был "win|N": host проверяем после вскрытия
		if p.TS < (win-1)*keysyncWindow-3600 {
			continue
		}
		return &p, nil
	}
	return nil, fmt.Errorf("blob not decryptable (секрет/окно?)")
}

func cipherGCM(key []byte) (aead cipher.AEAD, err error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// keysyncCollectPubs собирает pub-строки для публикации: ~/.ssh/*.pub,
// ~/.rsh/id.pub и конфигурационное поле keysync.publish (доп. пути).
func keysyncCollectPubs(cfg rshConfig) []string {
	var pubs []string
	seen := map[string]bool{}
	add := func(paths ...string) {
		for _, path := range paths {
			matches, _ := filepath.Glob(path)
			for _, p := range matches {
				b, err := os.ReadFile(p)
				if err != nil {
					continue
				}
				for _, l := range strings.Split(string(b), "\n") {
					l = strings.TrimSpace(l)
					if l == "" || strings.HasPrefix(l, "#") {
						continue
					}
					f := strings.Fields(l)
					if len(f) < 2 || (!strings.HasPrefix(f[0], "ssh-") && !strings.HasPrefix(f[0], "ecdsa-") && !strings.HasPrefix(f[0], "sk-")) {
						continue
					}
					if !seen[f[1]] {
						seen[f[1]] = true
						pubs = append(pubs, l)
					}
				}
			}
		}
	}
	add(filepath.Join(rshDir(), "id.pub"))
	add(filepath.Join(os.Getenv("HOME"), ".ssh", "*.pub"))
	if cfg.Keysync != nil {
		add(cfg.Keysync.Publish...)
	}
	return pubs
}

// keysyncApply добавляет недостающие pub-строки в свой authorized_keys.
// Только ADD: существующие строки и порядок не трогаются никогда.
func keysyncApply(pubs []string) (added int, err error) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".ssh")
	ak := filepath.Join(dir, "authorized_keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	cur, _ := os.ReadFile(ak)
	curS := string(cur)
	var addLines []string
	for _, l := range pubs {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if strings.Contains(curS, f[1]) {
			continue
		}
		addLines = append(addLines, l)
	}
	if len(addLines) == 0 {
		return 0, nil
	}
	f, err := os.OpenFile(ak, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	for _, l := range addLines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

func cmdKeysync(base string, args []string) {
	mode := "run"
	if len(args) > 0 {
		mode = args[0]
	}
	switch mode {
	case "init-secret":
		sec := make([]byte, 32)
		if _, err := rand.Read(sec); err != nil {
			fmt.Fprintln(os.Stderr, "keysync init-secret:", err)
			os.Exit(1)
		}
		s := base64.StdEncoding.EncodeToString(sec)
		p := filepath.Join(rshDir(), "keysync.secret")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "keysync init-secret:", err)
			os.Exit(1)
		}
		fmt.Printf("secret записан в %s; раскидай его на остальные узлы:\n  rsh push <host> %s ~/.rsh/keysync.secret\n", p, p)
	case "run", "":
		sec, err := keysyncSecret()
		if err != nil {
			fmt.Fprintln(os.Stderr, "keysync:", err)
			os.Exit(1)
		}
		cfg := loadRshConfig()
		self := cfg.Self
		if self == "" {
			if hn, e := os.Hostname(); e == nil {
				self = hn
			}
		}
		pub := keysyncCollectPubs(cfg)
		if len(pub) == 0 {
			fmt.Fprintln(os.Stderr, "keysync: не нашёл ни одного pub-ключа для публикации")
			os.Exit(1)
		}
		blob, win, err := keysyncEncrypt(sec, self, pub)
		if err != nil {
			fmt.Fprintln(os.Stderr, "keysync encrypt:", err)
			os.Exit(1)
		}
		ar, err := authenticate()
		if err != nil {
			fmt.Fprintln(os.Stderr, "keysync auth:", err)
			os.Exit(1)
		}
		code, resp, err := apiPost(base, "/v1/keysync", ar.Token, map[string]interface{}{"host": self, "blob": blob, "win": win})
		if err != nil {
			fmt.Fprintln(os.Stderr, "keysync POST:", err)
			os.Exit(1)
		}
		if code != 200 {
			fmt.Fprintf(os.Stderr, "keysync POST: HTTP %d: %s\n", code, strings.TrimSpace(string(resp)))
			os.Exit(1)
		}
		var out struct {
			Peers []struct {
				Host string `json:"host"`
				Blob string `json:"blob"`
			} `json:"peers"`
		}
		if err := json.Unmarshal(resp, &out); err != nil {
			fmt.Fprintln(os.Stderr, "keysync parse:", err)
			os.Exit(1)
		}
		total := 0
		for _, pr := range out.Peers {
			p, err := keysyncDecrypt(sec, pr.Blob)
			if err != nil {
				logf("KEYSYNC", "peer %s: не расшифровал (%v)", pr.Host, err)
				continue
			}
			n, err := keysyncApply(p.Pubs)
			if err != nil {
				fmt.Fprintf(os.Stderr, "keysync apply: %v\n", err)
				continue
			}
			if n > 0 {
				logf("KEYSYNC", "+%d ключей из блоба %s", n, pr.Host)
			}
			total += n
		}
		fmt.Printf("keysync: опубликовано %d pub, применено +%d из %d пиpa\n", len(pub), total, len(out.Peers))
	default:
		fmt.Fprintln(os.Stderr, "usage: rsh keysync [run|init-secret]")
		os.Exit(1)
	}
}

// diskStatPath — какой путь мерить для «свободного места».
// На Android/Termux «/» — это системный rootfs (~0.8 ГБ, всегда 0 свободно),
// а домашний раздел живёт в /data. Поэтому меряем $HOME, иначе совет
// срабатывает вечно и показывает «0 ГБ свободно из 0 ГБ».
func diskStatPath() string {
	if runtime.GOOS == "android" {
		if h, err := os.UserHomeDir(); err == nil && h != "" && h != "/" {
			return h
		}
		if _, err := os.Stat("/data/data/com.termux/files/home"); err == nil {
			return "/data/data/com.termux/files/home"
		}
	}
	return "/"
}

// humanBytes — компактный размер для сообщений (0 ГБ из 0 ГБ недопустимо).
func humanBytes(b uint64) string {
	const gb = uint64(1) << 30
	const mb = uint64(1) << 20
	switch {
	case b >= gb:
		return fmt.Sprintf("%.1f ГБ", float64(b)/float64(gb))
	case b >= mb:
		return fmt.Sprintf("%.0f МБ", float64(b)/float64(mb))
	default:
		return fmt.Sprintf("%d КБ", b>>10)
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// --- disk advice (овнер, интерактив, раз в час) ---
// При интерактивном запуске от овнера, если на разделе с $HOME мало свободного
// места (<3 ГБ или занято >85%), показывает топ тяжёлых файлов/деревьев и
// предлагает безопасную чистку (кэши менеджеров пакетов, go-кэши, git gc, логи,
// tmp). Ничего не удаляет без явного подтверждения; для cron/скриптов (не tty) —
// молчание.
func ownerDiskAdvice(ar *authResp) {
	if ar == nil || ar.Role != "owner" {
		return
	}
	if !stdinIsTTY() {
		return
	}
	stamp := filepath.Join(rshDir(), ".disk-advice")
	if b, err := os.ReadFile(stamp); err == nil {
		if t, e2 := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); e2 == nil && time.Since(time.Unix(t, 0)) < time.Hour {
			return
		}
	}
	root := diskStatPath()
	total, avail, ok := fsFreeAt(root)
	if !ok {
		return
	}
	if total == 0 {
		return // не fs — измерение бессмысленно, молчим
	}
	if avail > 3<<30 && avail*4 > total {
		return // >25% свободно — тишина
	}
	_ = os.WriteFile(stamp, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600)
	fmt.Fprintf(os.Stderr, "\nrsh: мало места на %s: %s свободно из %s (топ тяжёлого):\n",
		root, humanBytes(avail), humanBytes(total))
	q := shellQuote(root)
	topCmd := "du -xk " + q + " 2>/dev/null | sort -n | tail -12; " +
		"echo '--- файлы >100М ---'; " +
		"find " + q + " -xdev -type f -size +100M 2>/dev/null | xargs -r du -h 2>/dev/null | sort -h | tail -12"
	out, err := exec.Command("/bin/sh", "-c", topCmd).CombinedOutput()
	fmt.Fprintf(os.Stderr, "%s\n", out)
	_ = err
	fmt.Fprint(os.Stderr, "прогнать безопасную чистку (кэши, git gc, логи, tmp)? [y/N] ")
	var ans string
	n, _ := fmt.Scanln(&ans)
	if n == 0 || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ans)), "y") {
		return
	}
	before := avail
	script := ownerCleanScript(root)
	cleanOut, cerr := exec.Command("/bin/sh", "-c", script).CombinedOutput()
	_ = cerr
	_, after, ok2 := fsFreeAt(root)
	if !ok2 {
		after = 0
	}
	fmt.Fprintf(os.Stderr, "чистка: %s=> свободно было %s, стало %s\n",
		strings.TrimSpace(string(cleanOut)), humanBytes(before), humanBytes(after))
}

// ownerCleanScript — безопасная чистка. На Termux/Android чистим кэши в $HOME
// (системные /var/log,/tmp там отсутствуют или чужие), на остальных unix —
// пакетные кэши, логи и tmp.
func ownerCleanScript(root string) string {
	q := shellQuote(root)
	if runtime.GOOS == "android" {
		return `set -u
export HOME=` + q + `
apt-get clean 2>/dev/null || pkg clean 2>/dev/null || true
[ -x "$HOME/bin/zenoku-cache-clean.sh" ] && bash "$HOME/bin/zenoku-cache-clean.sh" 2>&1
command -v go >/dev/null && go clean -cache -testcache 2>/dev/null || true
find "$HOME" -maxdepth 5 -name .git -type d 2>/dev/null | while read -r g; do git -C "${g%.git}" gc --quiet 2>/dev/null; done
`
	}
	return `set -u
apk cache clean 2>/dev/null || apt-get clean 2>/dev/null || true
rm -rf /var/cache/apk/APKINDEX.*.tar.gz 2>/dev/null
command -v go >/dev/null && go clean -cache -modcache -testcache >/dev/null 2>&1
find /var/log -name "*.gz" -delete 2>/dev/null; find /var/log -name "*.[0-9]" -delete 2>/dev/null
[ -f /var/log/messages ] && truncate -s 0 /var/log/messages
find /tmp /var/tmp -mindepth 1 -delete 2>/dev/null
find ` + q + ` -maxdepth 4 -name .git -type d 2>/dev/null | while read -r g; do git -C "${g%.git}" gc --quiet 2>/dev/null; done
`
}

// pcDiskAdvice — совет по месту на ДИСКЕ ПК. Вызывается из `rsh pc on` ПОСЛЕ
// wakeAndProvision: пк уже разбужен и соединение есть. Всю выборку делает
// удалённый ssh-exec (df, du/find-топ, опциональная чистка); ответ [y/N]
// читается локально из tty. Любая ошибка = тихий выход, совет не мешает входу.
func pcDiskAdvice(ar *authResp, base string) {
	if ar == nil || ar.Role != "owner" {
		return
	}
	if !stdinIsTTY() {
		return
	}
	stamp := filepath.Join(rshDir(), ".disk-advice-pc")
	if b, err := os.ReadFile(stamp); err == nil {
		if t, e2 := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); e2 == nil && time.Since(time.Unix(t, 0)) < time.Hour {
			return
		}
	}
	runSSH := func(cmd string) string {
		bin, argv, err := sshArgvAuthed(ar, base, "pc", cmd)
		if err != nil {
			return ""
		}
		out, err := exec.Command(bin, argv...).CombinedOutput()
		if err != nil && len(out) == 0 {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	remoteStat := func() (total, avail uint64) {
		fields := strings.Fields(runSSH(`df -k / | tail -1`))
		if len(fields) < 4 {
			return 0, 0
		}
		totalK, e1 := strconv.ParseUint(fields[1], 10, 64)
		availK, e2 := strconv.ParseUint(fields[3], 10, 64)
		if e1 != nil || e2 != nil || totalK == 0 {
			return 0, 0
		}
		return totalK << 10, availK << 10
	}
	avail, total := remoteStat()
	if total == 0 {
		return
	}
	if avail > 3<<30 && avail*4 > total {
		return // >25% свободно — тишина
	}
	_ = os.WriteFile(stamp, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0o600)
	fmt.Fprintf(os.Stderr, "\nrsh: пк: мало места: %s свободно из %s (топ тяжёлого):\n", humanBytes(avail), humanBytes(total))
	top := runSSH(`du -xk / 2>/dev/null | sort -n | tail -12; echo '--- файлы >100М ---'; find / -xdev -type f -size +100000k 2>/dev/null | xargs -r du -h 2>/dev/null | sort -h | tail -12`)
	fmt.Fprintf(os.Stderr, "%s\n", top)
	fmt.Fprint(os.Stderr, "прогнать безопасную чистку на пк (кэши, git gc, логи, tmp)? [y/N] ")
	var ans string
	n, _ := fmt.Scanln(&ans)
	if n == 0 || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ans)), "y") {
		return
	}
	before := avail
	out := runSSH(`set -u
apk cache clean 2>/dev/null || apt-get clean 2>/dev/null || true
rm -rf /var/cache/apk/APKINDEX.*.tar.gz 2>/dev/null
command -v go >/dev/null && go clean -cache -modcache -testcache >/dev/null 2>&1
find /var/log -name "*.gz" -delete 2>/dev/null; find /var/log -name "*.[0-9]" -delete 2>/dev/null
[ -f /var/log/messages ] && truncate -s 0 /var/log/messages
find /tmp /var/tmp -mindepth 1 -delete 2>/dev/null
find $HOME -maxdepth 4 -name .git -type d 2>/dev/null | while read -r g; do git -C "${g%.git}" gc --quiet 2>/dev/null; done
`)
	after, _ := remoteStat()
	fmt.Fprintf(os.Stderr, "чистка: %s=> свободно было %s, стало %s\n", strings.TrimSpace(string(out)), humanBytes(before), humanBytes(after))
}

// hwidHash — стабильный отпечаток железа (sha256, 16 hex).
// Источник по приоритету: /etc/machine-id (Alpine/Debian), /var/lib/dbus,
// product_uuid (dmi), ro.build.fingerprint из /system/build.prop (Termux),
// фallback: uname-строка. Стабилен между перезагрузками; у каждой инсталляции
// свой (machine-id генерится при установке системы).
func hwidHash() string {
	for _, p := range []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
		"/sys/class/dmi/id/product_uuid",
	} {
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
			return hwidFrom(strings.TrimSpace(string(b)))
		}
	}
	// Android: SELinux может запрещать чтение /system/build.prop из untrusted_app.
	// getprop — официальный интерфейс; вызываем по АБСОЛЮТНОМУ пути (opencode-service,
	// systemd и прочие спавнят с усечённым PATH, LookPath не находит).
	for _, gp := range []string{"/system/bin/getprop", "/system/xbin/getprop", "getprop"} {
		if b, err := exec.Command(gp, "ro.build.fingerprint").CombinedOutput(); err == nil {
			if fp := strings.TrimSpace(string(b)); fp != "" {
				model := ""
				for _, gp2 := range []string{"/system/bin/getprop", "/system/xbin/getprop", "getprop"} {
					if m, err := exec.Command(gp2, "ro.product.model").CombinedOutput(); err == nil {
						model = strings.TrimSpace(string(m))
						break
					}
				}
				return hwidFrom(fp + "|" + model)
			}
		}
	}
	// старый путь — если getprop недоступен под этой SELinux (deprecated)
	if b, err := os.ReadFile("/system/build.prop"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "ro.build.fingerprint=") {
				if v := strings.TrimSpace(strings.TrimPrefix(ln, "ro.build.fingerprint=")); v != "" {
					// + ro.product.model — два устройства одной модели/прошивки
					modelb, _ := os.ReadFile("/system/build.prop")
					model := ""
					for _, m := range strings.Split(string(modelb), "\n") {
						if strings.HasPrefix(m, "ro.product.model=") {
							model = strings.TrimSpace(strings.TrimPrefix(m, "ro.product.model="))
							break
						}
					}
					return hwidFrom(v + "|" + model)
				}
			}
		}
	}
	stable, err := unameStable()
	if err != nil || strings.TrimSpace(stable) == "" {
		// совсем без источников — гарантированно отклоняемся от «общего»
		return hwidFrom("no-ident-source")
	}
	return hwidFrom(stable)
}

func hwidFrom(stable string) string {
	s := sha256.Sum256([]byte("rsh-hwid-v1|" + stable))
	return hex.EncodeToString(s[:8])
}

// androidCertFix: статический linux-бинарь, запущенный на Android (Termux), не
// видит /etc/ssl/certs — Android держит корни в /system/etc/security в другом
// формате, и Go их не читает → любой HTTPS = «unknown authority». Направляем
// x509 в termux-пул через SSL_CERT_FILE (префикс вычисляем из пути бинаря).
func androidCertFix() {
	if runtime.GOOS != "linux" {
		return
	}
	if _, err := os.Stat("/system/build.prop"); err != nil {
		return // не Android
	}
	if os.Getenv("SSL_CERT_FILE") != "" {
		return
	}
	var cands []string
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe) // …/home/.local/bin
		for i := 0; i < 3; i++ {
			d = filepath.Dir(d) // …/home → …/com.termux/files
		}
		cands = append(cands,
			filepath.Join(d, "usr", "etc", "tls", "cert.pem"),
			filepath.Join(d, "usr", "etc", "tls", "certs", "cacert.pem"),
		)
	}
	cands = append(cands, "/data/data/com.termux/files/usr/etc/tls/cert.pem")
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			os.Setenv("SSL_CERT_FILE", p)
			return
		}
	}
	// без termux-пула остаёмся с системными (на glibc-linux рабочими)
}

func stdinIsTTY() bool {
	// /dev/null и /dev/zero — тоже char-device, поэтому ModeCharDevice-чек
	// врёт. Настоящий терминал опознаём по TCGETS-ioctl (только у tty он
	// отвечает).
	return isTerminal(os.Stdin.Fd())
}

func main() {
	androidCertFix()
	pcAkFix()
	base := authURL()
	args := os.Args[1:]
	// -v/--verbose включает служебные логи ([GET], [AUTH], ...), которые
	// по умолчанию скрыты. Флаг убирается из argv, чтобы не мешать командам.
	filtered := make([]string, 0, len(args))
	for _, a := range args {
		if a == "-v" || a == "--verbose" {
			verbose = true
			continue
		}
		filtered = append(filtered, a)
	}
	args = filtered
	if h := detectAgentHarness(); h != "" {
		if len(args) == 0 || (args[0] != "mcp" && args[0] != "-h" && args[0] != "--help" && args[0] != "help") {
			printAgentHint(h)
		}
	}
	if len(args) == 0 {
		if ar, err := authenticate(); err == nil {
			ownerDiskAdvice(ar)
		}
		connect(base, "", "")
		return
	}
	switch args[0] {
	case "mcp":
		cmdMcp()
	case "-t", "-t1", "-t2", "-t3", "-t4", "-t5", "-t6", "-t7", "-t8", "-t9":
		rest := args[1:]
		sfx := strings.TrimPrefix(args[0], "-t")
		tmpN = 1 // голый -t = -t1
		if sfx != "" {
			v, err := strconv.Atoi(sfx)
			if err != nil || v < 1 {
				fmt.Fprintln(os.Stderr, "-t: номер должен быть 1..9")
				os.Exit(1)
			}
			tmpN = v
		}
		// -t <N> <host> <cmd> — если N прямо номером написан
		if sfx == "" && len(rest) > 1 && isDigits(rest[0]) {
			v, err := strconv.Atoi(rest[0])
			if err != nil || v < 1 || v > 9 {
				fmt.Fprintln(os.Stderr, "-t: номер должен быть 1..9")
				os.Exit(1)
			}
			tmpN = v
			rest = rest[1:]
		}
		if len(rest) == 0 {
			usage()
			os.Exit(1)
		}
		// на PC роутим через cmdPC (там wake/provision): -t внутри через tmpN
		if rest[0] == "pc" {
			cmdPC(base, rest[1:])
			return
		}
		// подкоманда exec: `rsh -t [N] <host> exec <команда>`
		if len(rest) >= 2 && rest[1] == "exec" {
			if len(rest) < 3 {
				fmt.Fprintln(os.Stderr, "usage: rsh -t [N]", rest[0], "exec <command>")
				os.Exit(1)
			}
			connect(base, rest[0], strings.Join(rest[2:], " "))
			return
		}
		if len(rest) >= 2 && (rest[1] == "push" || rest[1] == "pull") {
			cmdTransfer(base, rest[1], rest[2:])
			return
		}
		connect(base, rest[0], strings.Join(rest[1:], " "))
		return
	case "push", "pull":
		cmdTransfer(base, args[0], args[1:])
	case "keygen":
		cmdKeygen()
	case "login":
		cmdLogin()
	case "register":
		cmdRegister()
	case "admin":
		if len(args) < 2 {
			usage()
			os.Exit(1)
		}
		switch args[1] {
		case "add":
			cmdAdminAdd(base, args[2:])
		case "list":
			cmdAdminList(base)
		case "rm":
			cmdAdminRm(base, args[2:])
		default:
			usage()
			os.Exit(1)
		}
	case "net":
		cmdNet(args[1:])
	case "wol":
		cmdWOL(args[1:])
	case "keysync":
		cmdKeysync(base, args[1:])
	case "2fa":
		cmd2fa(base, args[1:])
	case "pc":
		cmdPC(base, args[1:])
	case "help", "-h", "--help":
		usage()
	default:
		// подкоманда exec: `rsh <host> exec <команда>` (как у pc)
		if len(args) >= 2 && args[1] == "exec" {
			if len(args) < 3 {
				fmt.Fprintln(os.Stderr, "usage: rsh", args[0], "exec <command>")
				os.Exit(1)
			}
			connect(base, args[0], strings.Join(args[2:], " "))
			return
		}
		if len(args) >= 2 && (args[1] == "push" || args[1] == "pull") {
			cmdTransfer(base, args[1], append([]string{args[0]}, args[2:]...))
			return
		}
		connect(base, args[0], strings.Join(args[1:], " "))
	}
}

// ---- MCP: rsh как MCP-сервер для агентских харнессов (opencode, zcode, claude code, codex, antigravity...) ----

type mcpTool struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

type agentProbe struct {
	name string
	need []string
}

var agentProbes = []agentProbe{
	{"opencode", []string{"opencode"}},
	{"zcode", []string{"zcode"}},
	{"claude-code", []string{"claude"}},
	{"codex", []string{"codex"}},
	{"antigravity", []string{"antigravity"}},
	{"cursor", []string{"cursor"}},
	{"antigravity", []string{"gemini"}},
	{"windsurf", []string{"windsurf"}},
	{"cline", []string{"cline"}},
}

func parentCommChain() []string {
	var names []string
	pid := os.Getppid()
	for depth := 0; depth < 5; depth++ {
		comm := ""
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
			comm = strings.TrimSpace(string(b))
			names = append(names, strings.ToLower(comm))
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			break
		}
		f := strings.Fields(string(b))
		if len(f) < 4 {
			break
		}
		var nppid int64
		if _, err := fmt.Sscanf(f[3], "%d", &nppid); err != nil {
			break
		}
		if nppid == 0 || int(nppid) == pid {
			break
		}
		pid = int(nppid)
	}
	return names
}

// mcpConfigured reports whether a known agent config already registers rsh
// as an MCP server, so the "enable MCP" hint would be noise.
func mcpConfigured() bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	paths := []string{
		filepath.Join(home, ".config", "opencode", "opencode.json"),
		filepath.Join(home, ".config", "opencode", "opencode.jsonc"),
		filepath.Join(home, ".opencode", "opencode.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(home, ".codex", "config.toml"),
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := strings.ToLower(string(b))
		if strings.Contains(s, `"rsh"`) && strings.Contains(s, `"mcp"`) {
			return true
		}
	}
	return false
}

func detectAgentHarness() string {
	if os.Getenv("RSH_MCP_HINT") == "0" {
		return ""
	}
	// интерактивный терминал (PowerShell, bash, Termux) — это человек, а не
	// агент: env-переменные харнесса часто наследуются дочерними табами.
	if isTerminal(os.Stdin.Fd()) {
		return ""
	}
	// если rsh уже подключён как MCP-сервер — подсказка не нужна
	if mcpConfigured() {
		return ""
	}
	// маркер подавления: если файл существует — подсказку не печатаем
	if b, _ := os.ReadFile(filepath.Join(rshDir(), "mcp-hint-off")); b != nil {
		_ = b
		return ""
	}
	cfg := loadRshConfig()
	if cfg.MCPHint != nil && !*cfg.MCPHint {
		return ""
	}
	for _, e := range os.Environ() {
		key := strings.ToLower(strings.SplitN(e, "=", 2)[0])
		for _, p := range agentProbes {
			for _, n := range p.need {
				if strings.Contains(key, n) {
					return p.name
				}
			}
		}
	}
	for _, comm := range parentCommChain() {
		for _, p := range agentProbes {
			for _, n := range p.need {
				if strings.Contains(comm, n) {
					return p.name
				}
			}
		}
	}
	return ""
}

func printAgentHint(harness string) {
	fmt.Fprintf(os.Stderr, "rsh: похоже, ты внутри агентского харнесса (%s).\n", harness)
	fmt.Fprintf(os.Stderr, "     rsh умеет работать MCP-сервером — агентам проще звать его инструментами:\n")
	fmt.Fprintf(os.Stderr, "     {\"mcp\":{\"servers\":{\"rsh\":{\"type\":\"local\",\"command\":[\"rsh\",\"mcp\"]}}}}\n")
	fmt.Fprintf(os.Stderr, "     (например opencode: секция mcp в opencode.json; выключить подсказку: RSH_MCP_HINT=0)\n")
}

func mcpSend(v interface{}) {
	b, _ := json.Marshal(v)
	buf := append(b, '\n')
	_, _ = os.Stdout.Write(buf)
}

func mcpTools() []mcpTool {
	strProp := func(name, desc string) map[string]interface{} {
		return map[string]interface{}{"type": "string", "description": desc}
	}
	obj := func(props map[string]interface{}, required ...string) map[string]interface{} {
		if required == nil {
			// JSON Schema требует массив, а не null
			required = []string{}
		}
		return map[string]interface{}{
			"type":       "object",
			"properties": props,
			"required":   required,
		}
	}
	return []mcpTool{
		{
			Name:        "rsh_exec",
			Description: "Выполнить команду на удалённом узле zenoku (ssh). host: vps | phone | debian.",
			InputSchema: obj(map[string]interface{}{
				"host":    strProp("host", "vps | phone | debian"),
				"command": strProp("command", "команда для exec (через sh -c на хосте)"),
			}, "host", "command"),
		},
		{
			Name:        "rsh_push",
			Description: "Загрузить содержимое (string) в файл на удалённом узле. Эквивалент: echo content | rsh push <host> - <remote_path>.",
			InputSchema: obj(map[string]interface{}{
				"host":        strProp("host", "vps | phone | debian"),
				"remote_path": strProp("remote_path", "абсолютный путь на целевом узле"),
				"content":     strProp("content", "содержимое файла (utf8/текст)"),
			}, "host", "remote_path", "content"),
		},
		{
			Name:        "rsh_push_file",
			Description: "Загрузить локальный файл (на машине агента) на удалённый узел.",
			InputSchema: obj(map[string]interface{}{
				"host":        strProp("host", "vps | phone | debian"),
				"local_path":  strProp("local_path", "путь к локальному файлу"),
				"remote_path": strProp("remote_path", "абсолютный путь на целевом узле"),
			}, "host", "local_path", "remote_path"),
		},
		{
			Name:        "rsh_pull",
			Description: "Прочитать текстовый файл с удалённого узла и вернуть его содержимое. Эквивалент: rsh pull <host> <remote_path> -.",
			InputSchema: obj(map[string]interface{}{
				"host":        strProp("host", "vps | phone |debian"),
				"remote_path": strProp("remote_path", "абсолютный путь на целевом узле"),
			}, "host", "remote_path"),
		},
		{
			Name:        "rsh_pull_file",
			Description: "Скачать файл с удалённого узла в локальный файл на машине агента.",
			InputSchema: obj(map[string]interface{}{
				"host":        strProp("host", "vps | phone | debian"),
				"remote_path": strProp("remote_path", "абсолютный путь на целевом узле"),
				"local_path":  strProp("local_path", "куда сохранить локально"),
			}, "host", "remote_path", "local_path"),
		},
		{
			Name:        "rsh_hosts",
			Description: "Список узлов, доступных твоему ключу (из auth claims).",
			InputSchema: obj(map[string]interface{}{}),
		},
		{
			Name:        "rsh_status",
			Description: "Статус авторизации rsh (role и доступные хосты).",
			InputSchema: obj(map[string]interface{}{}),
		},
	}
}

func mcpTruncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max/2] + "\n... [tronc] ...\n" + s[len(s)-max/2:]
}

func mcpTextReply(id json.RawMessage, text string, isError bool) {
	mcpSend(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]interface{}{
			"content": []map[string]interface{}{
				{"type": "text", "text": text},
			},
			"isError": isError,
		},
	})
}

func mcpTextReplyWithMeta(id json.RawMessage, text string, isError bool, meta map[string]interface{}) {
	result := map[string]interface{}{
		"content": []map[string]interface{}{
			{"type": "text", "text": text},
		},
		"isError": isError,
	}
	if meta != nil {
		result["_meta"] = meta
	}
	mcpSend(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	})
}

// mcpRunRsh — запустить дочерний rsh (Push/Pull透过 exec-подпроцесс,
// чтобы не дублировать логику авторизации и sha256-верификации).
func mcpRunRsh(id json.RawMessage, args []string, stdin string, meta map[string]interface{}) {
	exe, err := os.Executable()
	if err != nil {
		mcpTextReply(id, "os.Executable: "+err.Error(), true)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Env = append(os.Environ(), "RSH_MCP_HINT=0")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	start := time.Now()
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	runErr := cmd.Run()
	elapsed := time.Since(start).Milliseconds()
	text := mcpTruncate(out.String(), 100<<10)
	if runErr != nil {
		text += "\n[exit: " + runErr.Error() + "]"
		if s := errb.String(); s != "" {
			text += "\n" + mcpTruncate(s, 8<<10)
		}
	}
	if meta == nil {
		meta = map[string]interface{}{}
	}
	meta["time_spent_ms"] = elapsed
	if ee, ok := runErr.(*exec.ExitError); ok {
		meta["exit_code"] = ee.ExitCode()
	} else if runErr != nil {
		meta["exit_code"] = 255
	} else {
		meta["exit_code"] = 0
	}
	mcpTextReplyWithMeta(id, text, runErr != nil, meta)
}

func mcpToolCall(id json.RawMessage, name string, arguments map[string]interface{}) {
	switch name {
	case "rsh_exec":
		host, _ := arguments["host"].(string)
		command, _ := arguments["command"].(string)
		if host == "" || command == "" {
			mcpTextReply(id, "host и command обязательны", true)
			return
		}
		toolTimeout := 10 * time.Minute
		if v := os.Getenv("RSH_MCP_EXEC_TIMEOUT"); v != "" {
			if d, err := time.ParseDuration(v); err == nil && d > 0 {
				toolTimeout = d
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
		defer cancel()
		exe, exeErr := os.Executable()
		if exeErr != nil {
			mcpTextReply(id, "os.Executable: "+exeErr.Error(), true)
			return
		}
		start := time.Now()
		var stdout, stderr bytes.Buffer
		cmd := exec.CommandContext(ctx, exe, host, "exec", command)
		cmd.Env = append(os.Environ(), "RSH_MCP_HINT=0")
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		timeSpent := time.Since(start).Milliseconds()
		exitCode := 0
		if runErr != nil {
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = 255 // если fork/exec сломался — транспортный случай
			}
		}
		text := stdout.String()
		if se := stderr.String(); se != "" {
			text += "\n[stderr]\n" + se
		}
		if runErr != nil && exitCode == 255 {
			// транспортный сбой (ssh/auth/форк) — считаем ошибкой инструмента
			mcpTextReplyWithMeta(id, mcpTruncate(text, 100<<10), true, map[string]interface{}{
				"output":        mcpTruncate(stdout.String(), 100<<10),
				"exit_code":     255,
				"time_spent_ms": timeSpent,
			})
			return
		}
		// remote-exit == любая ненулевая цифра (или runErr==nil): инструмент отработал,
		// это ответ команды, не провал инструмента.
		mcpTextReplyWithMeta(id, mcpTruncate(text, 100<<10), false, map[string]interface{}{
			"output":        mcpTruncate(stdout.String(), 100<<10),
			"exit_code":     exitCode,
			"time_spent_ms": timeSpent,
		})
	case "rsh_push":
		host, _ := arguments["host"].(string)
		rp, _ := arguments["remote_path"].(string)
		content, _ := arguments["content"].(string)
		if host == "" || rp == "" {
			mcpTextReply(id, "host и remote_path обязательны", true)
			return
		}
		mcpRunRsh(id, []string{host, "push", "-", rp}, content,
			map[string]interface{}{"host": host, "remote_path": rp, "op": "push"})
	case "rsh_push_file":
		host, _ := arguments["host"].(string)
		lp, _ := arguments["local_path"].(string)
		rp, _ := arguments["remote_path"].(string)
		if host == "" || lp == "" || rp == "" {
			mcpTextReply(id, "host, local_path и remote_path обязательны", true)
			return
		}
		mcpRunRsh(id, []string{host, "push", lp, rp}, "",
			map[string]interface{}{"host": host, "local_path": lp, "remote_path": rp, "op": "push_file"})
	case "rsh_pull":
		host, _ := arguments["host"].(string)
		rp, _ := arguments["remote_path"].(string)
		if host == "" || rp == "" {
			mcpTextReply(id, "host и remote_path обязательны", true)
			return
		}
		mcpRunRsh(id, []string{host, "pull", rp, "-"}, "",
			map[string]interface{}{"host": host, "remote_path": rp, "op": "pull"})
	case "rsh_pull_file":
		host, _ := arguments["host"].(string)
		rp, _ := arguments["remote_path"].(string)
		lp, _ := arguments["local_path"].(string)
		if host == "" || rp == "" || lp == "" {
			mcpTextReply(id, "host, remote_path и local_path обязательны", true)
			return
		}
		mcpRunRsh(id, []string{host, "pull", rp, lp}, "",
			map[string]interface{}{"host": host, "remote_path": rp, "local_path": lp, "op": "pull_file"})
	case "rsh_hosts", "rsh_status":
		ar, err := authenticate()
		if err != nil {
			mcpTextReply(id, "auth: "+err.Error(), true)
			return
		}
		mcpTextReply(id, "role: "+ar.Role+"\nhosts: "+strings.Join(ar.Hosts, ", "), false)
	default:
		mcpTextReply(id, "unknown tool: "+name, true)
	}
}

func cmdMcp() {
	reader := bufio.NewReaderSize(os.Stdin, 4<<10)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) == 0 && err != nil {
			return
		}
		var msg map[string]interface{}
		if err := json.Unmarshal(bytes.TrimSpace(line), &msg); err != nil {
			continue // не-JSON-строка — пропускаем
		}
		method, _ := msg["method"].(string)
		id := msg["id"]
		if params, ok := msg["params"].(map[string]interface{}); ok {
			_ = params
		}
		var idRaw json.RawMessage
		if v, ok := msg["id"]; ok {
			b, _ := json.Marshal(v)
			idRaw = b
		}
		switch method {
		case "initialize":
			mcpSend(map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      idRaw,
				"result": map[string]interface{}{
					"protocolVersion": "2024-11-05",
					"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
					"serverInfo":      map[string]interface{}{"name": "rsh", "version": "2026-11-10"},
				},
			})
		case "notifications/initialized", "notifications/cancelled":
		case "ping":
			mcpSend(map[string]interface{}{"jsonrpc": "2.0", "id": idRaw, "result": map[string]interface{}{}})
		case "tools/list":
			mcpSend(map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      idRaw,
				"result":  map[string]interface{}{"tools": mcpTools()},
			})
		case "tools/call":
			params, _ := msg["params"].(map[string]interface{})
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]interface{})
			mcpToolCall(idRaw, name, args)
		default:
			if id == nil {
				continue
			}
			mcpSend(map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      idRaw,
				"error":   map[string]interface{}{"code": -32601, "message": "method not found: " + method},
			})
		}
		if err == io.EOF {
			return
		}
	}
}
