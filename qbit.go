package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// fnOS masks the real WebUI password in the qBittorrent process arguments, the
// real value only lives in the memory of the download center process.
const maskedPassword = "********"

// The download center keeps its own qBittorrent session cookie, which is a lot
// more stable than the password: the password only exists for the duration of a
// login request, while the session survives until qBittorrent restarts.
var sidRe = regexp.MustCompile(`SID=([A-Za-z0-9%+/_-]{16,64})`)

// passwordTTL bounds how long a scanned password is trusted before the process
// memory is scanned again.
const passwordTTL = 60 * time.Second

// The download center sends the plain-text password as the body of its login
// request, which makes it easy to spot in memory.
var webuiPasswordRe = regexp.MustCompile(`username=admin&password=([^\x00-\x20&]{1,64})`)

type Qbit struct {
	password     string
	lastGood     string
	passwords    []string
	uds          string
	refreshedAt  time.Time
	backoffUntil time.Time
}

func NewQbit() *Qbit {
	return &Qbit{}
}

func (q *Qbit) GetPassword() (string, error) {
	// The download center rotates the password when it restarts, so the cached
	// value is only trusted for a short while.
	if q.password != "" && time.Since(q.refreshedAt) < passwordTTL {
		return q.password, nil
	}
	if err := q.refresh(); err != nil {
		return "", fmt.Errorf("refresh qbittorrent parameters: %w", err)
	}
	return q.password, nil
}

func (q *Qbit) GetUds() (string, error) {
	// uds should not be changed once set
	if q.uds != "" {
		return q.uds, nil
	}
	if err := q.refresh(); err != nil {
		return "", fmt.Errorf("refresh qbittorrent parameters: %w", err)
	}
	return q.uds, nil
}

// Reset drops the cached parameters so that the next call rescans the process
// state, this is needed after the download center rotates its password.
func (q *Qbit) Reset() {
	q.password = ""
	q.passwords = nil
	q.uds = ""
	q.refreshedAt = time.Time{}
}

// refresh checks if the qbittorrent-nox process is running and updates password and uds path
func (q *Qbit) refresh() error {
	fmt.Printf("refreshing qbittorrent-nox parameters\n")
	cmdline, err := findQbittorrentProcess()
	if err != nil {
		return fmt.Errorf("find process: %w", err)
	}

	uds, err := getCmdParams(cmdline, "webui-sock-path")
	if err != nil {
		return fmt.Errorf("get webui-sock-path: %w", err)
	}
	q.uds = uds

	candidates := passwordCandidates(cmdline)
	// QBT_PASSWORD lets the operator bypass the memory scan when the download
	// center has not materialised a password yet (for example right after it was
	// restarted, before anyone opened the download centre UI).
	if env := os.Getenv("QBT_PASSWORD"); env != "" {
		candidates = append([]string{env}, candidates...)
	}
	if len(candidates) == 0 {
		return fmt.Errorf("no webui password found: the process arguments are masked and the download center memory scan returned nothing")
	}

	q.passwords = candidates
	if len(candidates) == 1 {
		q.password = candidates[0]
		q.refreshedAt = time.Now()
		return nil
	}

	// The download center keeps every password it ever generated in memory and
	// the one that was written last is not at a predictable address, so there is
	// no way to pick it without asking the server. Probe the password that
	// worked last time first, then the rest; stop early to avoid tripping
	// qBittorrent's failed-login ban.
	ordered := make([]string, 0, len(candidates))
	if q.lastGood != "" {
		ordered = append(ordered, q.lastGood)
	}
	for _, c := range candidates {
		if c != q.lastGood {
			ordered = append(ordered, c)
		}
	}

	if time.Now().Before(q.backoffUntil) && q.lastGood != "" {
		q.password = q.lastGood
		q.refreshedAt = time.Now()
		return nil
	}

	got := pickWorkingPassword(uds, ordered)
	if got == "" {
		q.backoffUntil = time.Now().Add(30 * time.Second)
		return fmt.Errorf("no candidate password was accepted by qBittorrent")
	}
	q.password = got
	q.lastGood = got
	q.refreshedAt = time.Now()
	return nil
}

// sessionsFromDownloadCenter returns the qBittorrent session cookies that the
// download center is already using. Reusing them is more reliable than guessing
// the password: the password only exists while a login request is in flight,
// while dlcenter keeps its own session around for as long as it is valid.
func sessionsFromDownloadCenter() []string {
	pid, err := findDownloadCenterProcess()
	if err != nil {
		return nil
	}

	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil
	}
	defer f.Close()

	seen := make(map[string]bool)
	var out []string
	buf := make([]byte, 1<<20)

	for _, line := range strings.Split(string(maps), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.Contains(fields[1], "r") {
			continue
		}
		parts := strings.SplitN(fields[0], "-", 2)
		if len(parts) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(parts[0], 16, 64)
		end, err2 := strconv.ParseUint(parts[1], 16, 64)
		if err1 != nil || err2 != nil || end <= start || end-start > 64<<20 {
			continue
		}
		remaining := end - start
		offset := start
		for remaining > 0 {
			size := uint64(len(buf))
			if remaining < size {
				size = remaining
			}
			n, err := f.ReadAt(buf[:size], int64(offset))
			if n <= 0 || err != nil {
				break
			}
			for _, m := range sidRe.FindAllSubmatch(buf[:n], -1) {
				value := string(m[1])
				if !seen[value] {
					seen[value] = true
					out = append(out, value)
				}
			}
			offset += uint64(n)
			remaining -= uint64(n)
		}
	}
	return out
}

func pickWorkingSession(uds string, candidates []string) string {
	for _, sid := range candidates {
		if checkSession(uds, sid) {
			return sid
		}
	}
	return ""
}

func checkSession(uds string, sid string) bool {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", uds)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://unix/api/v2/app/version", nil)
	if err != nil {
		return false
	}
	req.Host = "localhost"
	req.AddCookie(&http.Cookie{Name: "SID", Value: sid})

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// passwordCandidates collects every plausible password, preferring the command
// line when fnOS did not mask it.
func passwordCandidates(cmdline string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(pw string) {
		if pw == "" || strings.Trim(pw, "*") == "" || seen[pw] {
			return
		}
		seen[pw] = true
		out = append(out, pw)
	}

	if pw, err := getCmdParams(cmdline, "webui-password"); err == nil {
		add(pw)
	}
	for _, pw := range passwordsFromDownloadCenter() {
		add(pw)
	}
	return out
}

// passwordsFromDownloadCenter scans the download center process memory for the
// plain-text WebUI password. It requires root (or CAP_SYS_PTRACE in a container
// sharing the host PID namespace).
func passwordsFromDownloadCenter() []string {
	pid, err := findDownloadCenterProcess()
	if err != nil {
		return nil
	}

	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil
	}
	defer f.Close()

	seen := make(map[string]bool)
	var out []string
	buf := make([]byte, 1<<20)

	for _, line := range strings.Split(string(maps), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "r") {
			continue
		}
		bounds := strings.SplitN(fields[0], "-", 2)
		if len(bounds) != 2 {
			continue
		}
		start, err1 := strconv.ParseInt(bounds[0], 16, 64)
		end, err2 := strconv.ParseInt(bounds[1], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			continue
		}
		for pos := start; pos < end; {
			n, err := f.Read(buf)
			if n > 0 {
				for _, m := range webuiPasswordRe.FindAllSubmatch(buf[:n], -1) {
					pw := string(m[1])
					if seen[pw] {
						continue
					}
					seen[pw] = true
					out = append(out, pw)
				}
				pos += int64(n)
			}
			if err != nil {
				break
			}
		}
	}
	return out
}

func findDownloadCenterProcess() (int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		content, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			continue
		}
		cmdline := strings.ReplaceAll(string(content), "\x00", " ")
		if strings.Contains(cmdline, "dlcenter") {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("download center process not found")
}

// pickWorkingPassword returns the first candidate accepted by qBittorrent.
func pickWorkingPassword(uds string, candidates []string) string {
	for _, pw := range candidates {
		if err := loginOnce(uds, pw); err == nil {
			return pw
		}
	}
	return ""
}

func loginOnce(uds string, password string) error {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", uds)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	body := "username=admin&password=" + url.QueryEscape(password)
	req, err := http.NewRequest(http.MethodPost, "http://unix/api/v2/auth/login", strings.NewReader(body))
	if err != nil {
		return err
	}
	// qBittorrent only accepts the bare "localhost" host when served over a
	// unix socket.
	req.Host = "localhost"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("login status %d", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if strings.TrimSpace(string(raw)) != "Ok." {
		return fmt.Errorf("login rejected")
	}
	return nil
}

func findQbittorrentProcess() (string, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return "", err
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		content, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			continue
		}
		// cmdline arguments are separated by null bytes
		cmdline := strings.ReplaceAll(string(content), "\x00", " ")
		if strings.Contains(cmdline, "trim-qbittorrent-nox") {
			return cmdline, nil
		}
	}
	return "", fmt.Errorf("qbittorrent-nox process not found")
}

func getCmdParams(cmd string, parameter string) (string, error) {
	// parse output(likes --webui-password=xxx) to get
	re := regexp.MustCompile(fmt.Sprintf(`--%s=(\S+)`, parameter))
	matches := re.FindStringSubmatch(cmd)
	if len(matches) > 1 {
		return matches[1], nil
	}

	return "", fmt.Errorf("no qbittorrent-nox process found")
}
