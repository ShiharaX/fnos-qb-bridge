package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The download center keeps its own qBittorrent session cookie, which is a lot
// more stable than the password: the password only exists for the duration of a
// login request, while the session survives until qBittorrent restarts.
var sidRe = regexp.MustCompile(`SID=([A-Za-z0-9%+/_-]{16,64})`)

type Qbit struct {
	uds string
}

func NewQbit() *Qbit {
	return &Qbit{}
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

// Reset drops the cached socket path so that the next call rescans the process
// state, this is needed after the download center restarts qBittorrent.
func (q *Qbit) Reset() {
	q.uds = ""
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

// findDownloadCenterProcess locates the download center process, whose memory
// holds the qBittorrent session cookie.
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

// findQbittorrentProcess returns the command line of the qBittorrent process.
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
