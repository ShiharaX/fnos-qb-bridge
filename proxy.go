package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// authState holds the optional client-facing credentials.
// When pass is empty the proxy stays open (loopback-only deployments).
type authState struct {
	mu   sync.RWMutex
	user string
	pass string
	sids map[string]time.Time
}

const sessionTTL = 24 * time.Hour

func newAuth(user, pass string) *authState {
	return &authState{user: user, pass: pass, sids: map[string]time.Time{}}
}

func (a *authState) enabled() bool { return a != nil && a.pass != "" }

func (a *authState) newSid() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("sid-%d", time.Now().UnixNano())
	}
	sid := hex.EncodeToString(buf)
	a.mu.Lock()
	a.sids[sid] = time.Now().Add(sessionTTL)
	a.mu.Unlock()
	return sid
}

func (a *authState) validSid(sid string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sids[sid]
	if !ok || time.Now().After(exp) {
		delete(a.sids, sid)
		return false
	}
	// sliding expiry: an active client never has to log in again
	a.sids[sid] = time.Now().Add(sessionTTL)
	return true
}

func (a *authState) authorized(r *http.Request) bool {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, "Bearer ")), []byte(a.pass)) == 1 {
			return true
		}
	}
	if c, err := r.Cookie("SID"); err == nil && a.validSid(c.Value) {
		return true
	}
	return false
}

type FnosProxy struct {
	*httputil.ReverseProxy
	debug bool
	port  int
	qb    *Qbit
	auth  *authState

	mu  sync.RWMutex
	sid string
}

func NewFnosProxy(debug bool, port int, user, pass string) *FnosProxy {
	qb := NewQbit()
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if uds, err := qb.GetUds(); err == nil {
				return net.Dial("unix", uds)
			} else {
				return nil, fmt.Errorf("get unix socket path: %w", err)
			}
		},
	}
	p := &FnosProxy{
		debug: debug,
		port:  port,
		qb:    qb,
		auth:  newAuth(user, pass),
	}

	p.ReverseProxy = &httputil.ReverseProxy{
		Transport:      transport,
		Rewrite:        p.Rewrite,
		ModifyResponse: p.ModifyResponse,
		ErrorHandler:   p.ErrorHandler,
	}
	return p
}

// fetch makes an HTTP request to qBittorrent via unix socket
func (p *FnosProxy) fetch(method string, path string, body io.Reader, configure func(*http.Request)) (*http.Response, error) {
	client := &http.Client{Transport: p.Transport}
	req, err := http.NewRequest(method, "http://unix"+path, body)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	// Allow caller to configure the request
	if configure != nil {
		configure(req)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("do request: %w", err)
	}

	return resp, nil
}

func (p *FnosProxy) debugf(format string, args ...any) {
	if p.debug {
		fmt.Printf(format, args...)
	}
}

func (p *FnosProxy) getSid() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.sid
}

func (p *FnosProxy) updateSid(resp *http.Response) error {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "SID" {
			p.mu.Lock()
			p.sid = cookie.Value
			p.mu.Unlock()
			p.debugf("updated sid: %s\n", cookie.Value)
			return nil
		}
	}
	return fmt.Errorf("no SID cookie found")
}

// ensureSid logs in to the real qBittorrent when we do not have a session yet.
func (p *FnosProxy) ensureSid() error {
	if p.getSid() != "" {
		return nil
	}
	return p.reloadSid()
}

// ServeHTTP gates the proxy behind the optional client credentials.
func (p *FnosProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.auth.enabled() {
		switch {
		case r.URL.Path == "/api/v2/auth/login" && r.Method == http.MethodPost:
			p.handleLogin(w, r)
			return
		case r.URL.Path == "/api/v2/auth/logout":
			p.handleLogout(w, r)
			return
		case !p.auth.authorized(r) && requiresAuth(r):
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	if err := p.ensureSid(); err != nil {
		p.debugf("ensure sid: %v\n", err)
	}
	p.ReverseProxy.ServeHTTP(w, r)
}

// requiresAuth mirrors qBittorrent: the WebUI shell (login page, css/js/images)
// is served anonymously, every /api endpoint needs a session.
func requiresAuth(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	return strings.HasPrefix(r.URL.Path, "/api/")
}

// handleLogout drops the server-side session and expires the cookie, otherwise
// the WebUI "注销" would leave a valid SID in the browser.
func (p *FnosProxy) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("SID"); err == nil {
		p.auth.mu.Lock()
		delete(p.auth.sids, c.Value)
		p.auth.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "SID", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	w.WriteHeader(http.StatusOK)
}

func (p *FnosProxy) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		fmt.Fprint(w, "Fails.")
		return
	}
	userOK := subtle.ConstantTimeCompare([]byte(r.FormValue("username")), []byte(p.auth.user)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(r.FormValue("password")), []byte(p.auth.pass)) == 1
	if !userOK || !passOK {
		fmt.Fprint(w, "Fails.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "SID", Value: p.auth.newSid(), Path: "/", HttpOnly: true, MaxAge: int(sessionTTL.Seconds()), SameSite: http.SameSiteLaxMode})
	fmt.Fprint(w, "Ok.")
}

func (p *FnosProxy) reloadSid() error {
	data := url.Values{}
	data.Set("username", "admin")
	if password, err := p.qb.GetPassword(); err != nil {
		return fmt.Errorf("get password: %w", err)
	} else {
		data.Set("password", password)
	}

	resp, err := p.fetch("POST", "/api/v2/auth/login", strings.NewReader(data.Encode()), func(req *http.Request) {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	if err != nil {
		return fmt.Errorf("login request: %w", err)
	}
	defer resp.Body.Close()

	if err := p.updateSid(resp); err != nil {
		return fmt.Errorf("update SID from cookies: %w", err)
	}
	return nil
}

func (p *FnosProxy) handlAuth(r *httputil.ProxyRequest) {
	if strings.Contains(r.In.URL.Path, "/api/v2/auth/login") {
		// update the login request body with correct password
		io.Copy(io.Discard, r.In.Body)
		outPassword, _ := p.qb.GetPassword()
		body := fmt.Appendf(nil, "username=admin&password=%s", outPassword)
		r.Out.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
		r.Out.ContentLength = int64(len(body))
		r.Out.Body = io.NopCloser(bytes.NewBuffer(body))
	}
}

func (p *FnosProxy) ErrorHandler(w http.ResponseWriter, r *http.Request, err error) {
	fmt.Printf("http: proxy error: %v\n", err)
	w.WriteHeader(http.StatusBadGateway)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<h1>Proxy Error</h1><p>%v</p>", err)
}

func (p *FnosProxy) Rewrite(r *httputil.ProxyRequest) {
	p.debugf("request: %v\n", r.In.URL.Path)
	r.Out.URL.Scheme = "http"
	r.Out.URL.Host = "unix"
	r.Out.Host = "unix"
	r.Out.Header.Del("Referer")
	r.Out.Header.Del("Origin")
	if sid := p.getSid(); sid != "" {
		r.Out.Header.Del("Cookie")
		r.Out.AddCookie(&http.Cookie{
			Name:  "SID",
			Value: sid,
		})
	}
	p.handlAuth(r)
}

func (p *FnosProxy) ModifyResponse(resp *http.Response) error {
	// update SID from response cookies
	p.updateSid(resp)

	contentType := resp.Header.Get("Content-Type")
	isHtml := strings.Contains(contentType, "text/html")

	// for any non-HTML response with 403 status, reload SID
	if resp.StatusCode == http.StatusForbidden && !isHtml {
		return p.reloadSid()
	}

	// Check if response is HTML with login form
	if resp.Request.URL.Path == "/" && isHtml {
		return p.handleHtmlIndex(resp)
	}
	return nil
}

func (p *FnosProxy) handleHtmlIndex(resp *http.Response) error {
	body, err := readBody(resp)
	if err != nil {
		return fmt.Errorf("read response body: %w", err)
	}
	if !hasLoginForm(body) {
		restoreBody(resp, body)
		return nil
	}

	p.debugf("login page detected, refetching with new SID...\n")
	// update the sid
	if err := p.reloadSid(); err != nil {
		return fmt.Errorf("reload SID: %w", err)
	}

	// refetch the request with new sid
	newResp, err := p.fetch(resp.Request.Method, resp.Request.URL.Path, nil, func(req *http.Request) {
		req.AddCookie(&http.Cookie{
			Name:  "SID",
			Value: p.getSid(),
		})
	})
	if err != nil {
		return fmt.Errorf("refetch request: %w", err)
	}

	*resp = *newResp
	return nil
}

func readBody(resp *http.Response) ([]byte, error) {
	var reader io.ReadCloser
	var err error

	// Ensure original body is closed eventually
	defer resp.Body.Close()

	if resp.Header.Get("Content-Encoding") == "gzip" {
		reader, err = gzip.NewReader(resp.Body)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
	} else {
		reader = resp.Body
	}

	return io.ReadAll(reader)
}

func restoreBody(resp *http.Response, body []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.Header.Del("Content-Encoding")
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
}

func hasLoginForm(body []byte) bool {
	match, _ := regexp.MatchString(`<form[^>]+id=["']loginform["']`, string(body))
	return match
}
