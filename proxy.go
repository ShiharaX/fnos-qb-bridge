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
	if user == "" {
		user = "admin"
	}
	if pass == "" {
		pass = "admin"
	}
	return &authState{user: user, pass: pass, sids: map[string]time.Time{}}
}

func (a *authState) enabled() bool { return a != nil }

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
	sid   string
	sidMu sync.Mutex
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

	retry := &retryTransport{p: p, base: transport}
	p.ReverseProxy = &httputil.ReverseProxy{
		Transport:      retry,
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

func (p *FnosProxy) setSid(sid string) {
	p.sid = sid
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
		case r.Method == http.MethodGet && r.URL.Path == "/" && !p.auth.authorized(r):
			writeLoginPage(w)
			return
		case !p.auth.authorized(r) && r.URL.Path != "/api/v2/auth/login":
			if p.debug {
				_, err := r.Cookie("SID")
				fmt.Printf("deny %s %s cookie=%v ua=%q\n", r.Method, r.URL.Path, err == nil, r.Header.Get("User-Agent"))
			}
			// Match qBittorrent byte for byte so clients that inspect the body
			// behave the same way against the bridge as against qB directly.
			w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "Forbidden")
			return
		}
	}
	if err := p.ensureSid(); err != nil {
		p.debugf("ensure sid: %v\n", err)
	}
	p.ReverseProxy.ServeHTTP(w, r)
}

const loginPage = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>qBittorrent 登录</title>
<style>
body{margin:0;background:#1c1c1e;color:#eee;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center}
form{background:#26262a;padding:28px 26px;border-radius:10px;width:300px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
h1{font-size:16px;margin:0 0 18px;font-weight:600}
label{display:block;font-size:12px;color:#9a9aa0;margin:12px 0 4px}
input{width:100%;box-sizing:border-box;padding:9px 10px;border-radius:6px;border:1px solid #3a3a40;background:#1c1c1e;color:#eee;font-size:14px}
button{margin-top:20px;width:100%;padding:10px;border:0;border-radius:6px;background:#3b82f6;color:#fff;font-size:14px;cursor:pointer}
button:disabled{opacity:.6;cursor:default}
#msg{margin-top:12px;font-size:12px;color:#f87171;min-height:16px}
</style></head><body>
<form id="f"><h1>qBittorrent 登录</h1>
<label for="u">用户名</label><input id="u" name="username" autocomplete="username" autofocus>
<label for="p">密码</label><input id="p" name="password" type="password" autocomplete="current-password">
<button id="b" type="submit">登录</button><div id="msg"></div></form>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const b = document.getElementById('b'), msg = document.getElementById('msg');
  b.disabled = true; msg.textContent = '';
  try {
    const body = new URLSearchParams({username: document.getElementById('u').value, password: document.getElementById('p').value});
    const r = await fetch('/api/v2/auth/login', {method: 'POST', body, credentials: 'same-origin'});
    const t = (await r.text()).trim();
    if (t === 'Ok.') { location.replace('/'); return; }
    msg.textContent = '用户名或密码错误';
  } catch (err) { msg.textContent = '请求失败：' + err; }
  b.disabled = false;
});
</script></body></html>`

func writeLoginPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, loginPage)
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
	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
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
	p.sidMu.Lock()
	defer p.sidMu.Unlock()
	return p.reloadSidLocked()
}

func (p *FnosProxy) reloadSidLocked() error {
	// Prefer a session the download center already authenticated: it avoids a
	// login attempt (and the failed-login ban that comes with guessing).
	if uds, err := p.qb.GetUds(); err == nil {
		if sid := pickWorkingSession(uds, sessionsFromDownloadCenter()); sid != "" {
			p.setSid(sid)
			return nil
		}
	}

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
	p.debugf("modify %s status=%d ct=%q aes=%q\n", resp.Request.URL.Path, resp.StatusCode, contentType,
		strings.Join(resp.Header.Values("Accept-Encoding"), ","))

	// A 403 on an API call means the upstream session went away. The retrying
	// transport already refreshed and replayed the request, so only log it.
	if resp.StatusCode == http.StatusForbidden && !isHtml {
		p.debugf("upstream rejected %s with 403\n", resp.Request.URL.Path)
		return nil
	}

	// Check if response is HTML with login form
	if resp.Request.URL.Path == "/" && isHtml {
		return p.handleHtmlIndex(resp)
	}

	return nil
}

const sessionGuard = `<script>(function(){
function back(){if(location.pathname!=='/'){location.replace('/');return;}location.reload();}
var of=window.fetch;
if(of)window.fetch=function(input,init){var u=(typeof input==='string')?input:(input&&input.url)||'';
return of.apply(this,arguments).then(function(r){if(r.status===403&&u.indexOf('/api/')>=0)back();return r;});};
var os=XMLHttpRequest.prototype.send;
XMLHttpRequest.prototype.send=function(){var x=this;
x.addEventListener('load',function(){if(x.status===403&&(x.responseURL||'').indexOf('/api/')>=0)back();});
return os.apply(this,arguments);};
})();</script>`

func (p *FnosProxy) handleHtmlIndex(resp *http.Response) error {
	body, err := readBody(resp)
	if err != nil {
		return fmt.Errorf("read response body: %w", err)
	}
	if !hasLoginForm(body) {
		// Normal page: add the 403 guard so an expired session reloads itself
		// instead of leaving a stale UI on screen.
		out := strings.Replace(string(body), "</body>", sessionGuard+"</body>", 1)
		if out == string(body) {
			out = string(body) + sessionGuard
		}
		restoreBody(resp, []byte(out))
		p.debugf("session guard injected: %d -> %d bytes\n", len(body), len(out))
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

// retryTransport refreshes the upstream session when qBittorrent rejects it and
// replays the request once, so a rotated SID is invisible to the browser.
type retryTransport struct {
	p    *FnosProxy
	base http.RoundTripper
}

func (t *retryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		return resp, err
	}
	if !strings.HasPrefix(req.URL.Path, "/api/") || req.URL.Path == "/api/v2/auth/login" {
		return resp, err
	}

	if refreshErr := t.p.reloadSid(); refreshErr != nil {
		t.p.debugf("retry: refresh session failed: %v\n", refreshErr)
		return resp, nil
	}

	resp.Body.Close()
	retryReq := req.Clone(req.Context())
	retryReq.Header.Del("Cookie")
	retryReq.AddCookie(&http.Cookie{Name: "SID", Value: t.p.getSid()})
	t.p.debugf("retry %s with refreshed session\n", req.URL.Path)
	return t.base.RoundTrip(retryReq)
}
