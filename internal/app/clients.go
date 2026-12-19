package app

// Client placement from routers, mesh Wi-Fi systems and Wi-Fi controllers.
//
// IT Admins can save a "router / Wi-Fi controller" credential (kind "wifi")
// next to the SSH, WinRM and SNMP credentials; the password is sealed with the
// vault key and never returned. Every clientSweepInterval the server signs in
// to each saved device and reads the list of clients it serves:
//
//   - Netgear routers and Orbi mesh: the local SOAP API (GetAttachDevice2),
//     which reports each client's connection type, band, SSID and, on Orbi,
//     the MAC of the satellite it is attached to (ConnAPMAC).
//   - Linksys routers and Velop mesh: the local JNAP API (GetDevices3), where
//     every client connection names its parent node.
//   - TP-Link Omada: the Omada controller API, which reports the access point
//     (or switch port) each client uses.
//   - TP-Link EAP access points in standalone mode: the access point's own
//     web interface (status.client.user.json), listing its Wi-Fi clients.
//
// Each client found in inventory gets uplinkAssetId / uplinkPort plus
// uplinkKind, uplinkBand, uplinkSSID, uplinkSignal and uplinkSource, the same
// fields the SNMP switch sweep writes for wired ports. A link set by hand
// (uplinkSource "Manual") is never overwritten, and a switch port learned over
// SNMP wins over a router's generic "wired" report. Only read calls are made;
// nothing on the router is changed.

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	clientSweepInterval = 15 * time.Minute
	clientMaxResponse   = 8 << 20
	clientMaxClients    = 4096
)

// clientVendors lists the supported router / controller APIs and their labels.
var clientVendors = map[string]string{
	"netgear": "Netgear router or Orbi mesh",
	"linksys": "Linksys router or Velop mesh",
	"omada":   "TP-Link Omada controller",
	"eap":     "TP-Link EAP access point (standalone)",
}

// clientObservation is one client as reported by a router or controller.
type clientObservation struct {
	MAC, IP, Name string
	APMAC, APName string // the access point / satellite / switch serving it; empty = the router itself
	Wireless      bool
	Band, SSID    string
	Port, Signal  string
}

type clientFetcher func(ctx context.Context, h *http.Client, base, user, password string, config M) ([]clientObservation, error)

// clientFetchers maps a vendor to its reader; tests replace entries.
var clientFetchers = map[string]clientFetcher{"netgear": fetchNetgear, "linksys": fetchLinksys, "omada": fetchOmada, "eap": fetchEAP}

func validateClientCredential(input M) (M, M) {
	name := strings.TrimSpace(S(input, "name"))
	if name == "" || len(name) > 120 {
		fail(400, "Enter a credential name of up to 120 characters")
	}
	vendor := S(input, "vendor")
	if clientVendors[vendor] == "" {
		fail(400, "Choose Netgear / Orbi, Linksys / Velop, TP-Link Omada or a standalone TP-Link EAP")
	}
	base, host := clientBaseURL(S(input, "url"))
	allowHTTP := input["allowHTTP"] == true || S(input, "allowHTTP") == "true" || S(input, "allowHTTP") == "on"
	if strings.HasPrefix(base, "http://") && !allowHTTP {
		fail(400, "This address uses unencrypted HTTP. Use HTTPS, or tick \"Allow unencrypted HTTP\" to accept that the password crosses your network in clear text")
	}
	pin := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(S(input, "fingerprint")), ":", ""))
	if pin != "" {
		if len(pin) != 64 || strings.Trim(pin, "0123456789abcdef") != "" {
			fail(400, "Certificate fingerprint must be a SHA-256 fingerprint (64 hexadecimal characters)")
		}
	}
	user := strings.TrimSpace(S(input, "username"))
	if user == "" || len(user) > 200 || strings.ContainsAny(user, "\r\n\t") {
		fail(400, "Enter the admin user name (usually admin)")
	}
	site := strings.TrimSpace(S(input, "site"))
	if len(site) > 120 {
		fail(400, "Site name is too long")
	}
	config := M{"name": name, "kind": "wifi", "vendor": vendor, "url": base, "host": host, "username": user, "fingerprint": pin, "allowHTTP": allowHTTP, "site": site, "port": 0}
	secret := M{}
	if p := S(input, "password"); p != "" {
		if len(p) > 500 {
			fail(400, "Password is too long")
		}
		secret["password"] = p
	}
	return config, secret
}

// clientBaseURL accepts "https://10.0.0.1:8443" (an IP address, optional
// port, no path) and returns it normalized with the host IP.
func clientBaseURL(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw != "" && !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		fail(400, "Enter the device address as https://IP or https://IP:port, without a path")
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.Is4() {
		fail(400, "Use the device's IPv4 address, for example https://10.0.0.1")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			fail(400, "Port must be between 1 and 65535")
		}
	}
	return u.Scheme + "://" + u.Host, addr.String()
}

// --- sweep scheduling -------------------------------------------------------

func clientStateKey(org string) string { return "client_sweep:" + org }

func (a *App) clientState(org string) M {
	if r := a.get("SELECT value FROM meta WHERE key=?", clientStateKey(org)); r != nil {
		return decode(S(r, "value"))
	}
	return M{}
}

func (a *App) setClientState(org string, state M) {
	a.run("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", clientStateKey(org), J(state))
}

// clientOrgs returns the organizations with at least one router / controller credential.
func (a *App) clientOrgs() []string {
	orgs := []string{}
	for _, r := range a.q("SELECT org_id,config FROM remote_credentials ORDER BY created") {
		if S(decode(S(r, "config")), "kind") == "wifi" && !contains(orgs, S(r, "org_id")) {
			orgs = append(orgs, S(r, "org_id"))
		}
	}
	return orgs
}

func (a *App) clientRoute(req *http.Request, u M, b M) result {
	switch req.Method {
	case "GET":
		rows := []M{}
		for _, org := range a.clientOrgs() {
			state := a.clientState(org)
			state["orgId"] = org
			rows = append(rows, state)
		}
		return out(200, rows)
	case "POST":
		requirePage(u, "integrations", "edit")
		org := S(b, "orgId")
		if !contains(a.clientOrgs(), org) {
			fail(400, "Add a router or Wi-Fi controller credential for this organization first")
		}
		state := a.clientState(org)
		state["requestedAt"] = timestamp()
		a.setClientState(org, state)
		a.audit(u, "client_sweep_requested", org, "")
		return out(202, M{"status": "Queued", "message": "Reading connected devices starts within a minute."})
	}
	fail(404, "Route not found")
	return result{}
}

func (a *App) startClientSweeps() {
	a.backgroundWG.Add(1)
	go func() {
		defer a.backgroundWG.Done()
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-a.backgroundCtx.Done():
				return
			case <-ticker.C:
				a.runDueClientSweeps()
			}
		}
	}()
}

func (a *App) runDueClientSweeps() {
	a.mu.Lock()
	due := []string{}
	for _, org := range a.clientOrgs() {
		state := a.clientState(org)
		started, _ := time.Parse(time.RFC3339Nano, S(state, "startedAt"))
		requested, _ := time.Parse(time.RFC3339Nano, S(state, "requestedAt"))
		if requested.After(started) || time.Since(started) >= clientSweepInterval {
			due = append(due, org)
		}
	}
	a.mu.Unlock()
	for _, org := range due {
		if a.backgroundCtx.Err() != nil {
			return
		}
		a.runClientSweep(org)
	}
}

type clientSource struct {
	CredentialID, Name, Vendor, Host string
	Clients                          []clientObservation
	Err                              error
}

type clientJob struct {
	ID, Name, Vendor, Host, Base, User, Password string
	Config                                       M
}

func (a *App) runClientSweep(org string) {
	a.mu.Lock()
	state := a.clientState(org)
	state["startedAt"], state["status"] = timestamp(), "Running"
	a.setClientState(org, state)
	jobs, actor, setupErr := a.clientSweepSetup(org)
	a.mu.Unlock()
	a.broadcast()
	finish := func(summary M) {
		a.mu.Lock()
		state := a.clientState(org)
		state["status"], state["finishedAt"], state["summary"] = "Completed", timestamp(), summary
		if S(summary, "error") != "" {
			state["status"] = "Error"
		}
		a.setClientState(org, state)
		a.mu.Unlock()
		a.broadcast()
	}
	if setupErr != nil {
		finish(M{"error": setupErr.Error()})
		return
	}
	sources := []clientSource{}
	for _, j := range jobs {
		if a.backgroundCtx.Err() != nil {
			return
		}
		src := clientSource{CredentialID: j.ID, Name: j.Name, Vendor: j.Vendor, Host: j.Host}
		if err := a.remoteTargetAllowed(org, j.Host); err != nil {
			src.Err = err
		} else if h, err := clientHTTP(j.Config); err != nil {
			src.Err = err
		} else {
			ctx, cancel := context.WithTimeout(a.backgroundCtx, 90*time.Second)
			src.Clients, src.Err = clientFetchers[j.Vendor](ctx, h, j.Base, j.User, j.Password, j.Config)
			cancel()
		}
		sources = append(sources, src)
	}
	var summary M
	err := func() (err error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		defer func() {
			if p := recover(); p != nil {
				a.db.Exec("ROLLBACK")
				err = fmt.Errorf("Connected-device results could not be saved")
				if e, ok := p.(apiError); ok {
					err = fmt.Errorf("%s", e.Message)
				}
			}
		}()
		a.run("BEGIN IMMEDIATE")
		summary = a.applyClientResults(org, actor, sources)
		a.audit(nil, "client_sweep_completed", org, fmt.Sprintf("%v devices placed from %d routers / controllers", summary["placed"], len(sources)))
		a.run("COMMIT")
		return nil
	}()
	if err != nil {
		finish(M{"error": err.Error()})
		return
	}
	finish(summary)
}

func (a *App) clientSweepSetup(org string) (jobs []clientJob, actor M, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = errors.New("Saved router credential could not be opened")
		}
	}()
	for _, r := range a.q("SELECT * FROM remote_credentials WHERE org_id=? ORDER BY created", org) {
		config := decode(S(r, "config"))
		if S(config, "kind") != "wifi" {
			continue
		}
		if actor == nil {
			actor = a.get("SELECT * FROM users WHERE id=? AND role='admin' AND active=1", r["user_id"])
		}
		secret := obj(a.unseal(S(r, "sealed")))
		jobs = append(jobs, clientJob{ID: S(r, "id"), Name: S(config, "name"), Vendor: S(config, "vendor"), Host: S(config, "host"), Base: S(config, "url"), User: S(config, "username"), Password: S(secret, "password"), Config: config})
	}
	if len(jobs) == 0 {
		return nil, nil, errors.New("No router or Wi-Fi controller credential is saved for this organization")
	}
	if actor == nil {
		return nil, nil, errors.New("The admin who saved the router credential is no longer active. Save it again")
	}
	actor = clone(actor)
	actor["name"] = "Connected-device inventory"
	return jobs, actor, nil
}

// clientHTTP builds a client with the same trust rules as the Proxmox
// connector (system roots or an exact certificate pin, no proxies, no
// redirects) plus a cookie jar for router sessions.
func clientHTTP(config M) (*http.Client, error) {
	h, err := proxmoxHTTPClient(M{"fingerprint": S(config, "fingerprint")})
	if err != nil {
		return nil, err
	}
	jar, _ := cookiejar.New(nil)
	h.Jar = jar
	h.Timeout = 20 * time.Second
	return h, nil
}

// --- applying results ---------------------------------------------------------

func (a *App) applyClientResults(org string, actor M, sources []clientSource) M {
	observed := timestamp()
	records, data, before := map[string]M{}, map[string]M{}, map[string]string{}
	for _, r := range a.q("SELECT * FROM records WHERE type='assets' AND org_id=? AND deleted IS NULL", org) {
		id := S(r, "id")
		records[id], data[id] = r, decode(S(r, "data"))
		before[id] = J(data[id])
	}
	byMAC, byIP, byName := map[string]string{}, map[string]string{}, map[string]string{}
	for id, d := range data {
		if mac := normalMAC(S(d, "mac")); mac != "" {
			byMAC[mac] = id
		}
		if ip := S(d, "ip"); ip != "" {
			byIP[ip] = id
		}
		for _, n := range []string{S(d, "name"), S(d, "snmpSysName"), S(d, "observedHostname")} {
			if n = strings.ToLower(strings.TrimSpace(n)); n != "" && byName[n] == "" {
				byName[n] = id
			}
		}
	}
	// Access points and mesh satellites can report a radio MAC one or two
	// above their LAN MAC; accept a near match within the same vendor block.
	nearMAC := func(mac string) string {
		if id := byMAC[mac]; id != "" {
			return id
		}
		hw := []byte(mac)
		if len(hw) != 17 {
			return ""
		}
		last, err := strconv.ParseUint(mac[15:], 16, 8)
		if err != nil {
			return ""
		}
		for _, delta := range []int{1, -1, 2, -2, 3, -3} {
			n := int(last) + delta
			if n < 0 || n > 255 {
				continue
			}
			if id := byMAC[mac[:15]+fmt.Sprintf("%02x", n)]; id != "" {
				return id
			}
		}
		return ""
	}
	placed, unknown, wireless, wired := 0, 0, 0, 0
	results := []any{}
	for _, src := range sources {
		row := M{"credentialId": src.CredentialID, "name": src.Name, "vendor": src.Vendor}
		if src.Err != nil {
			row["error"] = clientError(src.Err)
			results = append(results, row)
			continue
		}
		router := byIP[src.Host]
		label := clientVendors[src.Vendor] + " client list"
		count := 0
		for _, c := range src.Clients {
			mac := normalMAC(c.MAC)
			client := byMAC[mac]
			if client == "" && c.IP != "" {
				client = byIP[c.IP]
			}
			if client == "" {
				unknown++
				continue
			}
			upstream := ""
			if ap := normalMAC(c.APMAC); ap != "" && ap != mac {
				upstream = nearMAC(ap)
			}
			if upstream == "" && c.APName != "" {
				upstream = byName[strings.ToLower(strings.TrimSpace(c.APName))]
			}
			if upstream == "" {
				upstream = router
			}
			if upstream == "" || upstream == client {
				continue
			}
			d := data[client]
			// A hand-set link always wins; a switch port beats a router's generic "wired".
			if S(d, "uplinkSource") == "Manual" || (!c.Wireless && S(d, "uplinkSource") == "Switch MAC table") {
				continue
			}
			port := c.Port
			if c.Wireless {
				port = strings.Join(nonEmpty("Wi-Fi", c.Band, c.SSID), " · ")
				wireless++
			} else {
				if port == "" {
					port = "Wired"
				}
				wired++
			}
			d["uplinkAssetId"], d["uplinkPort"], d["uplinkSource"], d["uplinkSeen"] = upstream, port, label, observed
			d["uplinkKind"] = map[bool]string{true: "wireless", false: "wired"}[c.Wireless]
			setOrDelete(d, "uplinkBand", c.Band)
			setOrDelete(d, "uplinkSSID", c.SSID)
			setOrDelete(d, "uplinkSignal", c.Signal)
			if name := strings.TrimSpace(c.Name); name != "" && normalMAC(name) == "" && d["autoDiscovered"] == true && (S(d, "name") == S(d, "ip") || S(d, "name") == "") {
				d["name"] = clip(name, 180)
			}
			if c.Wireless && (upstream != router || src.Vendor == "eap") {
				// Something serving Wi-Fi clients is an access point (or mesh satellite).
				classify(data[upstream], "Access point", "Serves Wi-Fi clients ("+clientVendors[src.Vendor]+")")
			}
			count++
			placed++
		}
		row["clients"], row["placed"] = len(src.Clients), count
		results = append(results, row)
	}
	updated := 0
	for id, d := range data {
		if J(d) == before[id] {
			continue
		}
		d["version"] = records[id]["version"]
		a.observedUpdate(actor, records[id], d)
		updated++
	}
	summary := M{"placed": placed, "wireless": wireless, "wired": wired, "notInInventory": unknown, "updated": updated, "sources": results}
	failed := 0
	for _, r := range results {
		if S(obj(r), "error") != "" {
			failed++
		}
	}
	if failed == len(results) && failed > 0 {
		summary["error"] = S(obj(results[0]), "error")
	}
	return summary
}

func nonEmpty(values ...string) []string {
	out := []string{}
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func setOrDelete(d M, key, value string) {
	if value = strings.TrimSpace(value); value == "" {
		delete(d, key)
	} else {
		d[key] = clip(value, 120)
	}
}

// clientError turns transport errors into advice without echoing response bodies.
func clientError(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "fingerprint mismatch"):
		return "The device's HTTPS certificate does not match the saved fingerprint"
	case strings.Contains(msg, "certificate"):
		return "The device's HTTPS certificate is not trusted. Enter its SHA-256 fingerprint"
	case strings.Contains(msg, "connection refused"), strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"), strings.Contains(msg, "no route"):
		return "The device did not answer at this address and port"
	}
	return clip(msg, 300)
}

// --- shared HTTP helpers ------------------------------------------------------

var errClientAuth = errors.New("Sign-in was rejected. Check the admin user name and password")

func clientDo(ctx context.Context, h *http.Client, method, target string, body []byte, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "InfraLedger inventory")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := h.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, clientMaxResponse))
	return resp.StatusCode, data, err
}

// --- Netgear / Orbi (SOAP) ------------------------------------------------------

const netgearSession = "A7D88AE69687E58D9A00"

func netgearEnvelope(service, method, inner string) []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8" ?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"><SOAP-ENV:Header><SessionID>` + netgearSession + `</SessionID></SOAP-ENV:Header><SOAP-ENV:Body><M1:` + method + ` xmlns:M1="urn:NETGEAR-ROUTER:service:` + service + `:1">` + inner + `</M1:` + method + `></SOAP-ENV:Body></SOAP-ENV:Envelope>`)
}

func netgearCall(ctx context.Context, h *http.Client, base, service, method, inner string) (string, []byte, error) {
	status, body, err := clientDo(ctx, h, "POST", base+"/soap/server_sa/", netgearEnvelope(service, method, inner), map[string]string{
		"SOAPAction":   "urn:NETGEAR-ROUTER:service:" + service + ":1#" + method,
		"Content-Type": `text/xml; charset="utf-8"`,
	})
	if err != nil {
		return "", nil, err
	}
	if status == 401 {
		return "401", body, nil
	}
	if status >= 400 && status != 500 {
		return "", body, fmt.Errorf("The router answered HTTP %d. Check the address and port (Netgear uses port 5000 or 443)", status)
	}
	code := ""
	if m := xmlValue(body, "ResponseCode"); m != "" {
		code = strings.TrimSpace(m)
	}
	return code, body, nil
}

func xmlValue(body []byte, tag string) string {
	s := string(body)
	start := strings.Index(s, "<"+tag+">")
	if start < 0 {
		return ""
	}
	s = s[start+len(tag)+2:]
	end := strings.Index(s, "</"+tag+">")
	if end < 0 {
		return ""
	}
	return html.UnescapeString(s[:end])
}

func fetchNetgear(ctx context.Context, h *http.Client, base, user, password string, _ M) ([]clientObservation, error) {
	esc := func(s string) string { return html.EscapeString(s) }
	code, _, err := netgearCall(ctx, h, base, "DeviceConfig", "SOAPLogin", "<Username>"+esc(user)+"</Username><Password>"+esc(password)+"</Password>")
	if err != nil {
		return nil, err
	}
	if code != "000" && code != "0" {
		// Older firmware signs in through ParentalControl:Authenticate.
		code, _, err = netgearCall(ctx, h, base, "ParentalControl", "Authenticate", "<NewUsername>"+esc(user)+"</NewUsername><NewPassword>"+esc(password)+"</NewPassword>")
		if err != nil {
			return nil, err
		}
		if code != "000" && code != "0" {
			return nil, errClientAuth
		}
	}
	code, body, err := netgearCall(ctx, h, base, "DeviceInfo", "GetAttachDevice2", "")
	if err != nil {
		return nil, err
	}
	if code == "000" || code == "0" {
		return parseNetgearDevices2(body)
	}
	code, body, err = netgearCall(ctx, h, base, "DeviceInfo", "GetAttachDevice", "")
	if err != nil {
		return nil, err
	}
	if code != "000" && code != "0" {
		return nil, fmt.Errorf("The router did not return its attached devices (code %s)", clip(code, 12))
	}
	return parseNetgearDevices(xmlValue(body, "NewAttachDevice")), nil
}

type netgearDevice struct {
	IP             string `xml:"IP"`
	Name           string `xml:"Name"`
	MAC            string `xml:"MAC"`
	ConnectionType string `xml:"ConnectionType"`
	SSID           string `xml:"SSID"`
	Signal         string `xml:"SignalStrength"`
	ConnAPMAC      string `xml:"ConnAPMAC"`
	Linkspeed      string `xml:"Linkspeed"`
}

func parseNetgearDevices2(body []byte) ([]clientObservation, error) {
	var env struct {
		Devices []netgearDevice `xml:"Body>GetAttachDevice2Response>NewAttachDevice>Device"`
	}
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, errors.New("The router's attached-device list could not be read")
	}
	out := []clientObservation{}
	for _, d := range env.Devices {
		if len(out) >= clientMaxClients {
			break
		}
		kind := strings.ToLower(strings.TrimSpace(d.ConnectionType))
		o := clientObservation{MAC: d.MAC, IP: strings.TrimSpace(d.IP), Name: strings.TrimSpace(d.Name), APMAC: d.ConnAPMAC, SSID: strings.TrimSpace(d.SSID)}
		if kind != "" && kind != "wired" {
			o.Wireless, o.Band = true, netgearBand(kind)
			if s := strings.TrimSpace(d.Signal); s != "" {
				o.Signal = s + "%"
			}
		} else {
			o.SSID = ""
		}
		out = append(out, o)
	}
	return out, nil
}

// parseNetgearDevices reads the older "N@1;IP;Name;MAC;Type;Rate;Signal;..@2;.." string.
func parseNetgearDevices(raw string) []clientObservation {
	out := []clientObservation{}
	entries := strings.Split(raw, "@")
	for _, e := range entries[1:] {
		f := strings.Split(e, ";")
		if len(f) < 5 || len(out) >= clientMaxClients {
			continue
		}
		o := clientObservation{IP: f[1], Name: f[2], MAC: f[3]}
		if kind := strings.ToLower(f[4]); kind != "wired" && kind != "" {
			o.Wireless, o.Band = true, netgearBand(kind)
			if len(f) > 6 && f[6] != "" {
				o.Signal = f[6] + "%"
			}
		}
		out = append(out, o)
	}
	return out
}

func netgearBand(kind string) string {
	switch {
	case strings.Contains(kind, "6g"):
		return "6 GHz"
	case strings.Contains(kind, "5g"):
		return "5 GHz"
	case strings.Contains(kind, "2.4"), strings.Contains(kind, "2g"):
		return "2.4 GHz"
	}
	return ""
}

// --- Linksys / Velop (JNAP) -----------------------------------------------------

func linksysCall(ctx context.Context, h *http.Client, base, user, password, action string, out any) (string, error) {
	status, body, err := clientDo(ctx, h, "POST", base+"/JNAP/", []byte("{}"), map[string]string{
		"Content-Type":         "application/json; charset=UTF-8",
		"X-JNAP-Action":        "http://linksys.com/jnap/" + action,
		"X-JNAP-Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password)),
	})
	if err != nil {
		return "", err
	}
	if status == 401 {
		return "", errClientAuth
	}
	if status >= 400 {
		return "", fmt.Errorf("The router answered HTTP %d. Check the address (Linksys uses http://IP or https://IP)", status)
	}
	var envelope struct {
		Result string          `json:"result"`
		Output json.RawMessage `json:"output"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", errors.New("The router did not answer as a Linksys JNAP device")
	}
	if envelope.Result == "_ErrorUnauthorized" {
		return envelope.Result, errClientAuth
	}
	if envelope.Result != "OK" {
		return envelope.Result, nil
	}
	return "OK", json.Unmarshal(envelope.Output, out)
}

type linksysDevice struct {
	DeviceID     string `json:"deviceID"`
	FriendlyName string `json:"friendlyName"`
	IsAuthority  bool   `json:"isAuthority"`
	NodeType     string `json:"nodeType"`
	Interfaces   []struct {
		MAC  string `json:"macAddress"`
		Type string `json:"interfaceType"`
		Band string `json:"band"`
	} `json:"knownInterfaces"`
	Connections []struct {
		MAC    string `json:"macAddress"`
		IP     string `json:"ipAddress"`
		Parent string `json:"parentDeviceID"`
	} `json:"connections"`
}

func fetchLinksys(ctx context.Context, h *http.Client, base, user, password string, _ M) ([]clientObservation, error) {
	var list struct {
		Devices []linksysDevice `json:"devices"`
	}
	result, err := linksysCall(ctx, h, base, user, password, "devicelist/GetDevices3", &list)
	if err == nil && result != "OK" {
		result, err = linksysCall(ctx, h, base, user, password, "devicelist/GetDevices", &list)
	}
	if err != nil {
		return nil, err
	}
	if result != "OK" {
		return nil, fmt.Errorf("The router did not return its device list (%s)", clip(result, 60))
	}
	// Live Wi-Fi details (band, SSID-free signal) when the firmware offers them.
	var conns struct {
		Connections []struct {
			MAC      string `json:"macAddress"`
			Wireless *struct {
				Band   string `json:"band"`
				Signal int    `json:"signalDecibels"`
				Guest  bool   `json:"isGuest"`
			} `json:"wireless"`
		} `json:"connections"`
	}
	wifi := map[string]struct {
		band, signal string
		guest        bool
	}{}
	if r, e := linksysCall(ctx, h, base, user, password, "networkconnections/GetNetworkConnections2", &conns); e == nil && r == "OK" {
		for _, c := range conns.Connections {
			if c.Wireless != nil {
				w := wifi[normalMAC(c.MAC)]
				w.band, w.guest = linksysBand(c.Wireless.Band), c.Wireless.Guest
				if c.Wireless.Signal != 0 {
					w.signal = strconv.Itoa(c.Wireless.Signal) + " dBm"
				}
				wifi[normalMAC(c.MAC)] = w
			}
		}
	}
	// Mesh nodes and the router: their MAC lets the parent ID be matched to inventory.
	nodeMAC, nodeName := map[string]string{}, map[string]string{}
	for _, d := range list.Devices {
		if d.NodeType == "" && !d.IsAuthority {
			continue
		}
		for _, i := range d.Interfaces {
			if mac := normalMAC(i.MAC); mac != "" {
				nodeMAC[d.DeviceID] = mac
				break
			}
		}
		nodeName[d.DeviceID] = d.FriendlyName
	}
	out := []clientObservation{}
	for _, d := range list.Devices {
		if d.NodeType != "" || d.IsAuthority {
			continue
		}
		for _, c := range d.Connections {
			if len(out) >= clientMaxClients {
				break
			}
			o := clientObservation{MAC: c.MAC, IP: c.IP, Name: d.FriendlyName, APMAC: nodeMAC[c.Parent], APName: nodeName[c.Parent]}
			for _, i := range d.Interfaces {
				if normalMAC(i.MAC) == normalMAC(c.MAC) && strings.EqualFold(i.Type, "Wireless") {
					o.Wireless, o.Band = true, linksysBand(i.Band)
				}
			}
			if w, ok := wifi[normalMAC(c.MAC)]; ok {
				o.Wireless = true
				if w.band != "" {
					o.Band = w.band
				}
				o.Signal = w.signal
				if w.guest {
					o.SSID = "Guest network"
				}
			}
			out = append(out, o)
		}
	}
	return out, nil
}

func linksysBand(b string) string {
	b = strings.ToLower(b)
	switch {
	case strings.HasPrefix(b, "6"):
		return "6 GHz"
	case strings.HasPrefix(b, "5"):
		return "5 GHz"
	case strings.HasPrefix(b, "2"):
		return "2.4 GHz"
	}
	return ""
}

// --- TP-Link Omada controller ---------------------------------------------------

type omadaEnvelope struct {
	ErrorCode int             `json:"errorCode"`
	Msg       string          `json:"msg"`
	Result    json.RawMessage `json:"result"`
}

func omadaCall(ctx context.Context, h *http.Client, method, target string, body any, token string, out any) error {
	var payload []byte
	headers := map[string]string{"Accept": "application/json"}
	if body != nil {
		payload, _ = json.Marshal(body)
		headers["Content-Type"] = "application/json"
	}
	if token != "" {
		headers["Csrf-Token"] = token
	}
	status, data, err := clientDo(ctx, h, method, target, payload, headers)
	if err != nil {
		return err
	}
	if status == 401 || status == 403 {
		return errClientAuth
	}
	var env omadaEnvelope
	if json.Unmarshal(data, &env) != nil {
		if bytes.Contains(bytes.ToLower(data), []byte("deco")) {
			return errors.New("This looks like a TP-Link Deco system. Deco has no local API; place its devices by hand or with SNMP on your switches")
		}
		return fmt.Errorf("The device did not answer as an Omada controller (HTTP %d). For standalone TP-Link access points, place devices by hand", status)
	}
	if env.ErrorCode != 0 {
		if env.ErrorCode == -30109 || env.ErrorCode == -30110 || strings.Contains(strings.ToLower(env.Msg), "password") {
			return errClientAuth
		}
		return fmt.Errorf("The Omada controller refused the request (%d)", env.ErrorCode)
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func fetchOmada(ctx context.Context, h *http.Client, base, user, password string, config M) ([]clientObservation, error) {
	var info struct {
		ID string `json:"omadacId"`
	}
	if err := omadaCall(ctx, h, "GET", base+"/api/info", nil, "", &info); err != nil {
		return nil, err
	}
	if info.ID == "" || strings.ContainsAny(info.ID, "/?#") {
		return nil, errors.New("The device did not report an Omada controller ID")
	}
	root := base + "/" + url.PathEscape(info.ID) + "/api/v2"
	var login struct {
		Token string `json:"token"`
	}
	if err := omadaCall(ctx, h, "POST", root+"/login", M{"username": user, "password": password}, "", &login); err != nil {
		return nil, err
	}
	var sites struct {
		Data []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := omadaCall(ctx, h, "GET", root+"/sites?currentPage=1&currentPageSize=100", nil, login.Token, &sites); err != nil {
		return nil, err
	}
	want := strings.ToLower(S(config, "site"))
	out := []clientObservation{}
	for _, site := range sites.Data {
		if want != "" && strings.ToLower(site.Name) != want {
			continue
		}
		var clients struct {
			Data []struct {
				MAC       string `json:"mac"`
				IP        string `json:"ip"`
				Name      string `json:"name"`
				HostName  string `json:"hostName"`
				Wireless  bool   `json:"wireless"`
				APMAC     string `json:"apMac"`
				APName    string `json:"apName"`
				SSID      string `json:"ssid"`
				RadioID   *int   `json:"radioId"`
				RSSI      int    `json:"rssi"`
				SwitchMAC string `json:"switchMac"`
				Switch    string `json:"switchName"`
				Port      *int   `json:"port"`
			} `json:"data"`
		}
		path := root + "/sites/" + url.PathEscape(site.ID) + "/clients?currentPage=1&currentPageSize=1000&filters.active=true"
		if err := omadaCall(ctx, h, "GET", path, nil, login.Token, &clients); err != nil {
			return nil, err
		}
		for _, c := range clients.Data {
			if len(out) >= clientMaxClients {
				break
			}
			name := c.Name
			if name == "" || normalMAC(name) != "" {
				name = c.HostName
			}
			o := clientObservation{MAC: c.MAC, IP: c.IP, Name: name}
			if c.Wireless {
				o.Wireless, o.APMAC, o.APName, o.SSID = true, c.APMAC, c.APName, c.SSID
				if c.RadioID != nil {
					o.Band = map[int]string{0: "2.4 GHz", 1: "5 GHz", 2: "5 GHz", 3: "6 GHz"}[*c.RadioID]
				}
				if c.RSSI != 0 {
					o.Signal = strconv.Itoa(c.RSSI) + " dBm"
				}
			} else if c.SwitchMAC != "" {
				o.APMAC, o.APName = c.SwitchMAC, c.Switch
				if c.Port != nil {
					o.Port = "Port " + strconv.Itoa(*c.Port)
				}
			}
			out = append(out, o)
		}
	}
	return out, nil
}

// --- TP-Link EAP access point (standalone web interface) ------------------------

func fetchEAP(ctx context.Context, h *http.Client, base, user, password string, _ M) ([]clientObservation, error) {
	referer := map[string]string{"Referer": base + "/"}
	// The first request sets the session cookie; the login form then posts the
	// MD5 of the password in upper case, exactly as the device's own page does.
	if _, _, err := clientDo(ctx, h, "GET", base+"/", nil, referer); err != nil {
		return nil, err
	}
	sum := md5.Sum([]byte(password))
	form := url.Values{"username": {user}, "password": {strings.ToUpper(hex.EncodeToString(sum[:]))}}
	if _, _, err := clientDo(ctx, h, "POST", base+"/", []byte(form.Encode()), map[string]string{"Referer": base + "/", "Content-Type": "application/x-www-form-urlencoded"}); err != nil {
		return nil, err
	}
	status, body, err := clientDo(ctx, h, "GET", base+"/data/status.client.user.json?operation=load&_="+strconv.FormatInt(time.Now().UnixMilli(), 10), nil, referer)
	if err != nil {
		return nil, err
	}
	if status == 404 {
		return nil, errors.New("This TP-Link device has no standalone client list. If it is managed by an Omada controller, add the controller instead")
	}
	var reply struct {
		Success bool             `json:"success"`
		Timeout bool             `json:"timeout"`
		Data    []map[string]any `json:"data"`
	}
	if json.Unmarshal(body, &reply) != nil {
		return nil, errors.New("The access point did not answer as a TP-Link EAP")
	}
	if reply.Timeout || !reply.Success {
		return nil, errClientAuth
	}
	pick := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			for mk, v := range m {
				if strings.EqualFold(mk, k) {
					switch t := v.(type) {
					case string:
						return strings.TrimSpace(t)
					case float64:
						return strconv.FormatFloat(t, 'f', -1, 64)
					}
				}
			}
		}
		return ""
	}
	out := []clientObservation{}
	for _, c := range reply.Data {
		if len(out) >= clientMaxClients {
			break
		}
		o := clientObservation{MAC: pick(c, "MAC", "mac"), IP: pick(c, "IP", "ip"), Name: pick(c, "hostname", "HostName", "name"), Wireless: true, SSID: pick(c, "SSID", "ssid")}
		switch pick(c, "Radio", "radio", "radioId") {
		case "0":
			o.Band = "2.4 GHz"
		case "1", "2":
			o.Band = "5 GHz"
		}
		if r := pick(c, "RSSI", "rssi", "signal"); r != "" && r != "0" {
			o.Signal = r + " dBm"
		}
		out = append(out, o)
	}
	return out, nil
}
