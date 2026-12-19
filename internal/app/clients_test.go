package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNetgearClientList(t *testing.T) {
	loggedIn := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		action := r.Header.Get("SOAPAction")
		switch {
		case r.URL.Path != "/soap/server_sa/":
			http.NotFound(w, r)
		case strings.HasSuffix(action, "DeviceConfig:1#SOAPLogin"):
			if !strings.Contains(string(body), "<Username>admin</Username>") || !strings.Contains(string(body), "<Password>p&amp;ss&lt;1</Password>") {
				t.Errorf("login body not escaped: %s", body)
			}
			http.SetCookie(w, &http.Cookie{Name: "jwt", Value: "session"})
			loggedIn = true
			w.Write([]byte(`<soap-env:Envelope><soap-env:Body><m:SOAPLoginResponse/><ResponseCode>000</ResponseCode></soap-env:Body></soap-env:Envelope>`))
		case strings.HasSuffix(action, "DeviceInfo:1#GetAttachDevice2"):
			if c, err := r.Cookie("jwt"); !loggedIn || err != nil || c.Value != "session" {
				w.Write([]byte(`<x><ResponseCode>401</ResponseCode></x>`))
				return
			}
			w.Write([]byte(`<?xml version="1.0"?><soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/"><soap-env:Body><m:GetAttachDevice2Response xmlns:m="urn:NETGEAR-ROUTER:service:DeviceInfo:1"><NewAttachDevice>
<Device><IP>10.20.30.50</IP><Name>Office-Phone</Name><MAC>AA:BB:CC:00:00:50</MAC><ConnectionType>5GHz</ConnectionType><SSID>HomeNet</SSID><SignalStrength>71</SignalStrength><ConnAPMAC>AA:BB:CC:00:00:04</ConnAPMAC></Device>
<Device><IP>10.20.30.60</IP><Name>Printer</Name><MAC>AA:BB:CC:00:00:60</MAC><ConnectionType>wired</ConnectionType><SSID></SSID><ConnAPMAC></ConnAPMAC></Device>
</NewAttachDevice></m:GetAttachDevice2Response><ResponseCode>000</ResponseCode></soap-env:Body></soap-env:Envelope>`))
		default:
			t.Errorf("unexpected action %q", action)
		}
	}))
	defer srv.Close()
	h, _ := clientHTTP(M{})
	got, err := fetchNetgear(context.Background(), h, srv.URL, "admin", "p&ss<1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatal(got)
	}
	if p := got[0]; !p.Wireless || p.Band != "5 GHz" || p.SSID != "HomeNet" || p.APMAC != "AA:BB:CC:00:00:04" || p.Signal != "71%" || p.Name != "Office-Phone" {
		t.Fatalf("%+v", p)
	}
	if p := got[1]; p.Wireless || p.SSID != "" || p.IP != "10.20.30.60" {
		t.Fatalf("%+v", p)
	}
	legacy := parseNetgearDevices("2@1;10.0.0.5;tv;AA:BB:CC:00:00:05;2.4GHz;72;60;Allow@2;10.0.0.6;nas;AA:BB:CC:00:00:06;wired;1000;;Allow")
	if len(legacy) != 2 || !legacy[0].Wireless || legacy[0].Band != "2.4 GHz" || legacy[1].Wireless {
		t.Fatalf("%+v", legacy)
	}
}

func TestNetgearRejectedLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<x><ResponseCode>401</ResponseCode></x>`))
	}))
	defer srv.Close()
	h, _ := clientHTTP(M{})
	if _, err := fetchNetgear(context.Background(), h, srv.URL, "admin", "wrong", nil); err != errClientAuth {
		t.Fatal(err)
	}
}

func TestLinksysClientList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret"))
		if r.URL.Path != "/JNAP/" || r.Header.Get("X-JNAP-Authorization") != want {
			w.Write([]byte(`{"result":"_ErrorUnauthorized"}`))
			return
		}
		switch r.Header.Get("X-JNAP-Action") {
		case "http://linksys.com/jnap/devicelist/GetDevices3":
			w.Write([]byte(`{"result":"OK","output":{"devices":[
{"deviceID":"node-main","friendlyName":"Velop main","isAuthority":true,"nodeType":"Master","knownInterfaces":[{"macAddress":"AA:BB:CC:00:00:01","interfaceType":"Wired"}],"connections":[{"macAddress":"AA:BB:CC:00:00:01","ipAddress":"10.20.30.1"}]},
{"deviceID":"node-up","friendlyName":"Upstairs","nodeType":"Slave","knownInterfaces":[{"macAddress":"AA:BB:CC:00:00:04","interfaceType":"Wireless"}],"connections":[{"macAddress":"AA:BB:CC:00:00:04","ipAddress":"10.20.30.4","parentDeviceID":"node-main"}]},
{"deviceID":"c1","friendlyName":"Tablet","knownInterfaces":[{"macAddress":"AA:BB:CC:00:00:50","interfaceType":"Wireless","band":"5GHz"}],"connections":[{"macAddress":"AA:BB:CC:00:00:50","ipAddress":"10.20.30.50","parentDeviceID":"node-up"}]},
{"deviceID":"c2","friendlyName":"Desktop","knownInterfaces":[{"macAddress":"AA:BB:CC:00:00:60","interfaceType":"Wired"}],"connections":[{"macAddress":"AA:BB:CC:00:00:60","ipAddress":"10.20.30.60","parentDeviceID":"node-main"}]}]}}`))
		case "http://linksys.com/jnap/networkconnections/GetNetworkConnections2":
			w.Write([]byte(`{"result":"OK","output":{"connections":[{"macAddress":"AA:BB:CC:00:00:50","wireless":{"band":"5GHz","signalDecibels":-58,"isGuest":false}}]}}`))
		default:
			w.Write([]byte(`{"result":"_ErrorUnknownAction"}`))
		}
	}))
	defer srv.Close()
	h, _ := clientHTTP(M{})
	got, err := fetchLinksys(context.Background(), h, srv.URL, "admin", "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("mesh nodes must not be reported as clients: %+v", got)
	}
	if p := got[0]; !p.Wireless || p.Band != "5 GHz" || p.APMAC != "aa:bb:cc:00:00:04" || p.Signal != "-58 dBm" {
		t.Fatalf("%+v", p)
	}
	if p := got[1]; p.Wireless || p.APMAC != "aa:bb:cc:00:00:01" {
		t.Fatalf("%+v", p)
	}
	if _, err := fetchLinksys(context.Background(), h, srv.URL, "admin", "wrong", nil); err != errClientAuth {
		t.Fatal(err)
	}
}

func TestOmadaClientList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := func(v any) { json.NewEncoder(w).Encode(M{"errorCode": 0, "msg": "ok", "result": v}) }
		switch {
		case r.URL.Path == "/api/info":
			reply(M{"omadacId": "cid1"})
		case r.URL.Path == "/cid1/api/v2/login":
			var in M
			json.NewDecoder(r.Body).Decode(&in)
			if S(in, "password") != "secret" {
				json.NewEncoder(w).Encode(M{"errorCode": -30109, "msg": "Invalid username or password."})
				return
			}
			reply(M{"token": "tok"})
		case r.Header.Get("Csrf-Token") != "tok":
			w.WriteHeader(401)
		case r.URL.Path == "/cid1/api/v2/sites":
			reply(M{"data": []M{{"id": "s1", "name": "Default"}, {"id": "s2", "name": "Lab"}}})
		case r.URL.Path == "/cid1/api/v2/sites/s1/clients":
			reply(M{"data": []M{
				{"mac": "AA-BB-CC-00-00-50", "ip": "10.20.30.50", "name": "AA-BB-CC-00-00-50", "hostName": "phone", "wireless": true, "apMac": "AA-BB-CC-00-00-04", "apName": "EAP-Hall", "ssid": "Office", "radioId": 1, "rssi": -61},
				{"mac": "AA-BB-CC-00-00-60", "ip": "10.20.30.60", "name": "pc", "wireless": false, "switchMac": "AA-BB-CC-00-00-02", "switchName": "SW1", "port": 7},
			}})
		case r.URL.Path == "/cid1/api/v2/sites/s2/clients":
			t.Error("site filter ignored")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	h, _ := clientHTTP(M{})
	got, err := fetchOmada(context.Background(), h, srv.URL, "admin", "secret", M{"site": "default"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatal(got)
	}
	if p := got[0]; !p.Wireless || p.Name != "phone" || p.Band != "5 GHz" || p.SSID != "Office" || p.APMAC != "AA-BB-CC-00-00-04" || p.Signal != "-61 dBm" {
		t.Fatalf("%+v", p)
	}
	if p := got[1]; p.Wireless || p.APMAC != "AA-BB-CC-00-00-02" || p.Port != "Port 7" {
		t.Fatalf("%+v", p)
	}
	if _, err := fetchOmada(context.Background(), h, srv.URL, "admin", "wrong", nil); err != errClientAuth {
		t.Fatal(err)
	}
}

func TestClientCredentialValidation(t *testing.T) {
	_, c, org := snmpTestApp(t)
	base := M{"orgId": org["id"], "name": "Router", "kind": "wifi", "vendor": "netgear", "username": "admin", "password": "router-pass"}
	with := func(extra M) M {
		m := clone(base)
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	if code, m, _ := c.call("POST", "/api/remote-inventory/credentials", with(M{"url": "http://10.20.30.1:5000"})); code != 400 || !strings.Contains(S(m, "error"), "unencrypted") {
		t.Fatal("plain HTTP must need explicit consent", code, m)
	}
	if code, m, _ := c.call("POST", "/api/remote-inventory/credentials", with(M{"url": "https://192.168.77.1"})); code != 400 {
		t.Fatal("address outside the organization's networks must be rejected", code, m)
	}
	if code, m, _ := c.call("POST", "/api/remote-inventory/credentials", with(M{"url": "https://10.20.30.1/admin"})); code != 400 {
		t.Fatal("paths must be rejected", code, m)
	}
	if code, m, _ := c.call("POST", "/api/remote-inventory/credentials", with(M{"url": "10.20.30.1:8443", "name": "Bare"})); code != 200 || S(m, "url") != "https://10.20.30.1:8443" {
		t.Fatal("a bare address must default to HTTPS", code, m)
	}
	code, cred, _ := c.call("POST", "/api/remote-inventory/credentials", with(M{"url": "http://10.20.30.1:5000", "allowHTTP": true}))
	if code != 200 || cred["hasSecret"] != true || S(cred, "password") != "" || S(cred, "host") != "10.20.30.1" {
		t.Fatal(code, cred)
	}
	_, asset, _ := c.call("POST", "/api/records", M{"type": "assets", "name": "pc", "orgId": org["id"], "ip": "10.20.30.9"})
	if code, m, _ := c.call("POST", "/api/remote-inventory/scan", M{"credentialId": cred["id"], "assetIds": []string{S(asset, "id")}}); code != 400 {
		t.Fatal("router credentials must not be usable for remote scans", code, m)
	}
}

func TestClientSweepPlacesDevicesAndRespectsPrecedence(t *testing.T) {
	a, c, org := snmpTestApp(t)
	add := func(name, ip, mac, category string) M {
		_, r, _ := c.call("POST", "/api/records", M{"type": "assets", "name": name, "orgId": org["id"], "ip": ip, "mac": mac, "category": category, "autoDiscovered": true})
		return r
	}
	router := add("10.20.30.1", "10.20.30.1", "aa:bb:cc:00:00:01", "Router")
	satellite := add("10.20.30.4", "10.20.30.4", "aa:bb:cc:00:00:03", "Network endpoint") // radio MAC is :04
	phone := add("10.20.30.50", "10.20.30.50", "aa:bb:cc:00:00:50", "Phone / tablet")
	printer := add("10.20.30.60", "10.20.30.60", "aa:bb:cc:00:00:60", "Printer")
	laptop := add("10.20.30.70", "10.20.30.70", "aa:bb:cc:00:00:70", "Laptop")
	nas := add("10.20.30.80", "10.20.30.80", "aa:bb:cc:00:00:80", "Storage")

	// The laptop is linked by hand; the NAS already sits on a switch port.
	_, l, _ := c.call("GET", "/api/records/"+S(laptop, "id"), nil)
	l["uplinkAssetId"], l["uplinkPort"] = router["id"], "LAN 3"
	if code, m, _ := c.call("PUT", "/api/records/"+S(laptop, "id"), l); code != 200 || S(m, "uplinkSource") != "Manual" {
		t.Fatal("hand-set link must be marked Manual", code, m)
	}
	r := a.get("SELECT data FROM records WHERE id=?", nas["id"])
	nd := decode(S(r, "data"))
	nd["uplinkAssetId"], nd["uplinkPort"], nd["uplinkSource"] = satellite["id"], "Gi1/0/5", "Switch MAC table"
	a.run("UPDATE records SET data=? WHERE id=?", J(nd), nas["id"])

	if code, cred, _ := c.call("POST", "/api/remote-inventory/credentials", M{"orgId": org["id"], "name": "Orbi", "kind": "wifi", "vendor": "netgear", "url": "http://10.20.30.1:5000", "allowHTTP": true, "username": "admin", "password": "router-pass"}); code != 200 {
		t.Fatal(code, cred)
	}
	original := clientFetchers["netgear"]
	defer func() { clientFetchers["netgear"] = original }()
	clientFetchers["netgear"] = func(_ context.Context, _ *http.Client, base, user, password string, _ M) ([]clientObservation, error) {
		if base != "http://10.20.30.1:5000" || user != "admin" || password != "router-pass" {
			t.Errorf("unexpected sign-in %s %s", base, user)
		}
		return []clientObservation{
			{MAC: "AA:BB:CC:00:00:50", IP: "10.20.30.50", Name: "Office-Phone", APMAC: "AA:BB:CC:00:00:04", Wireless: true, Band: "5 GHz", SSID: "HomeNet", Signal: "71%"},
			{MAC: "AA:BB:CC:00:00:60", IP: "10.20.30.60", Name: "Printer"},
			{MAC: "AA:BB:CC:00:00:70", IP: "10.20.30.70", Wireless: true, Band: "2.4 GHz"},
			{MAC: "AA:BB:CC:00:00:80", IP: "10.20.30.80"},
			{MAC: "AA:BB:CC:00:00:99", IP: "10.20.30.99"},
		}, nil
	}
	a.runClientSweep(S(org, "id"))
	state := a.clientState(S(org, "id"))
	summary := obj(state["summary"])
	if S(state, "status") != "Completed" || N(summary, "placed") != 2 || N(summary, "notInInventory") != 1 {
		t.Fatal(state)
	}
	get := func(id any) M { _, m, _ := c.call("GET", "/api/records/"+S(M{"id": id}, "id"), nil); return m }
	if p := get(phone["id"]); S(p, "uplinkAssetId") != S(satellite, "id") || S(p, "uplinkPort") != "Wi-Fi · 5 GHz · HomeNet" || S(p, "uplinkKind") != "wireless" || S(p, "name") != "Office-Phone" {
		t.Fatal("phone must hang off the satellite it uses", p)
	}
	if s := get(satellite["id"]); S(s, "category") != "Access point" {
		t.Fatal("a device serving Wi-Fi clients is an access point", s)
	}
	if p := get(printer["id"]); S(p, "uplinkAssetId") != S(router, "id") || S(p, "uplinkPort") != "Wired" {
		t.Fatal("wired client without AP goes to the router", p)
	}
	if l := get(laptop["id"]); S(l, "uplinkSource") != "Manual" || S(l, "uplinkPort") != "LAN 3" {
		t.Fatal("manual link was overwritten", l)
	}
	if n := get(nas["id"]); S(n, "uplinkSource") != "Switch MAC table" || S(n, "uplinkPort") != "Gi1/0/5" {
		t.Fatal("switch port was replaced by the router's generic wired report", n)
	}
	// Clearing the manual link hands the laptop back to automatic placement.
	l = get(laptop["id"])
	l["uplinkAssetId"], l["uplinkPort"] = "", ""
	if code, m, _ := c.call("PUT", "/api/records/"+S(laptop, "id"), l); code != 200 || S(m, "uplinkSource") != "" || S(m, "uplinkAssetId") != "" {
		t.Fatal(code, m)
	}
	state["requestedAt"] = timestamp()
	a.setClientState(S(org, "id"), state)
	a.runClientSweep(S(org, "id"))
	if l := get(laptop["id"]); S(l, "uplinkAssetId") != S(router, "id") || S(l, "uplinkBand") != "2.4 GHz" {
		t.Fatal(l)
	}
	if code, m, _ := c.call("PUT", "/api/records/"+S(laptop, "id"), func() M { x := get(laptop["id"]); x["uplinkAssetId"] = x["id"]; return x }()); code != 400 {
		t.Fatal("a device cannot be its own uplink", code, m)
	}
}

func TestEAPClientList(t *testing.T) {
	const session = "eap-session"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" && r.Method == "GET":
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "pre"})
		case r.URL.Path == "/" && r.Method == "POST":
			r.ParseForm()
			// MD5("secret") in upper case, as the device's login page sends it.
			if r.Form.Get("username") == "admin" && r.Form.Get("password") == "5EBE2294ECD0E0F08EAB7690D2A6EE69" && r.Header.Get("Referer") != "" {
				http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: session})
			}
		case r.URL.Path == "/data/status.client.user.json":
			if c, err := r.Cookie("JSESSIONID"); err != nil || c.Value != session {
				w.Write([]byte(`{"success":true,"timeout":true}`))
				return
			}
			w.Write([]byte(`{"success":true,"timeout":false,"data":[{"MAC":"AA-BB-CC-00-00-50","IP":"10.20.30.50","hostname":"tablet","SSID":"Yard","Radio":1,"RSSI":-63},{"MAC":"AA-BB-CC-00-00-51","IP":"10.20.30.51","hostname":"cam","SSID":"Yard","Radio":0,"RSSI":0}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	h, _ := clientHTTP(M{})
	got, err := fetchEAP(context.Background(), h, srv.URL, "admin", "secret", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Wireless || got[0].Band != "5 GHz" || got[0].SSID != "Yard" || got[0].Signal != "-63 dBm" || got[0].Name != "tablet" || got[1].Band != "2.4 GHz" || got[1].Signal != "" {
		t.Fatalf("%+v", got)
	}
	h2, _ := clientHTTP(M{})
	if _, err := fetchEAP(context.Background(), h2, srv.URL, "admin", "wrong", nil); err != errClientAuth {
		t.Fatal(err)
	}
}
