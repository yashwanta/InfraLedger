package app

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func bearerCall(t *testing.T, a *App, tok, method, path string, body any) (int, M, []any) {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, reader)
	r.RemoteAddr, r.Host = "127.0.0.1:40000", "127.0.0.1:5173"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	var m M
	var list []any
	if json.Unmarshal(w.Body.Bytes(), &m) != nil {
		json.Unmarshal(w.Body.Bytes(), &list)
	}
	return w.Code, m, list
}

func docsWriterSetup(t *testing.T) (*App, *apiClient, string, string) {
	t.Helper()
	a, c := newAdmin(t)
	code, org, _ := c.call("POST", "/api/records", M{"type": "organizations", "name": "Home"})
	if code != 201 {
		t.Fatal(code, org)
	}
	code, tok, _ := c.call("POST", "/api/tokens", M{"name": "DocBot", "kind": "docs-writer"})
	if code != 201 || S(tok, "kind") != "docs-writer" {
		t.Fatal(code, tok)
	}
	return a, c, S(tok, "token"), S(org, "id")
}

func TestDocsWriterUploadsOnlyDrafts(t *testing.T) {
	a, c, tok, org := docsWriterSetup(t)
	hash := strings.Repeat("ab", 32)
	code, art, _ := bearerCall(t, a, tok, "POST", "/api/records", M{"type": "articles", "orgId": org, "name": "Backups", "content": "How backups work", "status": "Published", "docReview": "Approved", "createdByToken": "someone-else", "source": "Repo/docs/kb/KB-0001.md", "sourceHash": hash})
	if code != 201 {
		t.Fatal(code, art)
	}
	if S(art, "status") != "Draft" || S(art, "docReview") != "Pending" || S(art, "docSource") != "Repo/docs/kb/KB-0001.md" || S(art, "sourceHash") != hash {
		t.Fatal("upload was not forced to a pending draft:", art)
	}
	code, proc, _ := bearerCall(t, a, tok, "POST", "/api/records", M{"type": "procedures", "orgId": org, "name": "Update InfraLedger", "steps": []any{M{"text": "Build"}, M{"text": "Copy"}, M{"text": "Restart"}}})
	if code != 201 || S(proc, "docReview") != "Pending" {
		t.Fatal(code, proc)
	}

	// The token can update its own pending draft.
	if code, m, _ := bearerCall(t, a, tok, "PUT", "/api/records/"+S(art, "id"), M{"name": "Backups", "orgId": org, "content": "Better text", "status": "Published"}); code != 200 || S(m, "status") != "Draft" || S(m, "content") != "Better text" {
		t.Fatal("own draft update:", code, m)
	}
	// It lists only its own drafts.
	c.call("POST", "/api/records", M{"type": "articles", "orgId": org, "name": "Written by a person", "content": "x"})
	if code, _, list := bearerCall(t, a, tok, "GET", "/api/records", nil); code != 200 || len(list) != 2 {
		t.Fatal("list should hold only the token's 2 drafts:", code, len(list))
	}
	// Organizations can be listed so the tool can pick one.
	if code, m, _ := bearerCall(t, a, tok, "GET", "/api/context", nil); code != 200 || len(A(m["organizations"])) != 1 {
		t.Fatal("context:", code, m)
	}

	// A person edits the draft: the token is locked out of it.
	_, current, _ := c.call("GET", "/api/records/"+S(art, "id"), nil)
	current["content"] = "Reviewed by a person"
	if code, m, _ := c.call("PUT", "/api/records/"+S(art, "id"), current); code != 200 || S(m, "docReview") != "Pending" {
		t.Fatal("person edit:", code, m)
	}
	if code, _, _ := bearerCall(t, a, tok, "PUT", "/api/records/"+S(art, "id"), M{"name": "Backups", "orgId": org, "content": "overwrite"}); code != 409 {
		t.Fatal("token changed a draft a person edited:", code)
	}

	// Approval is a person's action and publishes the article.
	if code, m, _ := bearerCall(t, a, tok, "POST", "/api/records/"+S(proc, "id")+"/approve", nil); code != 403 {
		t.Fatal("token approved its own draft:", code, m)
	}
	if code, m, _ := c.call("POST", "/api/records/"+S(art, "id")+"/approve", M{}); code != 200 || S(m, "status") != "Published" || S(m, "docReview") != "Approved" {
		t.Fatal("approve:", code, m)
	}
	if code, _, _ := bearerCall(t, a, tok, "PUT", "/api/records/"+S(art, "id"), M{"name": "Backups", "orgId": org, "content": "after approval"}); code != 409 {
		t.Fatal("token changed an approved document:", code)
	}
	if n := auditCount(a, "docs_writer_create"); n != 2 {
		t.Fatal("creates audited:", n)
	}
}

func TestDocsWriterCannotReachAnythingElse(t *testing.T) {
	a, c, tok, org := docsWriterSetup(t)
	_, pw, _ := c.call("POST", "/api/records", M{"type": "passwords", "orgId": org, "name": "Router", "password": "not-a-real-secret"})
	_, person, _ := c.call("POST", "/api/records", M{"type": "articles", "orgId": org, "name": "Person's article", "content": "x"})
	denied := []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/records", M{"type": "passwords", "orgId": org, "name": "x", "password": "y"}},
		{"POST", "/api/records", M{"type": "assets", "orgId": org, "name": "x"}},
		{"GET", "/api/records/" + S(pw, "id"), nil},
		{"POST", "/api/records/" + S(pw, "id") + "/reveal", M{}},
		{"PUT", "/api/records/" + S(person, "id"), M{"name": "hijack", "orgId": org}},
		{"DELETE", "/api/records/" + S(person, "id"), nil},
		{"GET", "/api/export", nil},
		{"GET", "/api/tokens", nil},
		{"POST", "/api/tokens", M{"name": "more", "kind": "docs-writer"}},
		{"GET", "/api/settings/security", nil},
		{"GET", "/api/me", nil},
		{"POST", "/api/import", M{"records": []any{}}},
	}
	for _, d := range denied {
		if code, m, _ := bearerCall(t, a, tok, d.method, d.path, d.body); code != 403 {
			t.Fatalf("%s %s allowed: %d %v", d.method, d.path, code, m)
		}
	}
	// Read-only tokens keep their old behaviour and still can't write.
	_, ro, _ := c.call("POST", "/api/tokens", M{"name": "export"})
	if code, _, _ := bearerCall(t, a, S(ro, "token"), "POST", "/api/records", M{"type": "articles", "orgId": org, "name": "x"}); code != 403 {
		t.Fatal("read-only token wrote:", code)
	}
	if code, _, _ := c.call("POST", "/api/tokens", M{"name": "odd", "kind": "admin"}); code != 400 {
		t.Fatal("unknown kind accepted:", code)
	}
}

func TestDocsWriterLimits(t *testing.T) {
	a, _, tok, org := docsWriterSetup(t)
	big := strings.Repeat("x", docsWriterBodyMax+1)
	if code, _, _ := bearerCall(t, a, tok, "POST", "/api/records", M{"type": "articles", "orgId": org, "name": "big", "content": big}); code != 413 && code != 400 {
		t.Fatal("oversized draft accepted:", code)
	}
	a.run("UPDATE api_tokens SET write_day=?, write_count=? WHERE kind='docs-writer'", a.day(), docsWriterDailyMax)
	if code, _, _ := bearerCall(t, a, tok, "POST", "/api/records", M{"type": "articles", "orgId": org, "name": "one more", "content": "x"}); code != 429 {
		t.Fatal("daily limit not enforced:", code)
	}
}
