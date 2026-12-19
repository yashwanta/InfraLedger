package app

// Docs writer API tokens (ADR-0003).
//
// A docs writer token lets an automated tool (DocBot) upload knowledge base
// articles and runbooks as drafts. It can never publish, approve, read other
// records, reach the vault or settings, or change anything a person has
// reviewed or edited. Approval happens in the UI by a signed-in person.

import (
	"database/sql"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	tokenKindRead      = "read"
	tokenKindDocs      = "docs-writer"
	docsWriterDailyMax = 200
	docsWriterBodyMax  = 256 << 10
	docsWriterTokenTTL = 90 * 24 * time.Hour
	docReviewPending   = "Pending"
	docReviewApproved  = "Approved"
)

var (
	docsWriterTypes   = []string{"articles", "procedures"}
	sourceHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// migrateTokenKinds adds the token kind and daily write counter to databases
// created before docs writer tokens existed. Existing tokens stay read-only.
func migrateTokenKinds(db *sql.DB) error {
	rows, err := db.Query("SELECT name FROM pragma_table_info('api_tokens')")
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		have[name] = true
	}
	rows.Close()
	for _, col := range []struct{ name, ddl string }{
		{"kind", "ALTER TABLE api_tokens ADD COLUMN kind TEXT NOT NULL DEFAULT 'read'"},
		{"write_day", "ALTER TABLE api_tokens ADD COLUMN write_day TEXT NOT NULL DEFAULT ''"},
		{"write_count", "ALTER TABLE api_tokens ADD COLUMN write_count INTEGER NOT NULL DEFAULT 0"},
	} {
		if !have[col.name] {
			if _, err := db.Exec(col.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

// apiToken returns the live API token row for a bearer request, or nil.
func (a *App) apiToken(r *http.Request) M {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil
	}
	return a.get("SELECT * FROM api_tokens WHERE hash=? AND expires>?", digest(strings.TrimPrefix(auth, "Bearer ")), time.Now().UnixMilli())
}

// docsWriterRoute handles every request made with a docs writer token. It
// returns handled=false only for read-only endpoints the tool needs and that
// the normal router serves safely (the organization list).
func (a *App) docsWriterRoute(req *http.Request, u, tok M, path, method string, b M) (result, bool) {
	if path == "/api/context" && method == "GET" {
		return result{}, false
	}
	if path == "/api/records" && method == "GET" {
		rows := []M{}
		for _, r := range a.q("SELECT * FROM records WHERE deleted IS NULL AND type IN ('articles','procedures') AND json_extract(data,'$.createdByToken')=?", S(tok, "id")) {
			rows = append(rows, a.safe(r))
		}
		return out(200, rows), true
	}
	if path == "/api/records" && method == "POST" {
		kind := S(b, "type")
		if !contains(docsWriterTypes, kind) {
			fail(403, "A docs writer token can only add knowledge base articles and runbooks")
		}
		a.docsWriterLimits(tok, b)
		input := fromClient(kind, b, nil)
		markDraft(kind, input, tok, b)
		input["tokenVersion"] = 1
		created := a.insert(u, kind, input)
		a.audit(u, "docs_writer_create", S(created, "id"), "token "+S(tok, "name"))
		return out(201, created), true
	}
	if strings.HasPrefix(path, "/api/records/") && method == "PUT" {
		recordID := strings.TrimPrefix(path, "/api/records/")
		if recordID == "" || strings.Contains(recordID, "/") {
			fail(403, "A docs writer token can only change its own drafts")
		}
		r := a.raw(u, recordID, false)
		kind, d := S(r, "type"), decode(S(r, "data"))
		if !contains(docsWriterTypes, kind) || S(d, "createdByToken") != S(tok, "id") {
			fail(403, "A docs writer token can only change its own drafts")
		}
		if S(d, "docReview") != docReviewPending || N(d, "tokenVersion") != N(r, "version") {
			fail(409, "A person has reviewed or edited this draft, so the docs writer can no longer change it")
		}
		a.docsWriterLimits(tok, b)
		input := fromClient(kind, b, d)
		markDraft(kind, input, tok, b)
		input["tokenVersion"] = N(r, "version") + 1
		input["version"] = r["version"]
		updated := a.update(u, r, input)
		a.audit(u, "docs_writer_update", recordID, "token "+S(tok, "name"))
		return out(200, updated), true
	}
	fail(403, "A docs writer token can only upload knowledge base and runbook drafts")
	return result{}, true
}

// docsWriterLimits enforces the body size and the per-token daily write cap.
func (a *App) docsWriterLimits(tok M, b M) {
	if len(J(b)) > docsWriterBodyMax {
		fail(413, "Draft is too large (limit 256 KB)")
	}
	day := a.day()
	res := a.run(`UPDATE api_tokens SET write_count=CASE WHEN write_day=? THEN write_count+1 ELSE 1 END, write_day=?
		WHERE id=? AND (write_day<>? OR write_count<?)`, day, day, S(tok, "id"), day, docsWriterDailyMax)
	if n, _ := res.RowsAffected(); n == 0 {
		fail(429, "Daily upload limit reached for this docs writer token")
	}
}

// markDraft sets the server-managed review fields. Whatever the tool sends,
// the record is a pending draft tied to this token.
func markDraft(kind string, d M, tok M, b M) {
	d["docReview"] = docReviewPending
	d["createdByToken"] = S(tok, "id")
	d["draftedBy"] = S(tok, "name")
	if kind == "articles" {
		d["status"] = "Draft"
	}
	delete(d, "docSource")
	delete(d, "sourceHash")
	if source := cleanSource(S(b, "source")); source != "" {
		d["docSource"] = source
	}
	if hash := strings.ToLower(S(b, "sourceHash")); sourceHashPattern.MatchString(hash) {
		d["sourceHash"] = hash
	}
}

// cleanSource keeps a short, printable relative path for display.
func cleanSource(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// approveDraft publishes a pending draft. Only a signed-in person reaches it:
// API tokens are stopped earlier in the router.
func (a *App) approveDraft(u, r M) result {
	a.recordWritable(u, r)
	d := decode(S(r, "data"))
	if S(d, "docReview") != docReviewPending {
		fail(400, "This document isn't waiting for review")
	}
	d["docReview"] = docReviewApproved
	d["approvedAt"] = timestamp()
	d["approvedBy"] = S(u, "name")
	if S(r, "type") == "articles" {
		d["status"] = "Published"
	}
	d["version"] = r["version"]
	approved := a.update(u, r, d)
	a.audit(u, "docs_draft_approved", S(r, "id"), S(d, "draftedBy"))
	return out(200, approved)
}
