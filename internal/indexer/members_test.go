package indexer

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMemberAccessResolution(t *testing.T) {
	path := filepath.Join(fixturesDir(), "member_access.js")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	lang, _, ok := languageForFile(path)
	if !ok {
		t.Fatal("unsupported file extension")
	}

	root, err := parseFile(context.Background(), src, lang)
	if err != nil {
		t.Fatalf("parsing fixture: %v", err)
	}

	records := ExtractImports(root, src, "member_access.js")
	ResolveMemberAccesses(root, src, records)

	// Find the namespace import for tough-cookie (alias: "tough")
	var toughRec *ImportRecord
	var lodashRec *ImportRecord
	for i := range records {
		switch {
		case records[i].Package == "tough-cookie" && records[i].Alias == "tough":
			toughRec = &records[i]
		case records[i].Package == "lodash" && records[i].Alias == "_":
			lodashRec = &records[i]
		}
	}

	if toughRec == nil {
		t.Fatal("expected namespace import for tough-cookie with alias 'tough'")
	}
	if lodashRec == nil {
		t.Fatal("expected require-namespace import for lodash with alias '_'")
	}

	// tough.Cookie and tough.CookieJar should be detected
	toughMembers := toughRec.MemberAccesses["tough"]
	assertContains(t, toughMembers, "Cookie")
	assertContains(t, toughMembers, "CookieJar")

	// _.merge, _.get, _.debounce should be detected
	lodashMembers := lodashRec.MemberAccesses["_"]
	assertContains(t, lodashMembers, "merge")
	assertContains(t, lodashMembers, "get")
	assertContains(t, lodashMembers, "debounce")
}

func TestMemberAccessNoNamespace(t *testing.T) {
	// Named imports only — ResolveMemberAccesses should be a no-op.
	path := filepath.Join(fixturesDir(), "pattern1_named_import.js")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	lang, _, ok := languageForFile(path)
	if !ok {
		t.Fatal("unsupported file extension")
	}

	root, err := parseFile(context.Background(), src, lang)
	if err != nil {
		t.Fatalf("parsing fixture: %v", err)
	}

	records := ExtractImports(root, src, "pattern1_named_import.js")
	ResolveMemberAccesses(root, src, records)

	for _, r := range records {
		if len(r.MemberAccesses) > 0 {
			t.Errorf("expected no member accesses for named import %s, got %v",
				r.Package, r.MemberAccesses)
		}
	}
}

func TestMemberAccessDestructured(t *testing.T) {
	path := filepath.Join(fixturesDir(), "member_access_destructured.js")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}

	lang, _, ok := languageForFile(path)
	if !ok {
		t.Fatal("unsupported file extension")
	}

	root, err := parseFile(context.Background(), src, lang)
	if err != nil {
		t.Fatalf("parsing fixture: %v", err)
	}

	records := ExtractImports(root, src, "member_access_destructured.js")
	ResolveMemberAccesses(root, src, records)

	var toughRec *ImportRecord
	var lodashRec *ImportRecord
	for i := range records {
		switch {
		case records[i].Package == "tough-cookie":
			toughRec = &records[i]
		case records[i].Package == "lodash":
			lodashRec = &records[i]
		}
	}

	if toughRec == nil {
		t.Fatal("expected destructured require for tough-cookie")
	}
	if lodashRec == nil {
		t.Fatal("expected named import for lodash")
	}

	// Cookie.parse and CookieJar.deserialize should be detected.
	assertContains(t, toughRec.MemberAccesses["Cookie"], "parse")
	assertContains(t, toughRec.MemberAccesses["CookieJar"], "deserialize")

	// template.compile should be detected on the named import.
	assertContains(t, lodashRec.MemberAccesses["template"], "compile")

	// merge has no member access — should not appear.
	if members, ok := lodashRec.MemberAccesses["merge"]; ok && len(members) > 0 {
		t.Errorf("expected no member accesses for 'merge', got %v", members)
	}
}

func assertContains(t *testing.T, slice []string, val string) {
	t.Helper()
	for _, s := range slice {
		if s == val {
			return
		}
	}
	t.Errorf("expected slice %v to contain %q", slice, val)
}
