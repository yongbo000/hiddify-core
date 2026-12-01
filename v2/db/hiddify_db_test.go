package db

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hiddify/hiddify-core/v2/hcommon"
)

type testEntity struct {
	Id   string
	Name string
	Tags []string
}

// withTempDataDir runs the test inside a throw-away working directory so the
// real data/ directory is never touched.
func withTempDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(previous)
	})
	return dir
}

func TestTableCRUD(t *testing.T) {
	dir := withTempDataDir(t)

	table := GetTable[testEntity]()
	if err := table.UpdateInsert(
		&testEntity{Id: "a", Name: "alpha", Tags: []string{"x"}},
		&testEntity{Id: "b", Name: "beta"},
	); err != nil {
		t.Fatalf("UpdateInsert: %v", err)
	}

	// The file must exist at data/<TableName>.json.
	if _, err := os.Stat(filepath.Join(dir, "data", "testEntity.json")); err != nil {
		t.Fatalf("expected JSON table file: %v", err)
	}

	got, err := table.Get("a")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Name != "alpha" || len(got.Tags) != 1 || got.Tags[0] != "x" {
		t.Fatalf("unexpected entity: %+v", got)
	}

	all, err := table.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("expected 2 items, got %d", len(all))
	}

	// Upsert must replace, not duplicate.
	if err := table.UpdateInsert(&testEntity{Id: "a", Name: "alpha2"}); err != nil {
		t.Fatalf("UpdateInsert upsert: %v", err)
	}
	got, err = table.Get("a")
	if err != nil {
		t.Fatalf("Get after upsert: %v", err)
	}
	if got.Name != "alpha2" {
		t.Fatalf("expected updated name, got %q", got.Name)
	}
	all, _ = table.All()
	if len(all) != 2 {
		t.Fatalf("upsert duplicated rows: %d", len(all))
	}

	if err := table.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := table.Get("a"); err == nil {
		t.Fatal("expected Get to fail after delete")
	}
	all, _ = table.All()
	if len(all) != 1 || all[0].Id != "b" {
		t.Fatalf("unexpected rows after delete: %+v", all)
	}
}

func TestTableMissingFileIsEmpty(t *testing.T) {
	withTempDataDir(t)
	table := GetTable[testEntity]()
	all, err := table.All()
	if err != nil {
		t.Fatalf("All on missing table: %v", err)
	}
	if len(all) != 0 {
		t.Fatalf("expected empty table, got %+v", all)
	}
}

func TestAppSettingsValueRoundTrip(t *testing.T) {
	withTempDataDir(t)

	blob := []byte{0x00, 0x01, 0x02, 0xff}
	table := GetTable[hcommon.AppSettings]()
	if err := table.UpdateInsert(
		&hcommon.AppSettings{Id: "text", Value: "hello"},
		&hcommon.AppSettings{Id: "blob", Value: blob},
		&hcommon.AppSettings{Id: "flag", Value: true},
	); err != nil {
		t.Fatalf("UpdateInsert: %v", err)
	}

	text, err := table.Get("text")
	if err != nil {
		t.Fatalf("Get text: %v", err)
	}
	if text.Value != "hello" {
		t.Fatalf("string fidelity lost: %#v", text.Value)
	}

	raw, err := table.Get("blob")
	if err != nil {
		t.Fatalf("Get blob: %v", err)
	}
	rawBytes, ok := raw.Value.([]byte)
	if !ok {
		t.Fatalf("expected []byte, got %T", raw.Value)
	}
	if string(rawBytes) != string(blob) {
		t.Fatalf("byte fidelity lost: %v", rawBytes)
	}

	flag, err := table.Get("flag")
	if err != nil {
		t.Fatalf("Get flag: %v", err)
	}
	if flag.Value != true {
		t.Fatalf("bool fidelity lost: %#v", flag.Value)
	}

	// The file itself must be valid JSON.
	content, err := os.ReadFile(filepath.Join("data", "AppSettings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(content) {
		t.Fatalf("table file is not valid JSON: %s", content)
	}
}

func TestTableConcurrentUpserts(t *testing.T) {
	withTempDataDir(t)
	table := GetTable[testEntity]()

	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 10; j++ {
				id := string(rune('a' + n))
				_ = table.UpdateInsert(&testEntity{Id: id, Name: "n"})
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}

	all, err := table.All()
	if err != nil {
		t.Fatalf("All: %v", err)
	}
	if len(all) != 8 {
		t.Fatalf("expected 8 distinct rows, got %d", len(all))
	}
}
