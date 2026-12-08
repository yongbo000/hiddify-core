package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
)

// The on-disk representation is a single JSON document per table:
//
//	{"version": 1, "items": [ ...items... ]}
//
// Writes go to a sibling temporary file which is then renamed over the target.
// rename(2) is atomic on the same filesystem, so a crash never leaves a
// half-written table behind. There are deliberately no OS file locks: the old
// LevelDB-backed implementation opened the database on every call and could
// block (or trigger 0xdead10cc termination) when the iOS Network Extension and
// the app contended for the same lock. All access is serialized by an
// in-process mutex, and every read/modify/write cycle re-reads the file, so
// multiple Table instances for the same table never clobber each other.

const (
	dataDirectory = "data"
	tableVersion  = 1
	tableSuffix   = ".json"
)

// tableMutex serialises all access to the JSON tables in this process.
var (
	tableMutex sync.Mutex
	baseDir    string
)

// SetBaseDir anchors the "data" directory under dir instead of the process
// working directory. Calling with an empty string restores the default relative
// "data" directory.
func SetBaseDir(dir string) {
	tableMutex.Lock()
	defer tableMutex.Unlock()
	baseDir = dir
}

func resolvedDataDir() string {
	if baseDir != "" {
		return filepath.Join(baseDir, dataDirectory)
	}
	return dataDirectory
}

type tableFile[T any] struct {
	Version int  `json:"version"`
	Items   []*T `json:"items"`
}

// GetTable returns a new Table instance for the generic type T, ensuring the
// struct has an "Id" field.
func GetTable[T any]() *Table[T] {
	var t T
	typeName := reflect.TypeOf(t).Name()
	if !hasIdField(t) {
		panic(fmt.Sprintf("Table %s must have a field named 'Id'", typeName))
	}
	return &Table[T]{name: typeName}
}

// hasIdField checks if the struct has a field named "Id".
func hasIdField[T any](t T) bool {
	val := reflect.Indirect(reflect.ValueOf(t))

	if val.Kind() != reflect.Struct {
		return false
	}

	return val.FieldByName("Id").IsValid()
}

// getId retrieves the "Id" field from the struct T.
func getId[T any](t T) any {
	val := reflect.Indirect(reflect.ValueOf(t))

	if val.Kind() != reflect.Struct {
		return nil
	}

	field := val.FieldByName("Id")
	if field.IsValid() {
		return field.Interface()
	}
	return nil
}

// normalizeId converts an id value to its canonical string form. It matches the
// identity used by getId so that Get/Delete accept the same values that were
// stored on the item.
func normalizeId(id any) (string, error) {
	if id == nil {
		return "", errors.New("nil id")
	}
	val := reflect.Indirect(reflect.ValueOf(id))
	if !val.IsValid() {
		return "", errors.New("invalid id")
	}
	switch val.Kind() {
	case reflect.String:
		return val.String(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return fmt.Sprint(val.Int()), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return fmt.Sprint(val.Uint()), nil
	case reflect.Slice:
		if val.Type().Elem().Kind() == reflect.Uint8 {
			return string(val.Bytes()), nil
		}
	}
	return fmt.Sprint(id), nil
}

// Table represents a JSON file backed table for generic type T.
type Table[T any] struct {
	name string
}

func (tbl *Table[T]) path() string {
	return filepath.Join(resolvedDataDir(), tbl.name+tableSuffix)
}

// load reads the table from disk. A missing file yields an empty table.
func (tbl *Table[T]) load() (*tableFile[T], error) {
	content, err := os.ReadFile(tbl.path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &tableFile[T]{Version: tableVersion}, nil
		}
		return nil, fmt.Errorf("failed to read table %s: %w", tbl.name, err)
	}
	if len(content) == 0 {
		return &tableFile[T]{Version: tableVersion}, nil
	}
	var file tableFile[T]
	if err := json.Unmarshal(content, &file); err != nil {
		return nil, fmt.Errorf("failed to decode table %s: %w", tbl.name, err)
	}
	return &file, nil
}

// save atomically writes the table to disk via a temporary file + rename.
func (tbl *Table[T]) save(file *tableFile[T]) error {
	dir := resolvedDataDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}
	file.Version = tableVersion
	content, err := json.Marshal(file)
	if err != nil {
		return fmt.Errorf("failed to encode table %s: %w", tbl.name, err)
	}
	tmp, err := os.CreateTemp(dir, tbl.name+".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file for table %s: %w", tbl.name, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpName)
	}
	if _, err = tmp.Write(content); err != nil {
		cleanup()
		return fmt.Errorf("failed to write table %s: %w", tbl.name, err)
	}
	if err = tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("failed to sync table %s: %w", tbl.name, err)
	}
	if err = tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("failed to close temp file for table %s: %w", tbl.name, err)
	}
	if err = os.Rename(tmpName, tbl.path()); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("failed to replace table %s: %w", tbl.name, err)
	}
	return nil
}

// All retrieves all entries from the table.
func (tbl *Table[T]) All() ([]*T, error) {
	tableMutex.Lock()
	defer tableMutex.Unlock()

	file, err := tbl.load()
	if err != nil {
		return nil, err
	}
	items := make([]*T, 0, len(file.Items))
	items = append(items, file.Items...)
	return items, nil
}

// Get retrieves a single item by its ID.
func (tbl *Table[T]) Get(id any) (*T, error) {
	tableMutex.Lock()
	defer tableMutex.Unlock()

	key, err := normalizeId(id)
	if err != nil {
		return nil, err
	}
	file, err := tbl.load()
	if err != nil {
		return nil, err
	}
	for _, item := range file.Items {
		if item == nil {
			continue
		}
		itemKey, err := normalizeId(getId(*item))
		if err != nil {
			continue
		}
		if itemKey == key {
			return item, nil
		}
	}
	return nil, fmt.Errorf("item %q not found in table %s", key, tbl.name)
}

// UpdateInsert inserts or updates multiple items in the table.
func (tbl *Table[T]) UpdateInsert(items ...*T) error {
	tableMutex.Lock()
	defer tableMutex.Unlock()

	file, err := tbl.load()
	if err != nil {
		return err
	}
	index := make(map[string]int, len(file.Items))
	for i, item := range file.Items {
		if item == nil {
			continue
		}
		if key, err := normalizeId(getId(*item)); err == nil {
			index[key] = i
		}
	}
	for _, item := range items {
		if item == nil {
			continue
		}
		key, err := normalizeId(getId(*item))
		if err != nil {
			return fmt.Errorf("item in table %s has an invalid Id: %w", tbl.name, err)
		}
		if pos, ok := index[key]; ok {
			file.Items[pos] = item
		} else {
			index[key] = len(file.Items)
			file.Items = append(file.Items, item)
		}
	}
	return tbl.save(file)
}

// Delete removes entries by their IDs.
func (tbl *Table[T]) Delete(ids ...any) error {
	tableMutex.Lock()
	defer tableMutex.Unlock()

	file, err := tbl.load()
	if err != nil {
		return err
	}
	if len(file.Items) == 0 {
		return nil
	}
	remove := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		key, err := normalizeId(id)
		if err != nil {
			return err
		}
		remove[key] = struct{}{}
	}
	remaining := make([]*T, 0, len(file.Items))
	for _, item := range file.Items {
		if item == nil {
			continue
		}
		key, err := normalizeId(getId(*item))
		if err != nil {
			remaining = append(remaining, item)
			continue
		}
		if _, shouldRemove := remove[key]; shouldRemove {
			continue
		}
		remaining = append(remaining, item)
	}
	file.Items = remaining
	return tbl.save(file)
}
