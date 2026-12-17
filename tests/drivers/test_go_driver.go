package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../include -Wall -Wextra -Wno-unused-parameter
#cgo LDFLAGS: -L${SRCDIR}/../../build -lsqlite_mvcc

#include <stdlib.h>
#include <string.h>
#include "mvcc_sqlite.h"

static int c_bind_text_transient(sqlite3_stmt *stmt, int idx, const char *s, int n) {
    return sqlite3_bind_text(stmt, idx, s, n, SQLITE_TRANSIENT);
}

static int c_bind_blob_transient(sqlite3_stmt *stmt, int idx, const void *p, int n) {
    return sqlite3_bind_blob(stmt, idx, p, n, SQLITE_TRANSIENT);
}
*/
import "C"

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"unsafe"
)

// =========================================================================
// Full Go stdlib database/sql/driver implementation backed by libsqlite_mvcc
// =========================================================================

type mvccDriver struct{}

func (d *mvccDriver) Open(dsn string) (driver.Conn, error) {
	cPath := C.CString(dsn)
	defer C.free(unsafe.Pointer(cPath))

	var db *C.sqlite3
	flags := C.int(C.SQLITE_OPEN_READWRITE | C.SQLITE_OPEN_CREATE | C.SQLITE_OPEN_FULLMUTEX)
	rc := C.sqlite3_open_v2(cPath, &db, flags, nil)
	if rc != C.SQLITE_OK || db == nil {
		msg := "sqlite3_open_v2 failed"
		if db != nil {
			msg = C.GoString(C.sqlite3_errmsg(db))
			C.sqlite3_close_v2(db)
		}
		return nil, fmt.Errorf("mvcc_sqlite open(%q): rc=%d: %s", dsn, int(rc), msg)
	}
	C.sqlite3_busy_timeout(db, 5000)
	return &mvccConn{db: db}, nil
}

type mvccConn struct {
	mu sync.Mutex
	db *C.sqlite3
}

func (c *mvccConn) errLocked(rc C.int) error {
	return fmt.Errorf("mvcc_sqlite error %d: %s", int(rc), C.GoString(C.sqlite3_errmsg(c.db)))
}

func (c *mvccConn) Prepare(query string) (driver.Stmt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db == nil {
		return nil, driver.ErrBadConn
	}
	cSQL := C.CString(query)
	defer C.free(unsafe.Pointer(cSQL))

	var stmt *C.sqlite3_stmt
	var tail *C.char
	rc := C.sqlite3_prepare_v2(c.db, cSQL, C.int(len(query)), &stmt, &tail)
	if rc != C.SQLITE_OK {
		return nil, c.errLocked(rc)
	}
	if stmt == nil {
		return nil, errors.New("mvcc_sqlite: empty SQL statement")
	}
	return &mvccStmt{conn: c, stmt: stmt}, nil
}

func (c *mvccConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db != nil {
		rc := C.sqlite3_close_v2(c.db)
		c.db = nil
		if rc != C.SQLITE_OK {
			return fmt.Errorf("sqlite3_close_v2 failed: rc=%d", int(rc))
		}
	}
	return nil
}

func (c *mvccConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *mvccConn) BeginTx(_ context.Context, _ driver.TxOptions) (driver.Tx, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db == nil {
		return nil, driver.ErrBadConn
	}
	cSQL := C.CString("BEGIN;")
	defer C.free(unsafe.Pointer(cSQL))
	rc := C.sqlite3_exec(c.db, cSQL, nil, nil, nil)
	if rc != C.SQLITE_OK {
		return nil, c.errLocked(rc)
	}
	return &mvccTx{conn: c}, nil
}

func (c *mvccConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if len(args) == 0 {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.db == nil {
			return nil, driver.ErrBadConn
		}
		cSQL := C.CString(query)
		defer C.free(unsafe.Pointer(cSQL))
		var errmsg *C.char
		rc := C.sqlite3_exec(c.db, cSQL, nil, nil, &errmsg)
		if rc != C.SQLITE_OK {
			msg := C.GoString(C.sqlite3_errmsg(c.db))
			if errmsg != nil {
				msg = C.GoString(errmsg)
				C.sqlite3_free(unsafe.Pointer(errmsg))
			}
			return nil, fmt.Errorf("mvcc_sqlite exec error %d: %s", int(rc), msg)
		}
		return mvccResult{
			lastInsertID: int64(C.sqlite3_last_insert_rowid(c.db)),
			rowsAffected: int64(C.sqlite3_changes64(c.db)),
		}, nil
	}
	s, err := c.Prepare(query)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.(*mvccStmt).ExecContext(context.Background(), args)
}

type mvccTx struct {
	conn *mvccConn
}

func (tx *mvccTx) Commit() error {
	tx.conn.mu.Lock()
	defer tx.conn.mu.Unlock()
	cSQL := C.CString("COMMIT;")
	defer C.free(unsafe.Pointer(cSQL))
	rc := C.sqlite3_exec(tx.conn.db, cSQL, nil, nil, nil)
	if rc != C.SQLITE_OK {
		return tx.conn.errLocked(rc)
	}
	return nil
}

func (tx *mvccTx) Rollback() error {
	tx.conn.mu.Lock()
	defer tx.conn.mu.Unlock()
	cSQL := C.CString("ROLLBACK;")
	defer C.free(unsafe.Pointer(cSQL))
	rc := C.sqlite3_exec(tx.conn.db, cSQL, nil, nil, nil)
	if rc != C.SQLITE_OK {
		return tx.conn.errLocked(rc)
	}
	return nil
}

type mvccResult struct {
	lastInsertID int64
	rowsAffected int64
}

func (r mvccResult) LastInsertId() (int64, error) { return r.lastInsertID, nil }
func (r mvccResult) RowsAffected() (int64, error) { return r.rowsAffected, nil }

type mvccStmt struct {
	conn *mvccConn
	stmt *C.sqlite3_stmt
}

func (s *mvccStmt) Close() error {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.stmt != nil {
		C.sqlite3_finalize(s.stmt)
		s.stmt = nil
	}
	return nil
}

func (s *mvccStmt) NumInput() int {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.stmt == nil {
		return -1
	}
	return int(C.sqlite3_bind_parameter_count(s.stmt))
}

func (s *mvccStmt) bindLocked(args []driver.NamedValue) error {
	C.sqlite3_clear_bindings(s.stmt)
	for _, nv := range args {
		idx := C.int(nv.Ordinal)
		if nv.Name != "" {
			// Try exact name, then :name, @name, $name
			found := C.int(0)
			candidates := []string{nv.Name, ":" + nv.Name, "@" + nv.Name, "$" + nv.Name}
			for _, cand := range candidates {
				cCand := C.CString(cand)
				found = C.sqlite3_bind_parameter_index(s.stmt, cCand)
				C.free(unsafe.Pointer(cCand))
				if found > 0 {
					break
				}
			}
			if found <= 0 {
				return fmt.Errorf("mvcc_sqlite: unknown named parameter %q", nv.Name)
			}
			idx = found
		}
		var rc C.int
		switch v := nv.Value.(type) {
		case nil:
			rc = C.sqlite3_bind_null(s.stmt, idx)
		case int64:
			rc = C.sqlite3_bind_int64(s.stmt, idx, C.sqlite3_int64(v))
		case float64:
			rc = C.sqlite3_bind_double(s.stmt, idx, C.double(v))
		case bool:
			if v {
				rc = C.sqlite3_bind_int64(s.stmt, idx, 1)
			} else {
				rc = C.sqlite3_bind_int64(s.stmt, idx, 0)
			}
		case string:
			cStr := C.CString(v)
			rc = C.c_bind_text_transient(s.stmt, idx, cStr, C.int(len(v)))
			C.free(unsafe.Pointer(cStr))
		case []byte:
			if len(v) == 0 {
				empty := C.CString("")
				rc = C.c_bind_blob_transient(s.stmt, idx, unsafe.Pointer(empty), 0)
				C.free(unsafe.Pointer(empty))
			} else {
				buf := C.CBytes(v)
				rc = C.c_bind_blob_transient(s.stmt, idx, buf, C.int(len(v)))
				C.free(buf)
			}
		default:
			return fmt.Errorf("mvcc_sqlite: unsupported bind type %T", nv.Value)
		}
		if rc != C.SQLITE_OK {
			return s.conn.errLocked(rc)
		}
	}
	return nil
}

func (s *mvccStmt) Exec(args []driver.Value) (driver.Result, error) {
	nvs := make([]driver.NamedValue, len(args))
	for i, v := range args {
		nvs[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return s.ExecContext(context.Background(), nvs)
}

func (s *mvccStmt) ExecContext(_ context.Context, args []driver.NamedValue) (driver.Result, error) {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.stmt == nil {
		return nil, driver.ErrBadConn
	}
	C.sqlite3_reset(s.stmt)
	if err := s.bindLocked(args); err != nil {
		return nil, err
	}
	rc := C.sqlite3_step(s.stmt)
	for rc == C.SQLITE_ROW {
		rc = C.sqlite3_step(s.stmt)
	}
	C.sqlite3_reset(s.stmt)
	if rc != C.SQLITE_DONE {
		return nil, s.conn.errLocked(rc)
	}
	return mvccResult{
		lastInsertID: int64(C.sqlite3_last_insert_rowid(s.conn.db)),
		rowsAffected: int64(C.sqlite3_changes64(s.conn.db)),
	}, nil
}

func (s *mvccStmt) Query(args []driver.Value) (driver.Rows, error) {
	nvs := make([]driver.NamedValue, len(args))
	for i, v := range args {
		nvs[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return s.QueryContext(context.Background(), nvs)
}

func (s *mvccStmt) QueryContext(_ context.Context, args []driver.NamedValue) (driver.Rows, error) {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.stmt == nil {
		return nil, driver.ErrBadConn
	}
	C.sqlite3_reset(s.stmt)
	if err := s.bindLocked(args); err != nil {
		return nil, err
	}
	ncols := int(C.sqlite3_column_count(s.stmt))
	cols := make([]string, ncols)
	for i := 0; i < ncols; i++ {
		cn := C.sqlite3_column_name(s.stmt, C.int(i))
		if cn != nil {
			cols[i] = C.GoString(cn)
		} else {
			cols[i] = fmt.Sprintf("col%d", i)
		}
	}
	return &mvccRows{stmt: s, cols: cols}, nil
}

type mvccRows struct {
	stmt   *mvccStmt
	cols   []string
	closed bool
}

func (r *mvccRows) Columns() []string { return r.cols }

func (r *mvccRows) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	r.stmt.conn.mu.Lock()
	defer r.stmt.conn.mu.Unlock()
	if r.stmt.stmt != nil {
		C.sqlite3_reset(r.stmt.stmt)
	}
	return nil
}

func (r *mvccRows) Next(dest []driver.Value) error {
	if r.closed {
		return io.EOF
	}
	r.stmt.conn.mu.Lock()
	defer r.stmt.conn.mu.Unlock()
	if r.stmt.stmt == nil {
		return io.EOF
	}
	rc := C.sqlite3_step(r.stmt.stmt)
	if rc == C.SQLITE_DONE {
		return io.EOF
	}
	if rc != C.SQLITE_ROW {
		return r.stmt.conn.errLocked(rc)
	}
	for i := range dest {
		ct := C.sqlite3_column_type(r.stmt.stmt, C.int(i))
		switch ct {
		case C.SQLITE_NULL:
			dest[i] = nil
		case C.SQLITE_INTEGER:
			dest[i] = int64(C.sqlite3_column_int64(r.stmt.stmt, C.int(i)))
		case C.SQLITE_FLOAT:
			dest[i] = float64(C.sqlite3_column_double(r.stmt.stmt, C.int(i)))
		case C.SQLITE_TEXT:
			ptr := C.sqlite3_column_text(r.stmt.stmt, C.int(i))
			n := C.sqlite3_column_bytes(r.stmt.stmt, C.int(i))
			if ptr == nil || n == 0 {
				dest[i] = ""
			} else {
				dest[i] = C.GoStringN((*C.char)(unsafe.Pointer(ptr)), n)
			}
		case C.SQLITE_BLOB:
			ptr := C.sqlite3_column_blob(r.stmt.stmt, C.int(i))
			n := C.sqlite3_column_bytes(r.stmt.stmt, C.int(i))
			if ptr == nil || n == 0 {
				dest[i] = []byte{}
			} else {
				dest[i] = C.GoBytes(ptr, n)
			}
		default:
			return fmt.Errorf("unexpected column type %d", int(ct))
		}
	}
	return nil
}

// =========================================================================
// Integration Test Suite exercising standard database/sql
// =========================================================================

func must(err error, ctx string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] %s: %v\n", ctx, err)
		os.Exit(1)
	}
}

func check(cond bool, msg string) {
	if !cond {
		fmt.Fprintf(os.Stderr, "[FAIL] assertion failed: %s\n", msg)
		os.Exit(1)
	}
}

func cleanupDB(base string) {
	matches, _ := filepath.Glob(base + "*")
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

func main() {
	sql.Register("mvcc_sqlite", &mvccDriver{})

	dbPath := fmt.Sprintf("/tmp/mvcc_drv_go_%d.db", os.Getpid())
	cleanupDB(dbPath)
	defer cleanupDB(dbPath)

	db, err := sql.Open("mvcc_sqlite", dbPath)
	must(err, "sql.Open")
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)

	// 1. Schema via db.Exec
	_, err = db.Exec(`
		CREATE TABLE products (
			id INTEGER PRIMARY KEY,
			sku TEXT NOT NULL UNIQUE,
			price REAL,
			note TEXT,
			raw BLOB,
			meta TEXT
		);
		CREATE TABLE events (
			id INTEGER PRIMARY KEY,
			cat TEXT NOT NULL,
			score INTEGER NOT NULL
		);
	`)
	must(err, "create tables")

	// 2. db.Prepare + all 5 SQLite types (NULL, int64, float64, string, []byte w/ NUL) + sql.Named
	rawBlob := []byte{0x00, 0x11, 0x22, 0x00, 0xFE, 0xFF, 0x00}
	insStmt, err := db.Prepare("INSERT INTO products (id, sku, price, note, raw, meta) VALUES (:id, :sku, :price, :note, :raw, :meta);")
	must(err, "db.Prepare insert")
	res, err := insStmt.Exec(
		sql.Named("id", int64(1)),
		sql.Named("sku", "SKU-001"),
		sql.Named("price", 42.75),
		sql.Named("note", nil),
		sql.Named("raw", rawBlob),
		sql.Named("meta", `{"dept":"tools","rating":5}`),
	)
	must(err, "insert row 1")
	ra, err := res.RowsAffected()
	must(err, "RowsAffected")
	check(ra == 1, fmt.Sprintf("expected RowsAffected=1, got %d", ra))
	lid, err := res.LastInsertId()
	must(err, "LastInsertId")
	check(lid == 1, fmt.Sprintf("expected LastInsertId=1, got %d", lid))
	must(insStmt.Close(), "close insStmt")

	// Scan all 5 types back via db.QueryRow
	var (
		gotID    int64
		gotSKU   string
		gotPrice sql.NullFloat64
		gotNote  sql.NullString
		gotRaw   []byte
		gotDept  string
	)
	err = db.QueryRow(
		"SELECT id, sku, price, note, raw, meta ->> '$.dept' FROM products WHERE id = ?;",
		int64(1),
	).Scan(&gotID, &gotSKU, &gotPrice, &gotNote, &gotRaw, &gotDept)
	must(err, "QueryRow all 5 types")
	check(gotID == 1 && gotSKU == "SKU-001", "id/sku mismatch")
	check(gotPrice.Valid && math.Abs(gotPrice.Float64-42.75) < 1e-9, "price mismatch")
	check(!gotNote.Valid, "expected NULL note")
	check(bytes.Equal(gotRaw, rawBlob), "blob w/ NUL mismatch")
	check(gotDept == "tools", fmt.Sprintf("JSON1 ->> mismatch: %q", gotDept))

	// 3. UPSERT + RETURNING + JSON1 -> / ->>
	var upSKU string
	var upPrice float64
	var upRating string
	var upMetaRaw string
	err = db.QueryRow(`
		INSERT INTO products (id, sku, price, note, raw, meta)
		VALUES (1, 'SKU-001-V2', 10.25, 'updated', ?, '{"dept":"tools","rating":9}')
		ON CONFLICT(id) DO UPDATE SET
			sku = excluded.sku,
			price = products.price + excluded.price,
			note = excluded.note,
			meta = excluded.meta
		RETURNING sku, price, meta ->> '$.rating', meta -> '$.dept';
	`, rawBlob).Scan(&upSKU, &upPrice, &upRating, &upMetaRaw)
	must(err, "UPSERT RETURNING")
	check(upSKU == "SKU-001-V2" && math.Abs(upPrice-53.0) < 1e-9 && upRating == "9" && upMetaRaw == `"tools"`,
		fmt.Sprintf("UPSERT RETURNING mismatch: %q %v %q %q", upSKU, upPrice, upRating, upMetaRaw))

	// 4. db.Begin / tx.Rollback AND tx.Commit
	tx1, err := db.Begin()
	must(err, "Begin rollback tx")
	_, err = tx1.Exec("INSERT INTO products (id, sku, price) VALUES (99, 'TEMP-ROLLBACK', 1.0);")
	must(err, "tx1 insert")
	must(tx1.Rollback(), "tx1 rollback")

	var cnt int64
	must(db.QueryRow("SELECT COUNT(*) FROM products;").Scan(&cnt), "count after rollback")
	check(cnt == 1, fmt.Sprintf("expected 1 product after rollback, got %d", cnt))

	// Commit 600 rows inside a transaction
	tx2, err := db.Begin()
	must(err, "Begin commit tx")
	evIns, err := tx2.Prepare("INSERT INTO events (id, cat, score) VALUES (?, ?, ?);")
	must(err, "tx2 prepare")
	cats := []string{"alpha", "beta", "gamma"}
	for i := int64(1); i <= 600; i++ {
		_, err = evIns.Exec(i, cats[(i-1)%3], i*2)
		must(err, "insert event")
	}
	must(evIns.Close(), "close evIns")
	must(tx2.Commit(), "tx2 commit")

	// 5. Window functions
	wRows, err := db.Query(`
		SELECT id, cat, score,
		       ROW_NUMBER() OVER (PARTITION BY cat ORDER BY id) AS rn,
		       SUM(score) OVER (PARTITION BY cat ORDER BY id) AS running
		FROM events WHERE id <= 6 ORDER BY cat, id;
	`)
	must(err, "window query")
	type winRec struct {
		id, score, rn, running int64
		cat                    string
	}
	var gotWin []winRec
	for wRows.Next() {
		var r winRec
		must(wRows.Scan(&r.id, &r.cat, &r.score, &r.rn, &r.running), "scan win row")
		gotWin = append(gotWin, r)
	}
	must(wRows.Err(), "win rows err")
	must(wRows.Close(), "win rows close")
	expectedWin := []winRec{
		{1, 2, 1, 2, "alpha"},
		{4, 8, 2, 10, "alpha"},
		{2, 4, 1, 4, "beta"},
		{5, 10, 2, 14, "beta"},
		{3, 6, 1, 6, "gamma"},
		{6, 12, 2, 18, "gamma"},
	}
	check(len(gotWin) == len(expectedWin), "window row count mismatch")
	for i := range expectedWin {
		check(gotWin[i] == expectedWin[i], fmt.Sprintf("window mismatch at %d: got %+v want %+v", i, gotWin[i], expectedWin[i]))
	}

	// 6. Streaming 600 rows with early rows.Close()
	sRows, err := db.Query("SELECT id, score FROM events ORDER BY id;")
	must(err, "stream 600 query")
	seen := 0
	for sRows.Next() {
		var eid, esc int64
		must(sRows.Scan(&eid, &esc), "scan stream row")
		seen++
		check(eid == int64(seen) && esc == int64(seen)*2, "stream row value mismatch")
		if seen == 20 {
			break // early close!
		}
	}
	must(sRows.Close(), "early rows.Close()")
	check(seen == 20, "expected 20 streamed rows before early close")

	// 7. Concurrent goroutine reads via database/sql pool (SetMaxOpenConns(4))
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for iter := 0; iter < 15; iter++ {
				var c, total int64
				if e := db.QueryRow("SELECT COUNT(*), SUM(score) FROM events;").Scan(&c, &total); e != nil {
					errCh <- fmt.Errorf("goroutine %d iter %d: %w", gid, iter, e)
					return
				}
				if c != 600 || total != 600*601 {
					errCh <- fmt.Errorf("goroutine %d unexpected (%d, %d)", gid, c, total)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		must(e, "concurrent pool read")
	}

	// 8. Close & cold reopen
	must(db.Close(), "db.Close()")

	db2, err := sql.Open("mvcc_sqlite", dbPath)
	must(err, "cold reopen sql.Open")
	defer db2.Close()

	var c2, sum2 int64
	must(db2.QueryRow("SELECT COUNT(*), SUM(score) FROM events;").Scan(&c2, &sum2), "reopen events check")
	check(c2 == 600 && sum2 == 600*601, fmt.Sprintf("reopen events mismatch: %d %d", c2, sum2))

	var rSKU string
	var rPrice float64
	var rRaw []byte
	must(db2.QueryRow("SELECT sku, price, raw FROM products WHERE id = 1;").Scan(&rSKU, &rPrice, &rRaw), "reopen product check")
	check(rSKU == "SKU-001-V2" && math.Abs(rPrice-53.0) < 1e-9 && bytes.Equal(rRaw, rawBlob), "reopen product mismatch")

	fmt.Println("[PASS] Go cgo database/sql driver (all checks passed)")
}
