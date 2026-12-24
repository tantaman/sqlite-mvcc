#!/usr/bin/env python3
"""
RFC 8259 JSONTestSuite (nst/JSONTestSuite) differential runner against
build/sql_eval_mvcc and build/sql_eval_sqlite3.

Tests all 318 y_*.json / n_*.json / i_*.json inputs through:
  - json_valid(payload)
  - json(payload)
  - jsonb(payload) -> json(jsonb(payload)) roundtrip
"""

import collections
import glob
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from run_turso_sqltests import BridgeClient, BRIDGE_MVCC, BRIDGE_SQLITE, REPO_ROOT

JSON_DIR = os.path.join(REPO_ROOT, "benchmarks", "upstream", "JSONTestSuite", "test_parsing")


def sql_blob_lit(raw: bytes) -> str:
    return "X'" + raw.hex().upper() + "'"


def main():
    if not os.path.isdir(JSON_DIR):
        sys.exit(f"Missing {JSON_DIR}. Run: bash tests/sql_suites/fetch_upstream.sh json")

    files = sorted(glob.glob(os.path.join(JSON_DIR, "*.json")))
    mvcc = BridgeClient(BRIDGE_MVCC)
    sq = BridgeClient(BRIDGE_SQLITE)
    mvcc.reset(":memory:")
    sq.reset(":memory:")

    t0 = time.monotonic()
    total = 0
    rfc_y_pass = rfc_y_fail = 0
    rfc_n_pass = rfc_n_fail = 0
    diff_valid = []
    diff_json = []
    diff_jsonb = []
    crashes = 0

    try:
        for path in files:
            name = os.path.basename(path)
            kind = name[0]  # 'y', 'n', or 'i'
            with open(path, "rb") as f:
                raw = f.read()
            total += 1

            # Pass UTF-8 text where valid UTF-8, else CAST(X'...' AS TEXT)
            try:
                txt = raw.decode("utf-8")
                if "\x00" in txt:
                    expr = f"CAST({sql_blob_lit(raw)} AS TEXT)"
                else:
                    expr = "'" + txt.replace("'", "''") + "'"
            except UnicodeDecodeError:
                expr = f"CAST({sql_blob_lit(raw)} AS TEXT)"

            # 1. json_valid(x)
            q_val = f"SELECT json_valid({expr});"
            m_ok, m_rows, m_err = mvcc.execute(q_val, "typed")
            s_ok, s_rows, s_err = sq.execute(q_val, "typed")
            if "CRASH:" in m_err:
                crashes += 1

            mv = m_rows[0] if (m_ok and m_rows) else f"ERR:{m_err}"
            sv = s_rows[0] if (s_ok and s_rows) else f"ERR:{s_err}"
            if kind == "y":
                if mv == "I:1": rfc_y_pass += 1
                else: rfc_y_fail += 1
            elif kind == "n":
                if mv == "I:0": rfc_n_pass += 1
                else: rfc_n_fail += 1

            if mv != sv:
                diff_valid.append((name, mv, sv))

            # 2. json(x)
            q_j = f"SELECT json({expr});"
            mj_ok, mj_rows, mj_err = mvcc.execute(q_j, "typed")
            sj_ok, sj_rows, sj_err = sq.execute(q_j, "typed")
            if "CRASH:" in mj_err:
                crashes += 1
            if mj_ok != sj_ok or (mj_ok and mj_rows != sj_rows):
                diff_json.append((name, mj_ok, mj_rows[:1] if mj_ok else mj_err[:60],
                                  sj_ok, sj_rows[:1] if sj_ok else sj_err[:60]))

            # 3. json(jsonb(x)) roundtrip on valid y_ inputs (check semantic JSON equality)
            if kind == "y":
                q_jb = f"SELECT json(jsonb({expr}));"
                mb_ok, mb_rows, mb_err = mvcc.execute(q_jb, "typed")
                sb_ok, sb_rows, sb_err = sq.execute(q_jb, "typed")
                if "CRASH:" in mb_err:
                    crashes += 1
                sem_ok = False
                if mb_ok and sb_ok and mb_rows and sb_rows:
                    if mb_rows == sb_rows:
                        sem_ok = True
                    elif mb_rows[0].startswith("T:") and sb_rows[0].startswith("T:"):
                        try:
                            sem_ok = (json.loads(mb_rows[0][2:]) == json.loads(sb_rows[0][2:]))
                        except Exception:
                            sem_ok = False
                if not sem_ok:
                    diff_jsonb.append((name, mb_ok, mb_rows[:1] if mb_ok else mb_err[:60],
                                       sb_ok, sb_rows[:1] if sb_ok else sb_err[:60]))
    finally:
        mvcc.close()
        sq.close()

    wall = time.monotonic() - t0
    print(f"=== RFC 8259 JSONTestSuite ({total} files in {wall:.2f}s) ===")
    print(f"  RFC y_* (must accept) : {rfc_y_pass}/{rfc_y_pass + rfc_y_fail} accepted")
    print(f"  RFC n_* (must reject) : {rfc_n_pass}/{rfc_n_pass + rfc_n_fail} rejected")
    print(f"  json_valid diffs vs SQLite 3.54.1 : {len(diff_valid)}")
    for name, mv, sv in diff_valid[:20]:
        print(f"    {name:<48s} mvcc={mv} sqlite3={sv}")
    print(f"  json() diffs vs SQLite 3.54.1     : {len(diff_json)}")
    for name, mok, mval, sok, sval in diff_json[:15]:
        print(f"    {name:<48s} mvcc=({mok},{mval}) sqlite3=({sok},{sval})")
    print(f"  json(jsonb()) y_* diffs vs SQLite : {len(diff_jsonb)}")
    for name, mok, mval, sok, sval in diff_jsonb[:15]:
        print(f"    {name:<48s} mvcc=({mok},{mval}) sqlite3=({sok},{sval})")
    print(f"  Crashes: {crashes}")
    ok = (crashes == 0 and rfc_y_fail == 0 and rfc_n_fail == 0 and len(diff_jsonb) == 0)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
