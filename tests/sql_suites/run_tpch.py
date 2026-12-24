#!/usr/bin/env python3
"""
TPC-H 22-Query Differential Correctness Suite for sqlite-mvcc vs SQLite 3.54.1.

Generates a deterministic small-scale synthetic TPC-H database (all 8 tables
with realistic foreign keys, dates, segments, statuses, and indexes) and runs
all 22 standard TPC-H queries against both build/sql_eval_mvcc and
build/sql_eval_sqlite3, comparing exact typed results (with float epsilon
tolerance 1e-6 for floating-point aggregates).
"""

import math
import os
import random
import sys
import time
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(__file__))
from run_turso_sqltests import BridgeClient, BRIDGE_MVCC, BRIDGE_SQLITE

SCHEMA_SQL = """
CREATE TABLE region (
    r_regionkey INTEGER PRIMARY KEY,
    r_name TEXT NOT NULL,
    r_comment TEXT
);
CREATE TABLE nation (
    n_nationkey INTEGER PRIMARY KEY,
    n_name TEXT NOT NULL,
    n_regionkey INTEGER NOT NULL REFERENCES region(r_regionkey),
    n_comment TEXT
);
CREATE TABLE part (
    p_partkey INTEGER PRIMARY KEY,
    p_name TEXT NOT NULL,
    p_mfgr TEXT NOT NULL,
    p_brand TEXT NOT NULL,
    p_type TEXT NOT NULL,
    p_size INTEGER NOT NULL,
    p_container TEXT NOT NULL,
    p_retailprice REAL NOT NULL,
    p_comment TEXT
);
CREATE TABLE supplier (
    s_suppkey INTEGER PRIMARY KEY,
    s_name TEXT NOT NULL,
    s_address TEXT NOT NULL,
    s_nationkey INTEGER NOT NULL REFERENCES nation(n_nationkey),
    s_phone TEXT NOT NULL,
    s_acctbal REAL NOT NULL,
    s_comment TEXT
);
CREATE TABLE partsupp (
    ps_partkey INTEGER NOT NULL REFERENCES part(p_partkey),
    ps_suppkey INTEGER NOT NULL REFERENCES supplier(s_suppkey),
    ps_availqty INTEGER NOT NULL,
    ps_supplycost REAL NOT NULL,
    ps_comment TEXT,
    PRIMARY KEY (ps_partkey, ps_suppkey)
);
CREATE TABLE customer (
    c_custkey INTEGER PRIMARY KEY,
    c_name TEXT NOT NULL,
    c_address TEXT NOT NULL,
    c_nationkey INTEGER NOT NULL REFERENCES nation(n_nationkey),
    c_phone TEXT NOT NULL,
    c_acctbal REAL NOT NULL,
    c_mktsegment TEXT NOT NULL,
    c_comment TEXT
);
CREATE TABLE orders (
    o_orderkey INTEGER PRIMARY KEY,
    o_custkey INTEGER NOT NULL REFERENCES customer(c_custkey),
    o_orderstatus TEXT NOT NULL,
    o_totalprice REAL NOT NULL,
    o_orderdate TEXT NOT NULL,
    o_orderpriority TEXT NOT NULL,
    o_clerk TEXT NOT NULL,
    o_shippriority INTEGER NOT NULL,
    o_comment TEXT
);
CREATE TABLE lineitem (
    l_orderkey INTEGER NOT NULL REFERENCES orders(o_orderkey),
    l_partkey INTEGER NOT NULL REFERENCES part(p_partkey),
    l_suppkey INTEGER NOT NULL REFERENCES supplier(s_suppkey),
    l_linenumber INTEGER NOT NULL,
    l_quantity REAL NOT NULL,
    l_extendedprice REAL NOT NULL,
    l_discount REAL NOT NULL,
    l_tax REAL NOT NULL,
    l_returnflag TEXT NOT NULL,
    l_linestatus TEXT NOT NULL,
    l_shipdate TEXT NOT NULL,
    l_commitdate TEXT NOT NULL,
    l_receiptdate TEXT NOT NULL,
    l_shipinstruct TEXT NOT NULL,
    l_shipmode TEXT NOT NULL,
    l_comment TEXT,
    PRIMARY KEY (l_orderkey, l_linenumber)
);
CREATE INDEX idx_nation_reg ON nation(n_regionkey);
CREATE INDEX idx_supp_nat ON supplier(s_nationkey);
CREATE INDEX idx_cust_nat ON customer(c_nationkey);
CREATE INDEX idx_ord_cust ON orders(o_custkey);
CREATE INDEX idx_ord_date ON orders(o_orderdate);
CREATE INDEX idx_li_part ON lineitem(l_partkey);
CREATE INDEX idx_li_supp ON lineitem(l_suppkey);
CREATE INDEX idx_li_shipdate ON lineitem(l_shipdate);
"""


def generate_data_sql(seed=2026) -> str:
    rng = random.Random(seed)
    stmts = ["BEGIN;"]

    regions = ["AFRICA", "AMERICA", "ASIA", "EUROPE", "MIDDLE EAST"]
    for i, r in enumerate(regions):
        stmts.append(f"INSERT INTO region VALUES ({i}, '{r}', 'region {i}');")

    nations = [
        (0, "ALGERIA", 0), (1, "ARGENTINA", 1), (2, "BRAZIL", 1), (3, "CANADA", 1),
        (4, "EGYPT", 4), (5, "ETHIOPIA", 0), (6, "FRANCE", 3), (7, "GERMANY", 3),
        (8, "INDIA", 2), (9, "INDONESIA", 2), (10, "JAPAN", 2), (11, "UNITED STATES", 1),
    ]
    for nk, nm, rk in nations:
        stmts.append(f"INSERT INTO nation VALUES ({nk}, '{nm}', {rk}, 'nation {nm}');")

    types = ["STANDARD ANODIZED BRASS", "SMALL POLISHED COPPER", "MEDIUM BURNISHED STEEL", "LARGE BRUSHED NICKEL"]
    containers = ["SM CASE", "SM BOX", "SM PACK", "SM PKG", "MED BAG", "MED BOX", "MED PKG", "MED PACK", "LG CASE", "LG BOX", "LG PACK", "LG PKG"]
    brands = ["Brand#12", "Brand#23", "Brand#34", "Brand#45"]
    colors = ["green", "red", "blue", "yellow", "forest"]
    for pk in range(1, 61):
        nm = f"{rng.choice(colors)} part {pk}"
        mfgr = f"Manufacturer#{1 + pk % 5}"
        br = brands[pk % len(brands)]
        tp = types[pk % len(types)]
        sz = [1, 3, 9, 14, 15, 19, 23, 36, 45, 49][pk % 10]
        ct = containers[pk % len(containers)]
        rp = round(900.0 + pk * 3.5, 2)
        stmts.append(
            f"INSERT INTO part VALUES ({pk}, '{nm}', '{mfgr}', '{br}', '{tp}', {sz}, '{ct}', {rp}, 'part {pk}');"
        )

    for sk in range(1, 21):
        nk = nations[sk % len(nations)][0]
        bal = round(rng.uniform(-500.0, 5000.0), 2)
        cmt = "Customer Complaints" if sk == 5 else f"regular supplier {sk}"
        stmts.append(
            f"INSERT INTO supplier VALUES ({sk}, 'Supplier#{sk:04d}', 'addr {sk}', {nk}, '13-555-{sk:04d}', {bal}, '{cmt}');"
        )

    for pk in range(1, 61):
        for k in range(3):
            sk = 1 + ((pk + k * 7) % 20)
            qty = rng.randint(5, 500)
            cost = round(rng.uniform(10.0, 300.0), 2)
            stmts.append(f"INSERT INTO partsupp VALUES ({pk}, {sk}, {qty}, {cost}, 'ps {pk}-{sk}');")

    segs = ["AUTOMOBILE", "BUILDING", "FURNITURE", "HOUSEHOLD", "MACHINERY"]
    ccodes = ["13", "31", "23", "29", "30", "18", "17", "25"]
    for ck in range(1, 41):
        nk = nations[ck % len(nations)][0]
        bal = round(rng.uniform(-200.0, 8000.0), 2)
        ph = f"{ccodes[ck % len(ccodes)]}-123-{ck:04d}"
        seg = segs[ck % len(segs)]
        stmts.append(
            f"INSERT INTO customer VALUES ({ck}, 'Customer#{ck:04d}', 'caddr {ck}', {nk}, '{ph}', {bal}, '{seg}', 'cust {ck}');"
        )

    prios = ["1-URGENT", "2-HIGH", "3-MEDIUM", "4-NOT SPECIFIED", "5-LOW"]
    modes = ["AIR", "AIR REG", "MAIL", "SHIP", "TRUCK", "RAIL", "FOB"]
    instrs = ["DELIVER IN PERSON", "COLLECT COD", "NONE", "TAKE BACK RETURN"]
    base_d = date(1992, 1, 1)

    for ok in range(1, 161):
        ck = 1 + (ok % 35)  # leave customers 36..40 with no orders for Q13/Q22
        od = base_d + timedelta(days=rng.randint(0, 2300))
        ost = rng.choice(["F", "O", "P"])
        pr = prios[ok % len(prios)]
        cmt = "special requests" if ok % 11 == 0 else f"normal order {ok}"
        nlines = rng.randint(1, 4)
        tot = 0.0
        li_rows = []
        for ln in range(1, nlines + 1):
            pk = 1 + rng.randint(0, 59)
            sk = 1 + ((pk + rng.randint(0, 2) * 7) % 20)
            qty = float(rng.randint(1, 50))
            ep = round(qty * (100.0 + pk * 2.0), 2)
            disc = round(rng.choice([0.0, 0.02, 0.05, 0.06, 0.07, 0.10]), 2)
            tax = round(rng.choice([0.0, 0.04, 0.08]), 2)
            tot += ep * (1.0 - disc) * (1.0 + tax)
            sd = od + timedelta(days=rng.randint(1, 90))
            cd = od + timedelta(days=rng.randint(15, 75))
            rd = sd + timedelta(days=rng.randint(1, 30))
            rf = "R" if sd < date(1995, 6, 17) else "N"
            ls = "F" if sd < date(1995, 6, 17) else "O"
            ins = instrs[(ok + ln) % len(instrs)]
            md = modes[(ok + ln) % len(modes)]
            li_rows.append(
                f"INSERT INTO lineitem VALUES ({ok}, {pk}, {sk}, {ln}, {qty}, {ep}, {disc}, {tax}, "
                f"'{rf}', '{ls}', '{sd.isoformat()}', '{cd.isoformat()}', '{rd.isoformat()}', '{ins}', '{md}', 'li');"
            )
        stmts.append(
            f"INSERT INTO orders VALUES ({ok}, {ck}, '{ost}', {round(tot, 2)}, '{od.isoformat()}', "
            f"'{pr}', 'Clerk#{ok % 10:04d}', 0, '{cmt}');"
        )
        stmts.extend(li_rows)

    # Ensure Q05 (ASIA 1994 same-nation cust & supp) and Q21 (GERMANY multi-supplier late order)
    # always have matching non-empty rows so no query passes vacuously.
    # Nation 8 is INDIA (region 2 = ASIA); cust 8 has nation 8, supp 8 has nation 8.
    stmts.append("INSERT INTO orders VALUES (9001, 8, 'F', 1200.0, '1994-05-10', '1-URGENT', 'Clerk#0001', 0, 'q05');")
    stmts.append("INSERT INTO lineitem VALUES (9001, 1, 8, 1, 10.0, 1200.0, 0.05, 0.04, 'R', 'F', '1994-06-01', '1994-06-10', '1994-06-05', 'NONE', 'SHIP', 'q05');")
    # Nation 7 is GERMANY; supp 7 has nation 7, supp 6 is another supplier on same order on-time.
    stmts.append("INSERT INTO orders VALUES (9002, 7, 'F', 2400.0, '1994-08-10', '2-HIGH', 'Clerk#0002', 0, 'q21');")
    stmts.append("INSERT INTO lineitem VALUES (9002, 2, 7, 1, 12.0, 1400.0, 0.02, 0.04, 'R', 'F', '1994-08-20', '1994-08-25', '1994-09-05', 'NONE', 'AIR', 'q21-late');")
    stmts.append("INSERT INTO lineitem VALUES (9002, 3, 6, 2, 8.0, 1000.0, 0.02, 0.04, 'R', 'F', '1994-08-18', '1994-09-01', '1994-08-22', 'NONE', 'AIR', 'q21-ontime');")

    stmts.append("COMMIT;")
    return "\n".join(stmts)


TPCH_QUERIES = [
    ("Q01", """
        SELECT l_returnflag, l_linestatus,
               SUM(l_quantity) AS sum_qty,
               SUM(l_extendedprice) AS sum_base_price,
               SUM(l_extendedprice * (1 - l_discount)) AS sum_disc_price,
               SUM(l_extendedprice * (1 - l_discount) * (1 + l_tax)) AS sum_charge,
               AVG(l_quantity) AS avg_qty,
               AVG(l_extendedprice) AS avg_price,
               AVG(l_discount) AS avg_disc,
               COUNT(*) AS count_order
        FROM lineitem
        WHERE l_shipdate <= '1998-09-02'
        GROUP BY l_returnflag, l_linestatus
        ORDER BY l_returnflag, l_linestatus;
    """),
    ("Q02", """
        SELECT s_acctbal, s_name, n_name, p_partkey, p_mfgr, s_address, s_phone, s_comment
        FROM part, supplier, partsupp, nation, region
        WHERE p_partkey = ps_partkey
          AND s_suppkey = ps_suppkey
          AND p_size = 15
          AND p_type LIKE '%BRASS'
          AND s_nationkey = n_nationkey
          AND n_regionkey = r_regionkey
          AND r_name = 'EUROPE'
          AND ps_supplycost = (
              SELECT MIN(ps_supplycost)
              FROM partsupp, supplier, nation, region
              WHERE p_partkey = ps_partkey
                AND s_suppkey = ps_suppkey
                AND s_nationkey = n_nationkey
                AND n_regionkey = r_regionkey
                AND r_name = 'EUROPE'
          )
        ORDER BY s_acctbal DESC, n_name, s_name, p_partkey
        LIMIT 100;
    """),
    ("Q03", """
        SELECT l_orderkey,
               SUM(l_extendedprice * (1 - l_discount)) AS revenue,
               o_orderdate, o_shippriority
        FROM customer, orders, lineitem
        WHERE c_mktsegment = 'BUILDING'
          AND c_custkey = o_custkey
          AND l_orderkey = o_orderkey
          AND o_orderdate < '1995-03-15'
          AND l_shipdate > '1995-03-15'
        GROUP BY l_orderkey, o_orderdate, o_shippriority
        ORDER BY revenue DESC, o_orderdate, l_orderkey
        LIMIT 10;
    """),
    ("Q04", """
        SELECT o_orderpriority, COUNT(*) AS order_count
        FROM orders
        WHERE o_orderdate >= '1993-07-01'
          AND o_orderdate < '1993-10-01'
          AND EXISTS (
              SELECT * FROM lineitem
              WHERE l_orderkey = o_orderkey
                AND l_commitdate < l_receiptdate
          )
        GROUP BY o_orderpriority
        ORDER BY o_orderpriority;
    """),
    ("Q05", """
        SELECT n_name, SUM(l_extendedprice * (1 - l_discount)) AS revenue
        FROM customer, orders, lineitem, supplier, nation, region
        WHERE c_custkey = o_custkey
          AND l_orderkey = o_orderkey
          AND l_suppkey = s_suppkey
          AND c_nationkey = s_nationkey
          AND s_nationkey = n_nationkey
          AND n_regionkey = r_regionkey
          AND r_name = 'ASIA'
          AND o_orderdate >= '1994-01-01'
          AND o_orderdate < '1995-01-01'
        GROUP BY n_name
        ORDER BY revenue DESC, n_name;
    """),
    ("Q06", """
        SELECT SUM(l_extendedprice * l_discount) AS revenue
        FROM lineitem
        WHERE l_shipdate >= '1994-01-01'
          AND l_shipdate < '1995-01-01'
          AND l_discount BETWEEN 0.05 AND 0.07
          AND l_quantity < 24;
    """),
    ("Q07", """
        SELECT supp_nation, cust_nation, l_year, SUM(volume) AS revenue
        FROM (
            SELECT n1.n_name AS supp_nation,
                   n2.n_name AS cust_nation,
                   strftime('%Y', l_shipdate) AS l_year,
                   l_extendedprice * (1 - l_discount) AS volume
            FROM supplier, lineitem, orders, customer, nation n1, nation n2
            WHERE s_suppkey = l_suppkey
              AND o_orderkey = l_orderkey
              AND c_custkey = o_custkey
              AND s_nationkey = n1.n_nationkey
              AND c_nationkey = n2.n_nationkey
              AND ((n1.n_name = 'FRANCE' AND n2.n_name = 'GERMANY')
                OR (n1.n_name = 'GERMANY' AND n2.n_name = 'FRANCE'))
              AND l_shipdate BETWEEN '1995-01-01' AND '1996-12-31'
        ) AS shipping
        GROUP BY supp_nation, cust_nation, l_year
        ORDER BY supp_nation, cust_nation, l_year;
    """),
    ("Q08", """
        SELECT o_year,
               SUM(CASE WHEN nation = 'BRAZIL' THEN volume ELSE 0 END) / SUM(volume) AS mkt_share
        FROM (
            SELECT strftime('%Y', o_orderdate) AS o_year,
                   l_extendedprice * (1 - l_discount) AS volume,
                   n2.n_name AS nation
            FROM part, supplier, lineitem, orders, customer, nation n1, nation n2, region
            WHERE p_partkey = l_partkey
              AND s_suppkey = l_suppkey
              AND l_orderkey = o_orderkey
              AND o_custkey = c_custkey
              AND c_nationkey = n1.n_nationkey
              AND n1.n_regionkey = r_regionkey
              AND r_name = 'AMERICA'
              AND s_nationkey = n2.n_nationkey
              AND o_orderdate BETWEEN '1995-01-01' AND '1996-12-31'
              AND p_type = 'STANDARD ANODIZED BRASS'
        ) AS all_nations
        GROUP BY o_year
        ORDER BY o_year;
    """),
    ("Q09", """
        SELECT nation, o_year, SUM(amount) AS sum_profit
        FROM (
            SELECT n_name AS nation,
                   strftime('%Y', o_orderdate) AS o_year,
                   l_extendedprice * (1 - l_discount) - ps_supplycost * l_quantity AS amount
            FROM part, supplier, lineitem, partsupp, orders, nation
            WHERE s_suppkey = l_suppkey
              AND ps_suppkey = l_suppkey
              AND ps_partkey = l_partkey
              AND p_partkey = l_partkey
              AND o_orderkey = l_orderkey
              AND s_nationkey = n_nationkey
              AND p_name LIKE '%green%'
        ) AS profit
        GROUP BY nation, o_year
        ORDER BY nation, o_year DESC;
    """),
    ("Q10", """
        SELECT c_custkey, c_name,
               SUM(l_extendedprice * (1 - l_discount)) AS revenue,
               c_acctbal, n_name, c_address, c_phone, c_comment
        FROM customer, orders, lineitem, nation
        WHERE c_custkey = o_custkey
          AND l_orderkey = o_orderkey
          AND o_orderdate >= '1993-10-01'
          AND o_orderdate < '1994-01-01'
          AND l_returnflag = 'R'
          AND c_nationkey = n_nationkey
        GROUP BY c_custkey, c_name, c_acctbal, c_phone, n_name, c_address, c_comment
        ORDER BY revenue DESC, c_custkey
        LIMIT 20;
    """),
    ("Q11", """
        SELECT ps_partkey, SUM(ps_supplycost * ps_availqty) AS value
        FROM partsupp, supplier, nation
        WHERE ps_suppkey = s_suppkey
          AND s_nationkey = n_nationkey
          AND n_name = 'GERMANY'
        GROUP BY ps_partkey
        HAVING SUM(ps_supplycost * ps_availqty) > (
            SELECT SUM(ps_supplycost * ps_availqty) * 0.001
            FROM partsupp, supplier, nation
            WHERE ps_suppkey = s_suppkey
              AND s_nationkey = n_nationkey
              AND n_name = 'GERMANY'
        )
        ORDER BY value DESC, ps_partkey;
    """),
    ("Q12", """
        SELECT l_shipmode,
               SUM(CASE WHEN o_orderpriority = '1-URGENT' OR o_orderpriority = '2-HIGH' THEN 1 ELSE 0 END) AS high_line_count,
               SUM(CASE WHEN o_orderpriority <> '1-URGENT' AND o_orderpriority <> '2-HIGH' THEN 1 ELSE 0 END) AS low_line_count
        FROM orders, lineitem
        WHERE o_orderkey = l_orderkey
          AND l_shipmode IN ('MAIL', 'SHIP')
          AND l_commitdate < l_receiptdate
          AND l_shipdate < l_commitdate
          AND l_receiptdate >= '1994-01-01'
          AND l_receiptdate < '1995-01-01'
        GROUP BY l_shipmode
        ORDER BY l_shipmode;
    """),
    ("Q13", """
        SELECT c_count, COUNT(*) AS custdist
        FROM (
            SELECT c_custkey, COUNT(o_orderkey) AS c_count
            FROM customer LEFT OUTER JOIN orders
              ON c_custkey = o_custkey
             AND o_comment NOT LIKE '%special%requests%'
            GROUP BY c_custkey
        ) AS c_orders
        GROUP BY c_count
        ORDER BY custdist DESC, c_count DESC;
    """),
    ("Q14", """
        SELECT 100.00 * SUM(CASE WHEN p_type LIKE 'STANDARD%' THEN l_extendedprice * (1 - l_discount) ELSE 0 END)
               / SUM(l_extendedprice * (1 - l_discount)) AS promo_revenue
        FROM lineitem, part
        WHERE l_partkey = p_partkey
          AND l_shipdate >= '1995-01-01'
          AND l_shipdate < '1996-01-01';
    """),
    ("Q15", """
        CREATE TEMP VIEW revenue0 AS
          SELECT l_suppkey AS supplier_no,
                 SUM(l_extendedprice * (1 - l_discount)) AS total_revenue
          FROM lineitem
          WHERE l_shipdate >= '1995-01-01' AND l_shipdate < '1996-01-01'
          GROUP BY l_suppkey;
        SELECT s_suppkey, s_name, s_address, s_phone, total_revenue
        FROM supplier, revenue0
        WHERE s_suppkey = supplier_no
          AND total_revenue = (SELECT MAX(total_revenue) FROM revenue0)
        ORDER BY s_suppkey;
        DROP VIEW revenue0;
    """),
    ("Q16", """
        SELECT p_brand, p_type, p_size, COUNT(DISTINCT ps_suppkey) AS supplier_cnt
        FROM partsupp, part
        WHERE p_partkey = ps_partkey
          AND p_brand <> 'Brand#45'
          AND p_type NOT LIKE 'MEDIUM POLISHED%'
          AND p_size IN (49, 14, 23, 45, 19, 3, 36, 9)
          AND ps_suppkey NOT IN (
              SELECT s_suppkey FROM supplier WHERE s_comment LIKE '%Customer%Complaints%'
          )
        GROUP BY p_brand, p_type, p_size
        ORDER BY supplier_cnt DESC, p_brand, p_type, p_size;
    """),
    ("Q17", """
        SELECT SUM(l_extendedprice) / 7.0 AS avg_yearly
        FROM lineitem, part
        WHERE p_partkey = l_partkey
          AND p_brand = 'Brand#23'
          AND p_container = 'MED BOX'
          AND l_quantity < (
              SELECT 0.2 * AVG(l_quantity) FROM lineitem WHERE l_partkey = p_partkey
          );
    """),
    ("Q18", """
        SELECT c_name, c_custkey, o_orderkey, o_orderdate, o_totalprice, SUM(l_quantity)
        FROM customer, orders, lineitem
        WHERE o_orderkey IN (
            SELECT l_orderkey FROM lineitem GROUP BY l_orderkey HAVING SUM(l_quantity) > 80
        )
          AND c_custkey = o_custkey
          AND o_orderkey = l_orderkey
        GROUP BY c_name, c_custkey, o_orderkey, o_orderdate, o_totalprice
        ORDER BY o_totalprice DESC, o_orderdate, o_orderkey
        LIMIT 100;
    """),
    ("Q19", """
        SELECT SUM(l_extendedprice * (1 - l_discount)) AS revenue
        FROM lineitem, part
        WHERE (
            p_partkey = l_partkey
            AND p_brand = 'Brand#12'
            AND p_container IN ('SM CASE', 'SM BOX', 'SM PACK', 'SM PKG')
            AND l_quantity >= 1 AND l_quantity <= 11
            AND p_size BETWEEN 1 AND 5
            AND l_shipmode IN ('AIR', 'AIR REG')
            AND l_shipinstruct = 'DELIVER IN PERSON'
        ) OR (
            p_partkey = l_partkey
            AND p_brand = 'Brand#23'
            AND p_container IN ('MED BAG', 'MED BOX', 'MED PKG', 'MED PACK')
            AND l_quantity >= 10 AND l_quantity <= 20
            AND p_size BETWEEN 1 AND 10
            AND l_shipmode IN ('AIR', 'AIR REG')
            AND l_shipinstruct = 'DELIVER IN PERSON'
        ) OR (
            p_partkey = l_partkey
            AND p_brand = 'Brand#34'
            AND p_container IN ('LG CASE', 'LG BOX', 'LG PACK', 'LG PKG')
            AND l_quantity >= 20 AND l_quantity <= 30
            AND p_size BETWEEN 1 AND 15
            AND l_shipmode IN ('AIR', 'AIR REG')
            AND l_shipinstruct = 'DELIVER IN PERSON'
        );
    """),
    ("Q20", """
        SELECT s_name, s_address
        FROM supplier, nation
        WHERE s_suppkey IN (
            SELECT ps_suppkey
            FROM partsupp
            WHERE ps_partkey IN (SELECT p_partkey FROM part WHERE p_name LIKE 'forest%')
              AND ps_availqty > (
                  SELECT 0.5 * SUM(l_quantity)
                  FROM lineitem
                  WHERE l_partkey = ps_partkey
                    AND l_suppkey = ps_suppkey
                    AND l_shipdate >= '1994-01-01'
                    AND l_shipdate < '1995-01-01'
              )
        )
          AND s_nationkey = n_nationkey
          AND n_name = 'CANADA'
        ORDER BY s_name;
    """),
    ("Q21", """
        SELECT s_name, COUNT(*) AS numwait
        FROM supplier, lineitem l1, orders, nation
        WHERE s_suppkey = l1.l_suppkey
          AND o_orderkey = l1.l_orderkey
          AND o_orderstatus = 'F'
          AND l1.l_receiptdate > l1.l_commitdate
          AND EXISTS (
              SELECT * FROM lineitem l2
              WHERE l2.l_orderkey = l1.l_orderkey AND l2.l_suppkey <> l1.l_suppkey
          )
          AND NOT EXISTS (
              SELECT * FROM lineitem l3
              WHERE l3.l_orderkey = l1.l_orderkey
                AND l3.l_suppkey <> l1.l_suppkey
                AND l3.l_receiptdate > l3.l_commitdate
          )
          AND s_nationkey = n_nationkey
          AND n_name = 'GERMANY'
        GROUP BY s_name
        ORDER BY numwait DESC, s_name
        LIMIT 100;
    """),
    ("Q22", """
        SELECT cntrycode, COUNT(*) AS numcust, SUM(c_acctbal) AS totacctbal
        FROM (
            SELECT substr(c_phone, 1, 2) AS cntrycode, c_acctbal
            FROM customer
            WHERE substr(c_phone, 1, 2) IN ('13', '31', '23', '29', '30', '18', '17')
              AND c_acctbal > (
                  SELECT AVG(c_acctbal) FROM customer
                  WHERE c_acctbal > 0.00
                    AND substr(c_phone, 1, 2) IN ('13', '31', '23', '29', '30', '18', '17')
              )
              AND NOT EXISTS (SELECT * FROM orders WHERE o_custkey = c_custkey)
        ) AS custsale
        GROUP BY cntrycode
        ORDER BY cntrycode;
    """),
]


def cells_equal(a: str, b: str) -> bool:
    if a == b:
        return True
    if a.startswith("R:") and b.startswith("R:"):
        try:
            fa, fb = float(a[2:]), float(b[2:])
            return math.isclose(fa, fb, rel_tol=1e-9, abs_tol=1e-6)
        except ValueError:
            return False
    return False


def rows_equal(ra, rb) -> bool:
    if len(ra) != len(rb):
        return False
    for row_a, row_b in zip(ra, rb):
        ca = row_a.split("\t")
        cb = row_b.split("\t")
        if len(ca) != len(cb):
            return False
        if not all(cells_equal(x, y) for x, y in zip(ca, cb)):
            return False
    return True


def main():
    mvcc = BridgeClient(BRIDGE_MVCC)
    sq = BridgeClient(BRIDGE_SQLITE)
    mvcc.reset(":memory:")
    sq.reset(":memory:")

    data_sql = generate_data_sql()
    for label, client in (("sqlite-mvcc", mvcc), ("sqlite3", sq)):
        ok1, _, err1 = client.execute(SCHEMA_SQL, "typed")
        if not ok1:
            sys.exit(f"{label} schema failed: {err1}")
        ok2, _, err2 = client.execute(data_sql, "typed")
        if not ok2:
            sys.exit(f"{label} data load failed: {err2}")

    print("=== TPC-H 22-Query Differential Suite (sqlite-mvcc vs SQLite 3.54.1) ===")
    passed = failed = 0
    t0 = time.monotonic()
    try:
        for qname, qsql in TPCH_QUERIES:
            t_q = time.monotonic()
            m_ok, m_rows, m_err = mvcc.execute(qsql, "typed")
            m_ms = (time.monotonic() - t_q) * 1000.0
            s_ok, s_rows, s_err = sq.execute(qsql, "typed")

            if m_ok and s_ok and rows_equal(m_rows, s_rows):
                passed += 1
                print(f"  PASS  {qname}  ({len(m_rows):3d} rows, {m_ms:5.2f} ms)")
            else:
                failed += 1
                if not m_ok:
                    print(f"  FAIL  {qname}  mvcc ERR: {m_err}  (sqlite3 ok={s_ok}, {len(s_rows)} rows)")
                elif not s_ok:
                    print(f"  FAIL  {qname}  sqlite3 ERR: {s_err}  (mvcc ok={m_ok}, {len(m_rows)} rows)")
                else:
                    print(f"  FAIL  {qname}  MISMATCH: mvcc={len(m_rows)} rows vs sqlite3={len(s_rows)} rows")
                    if m_rows or s_rows:
                        print(f"        mvcc[0]   : {m_rows[0] if m_rows else '<none>'}")
                        print(f"        sqlite3[0]: {s_rows[0] if s_rows else '<none>'}")
    finally:
        mvcc.close()
        sq.close()

    wall = time.monotonic() - t0
    print(f"\n=== TPC-H SUMMARY: {passed}/22 passed, {failed} failed ({wall:.2f}s) ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
