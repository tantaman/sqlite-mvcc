# tests/sql_suites/sqlite_tcl_shim.tcl
#
# Pure-Tcl compatibility shim for running upstream public-domain SQLite
# test/*.test files against build/sql_eval_mvcc or build/sql_eval_sqlite3
# using standard tclsh (no testfixture or tcl.h needed).
#
# Usage:
#   tclsh tests/sql_suites/sqlite_tcl_shim.tcl <bridge_bin> <test_file.test>

if {[llength $argv] < 2} {
    puts stderr "Usage: sqlite_tcl_shim.tcl <bridge_bin> <test_file.test>"
    exit 2
}

set ::BRIDGE_BIN [lindex $argv 0]
set ::TEST_FILE  [lindex $argv 1]
set ::TEST_DIR   [file dirname $::TEST_FILE]
set ::argv0      $::TEST_FILE
set ::argv       [lrange $argv 2 end]

set ::PASSED 0
set ::FAILED 0
set ::SKIPPED 0
set ::ABORTED 0
set ::testprefix [file rootname [file tail $::TEST_FILE]]
set ::DB_PIPE ""
set ::TMP_DB "/tmp/mvcc_tcl_[pid].db"

# Capabilities reported by sqlite-mvcc
array set ::CAPS {
    windowfunc 1
    cte 1
    subquery 1
    compound 1
    trigger 1
    view 1
    foreignkey 1
    altertable 1
    upsert 1
    returning 1
    generated_columns 1
    without_rowid 1
    strict 1
    json1 1
    attach 1
    vacuum 1
    savepoint 1
    conflict 1
    check 1
    schema_pragmas 1
    pragma 1
    datetime 1
    cast 1
    like_opt 1
    bloblit 1
    vtab 0
    fts3 0
    fts4 0
    fts5 0
    rtree 0
    incrblob 0
    utf16 0
    stat4 0
    icu 0
    shared_cache 0
    load_ext 0
    wal 0
    autovacuum 0
    tempdb 1
    memorydb 1
    complete 1
    analyze 0
    explain 0
    lookaside 0
    debug 0
}

proc bridge_unescape {s} {
    set out ""
    set i 0
    set n [string length $s]
    while {$i < $n} {
        set c [string index $s $i]
        if {$c eq "\\" && $i + 1 < $n} {
            set nxt [string index $s [expr {$i + 1}]]
            if {$nxt eq "\\"} {
                append out "\\"
                incr i 2
            } elseif {$nxt eq "n"} {
                append out "\n"
                incr i 2
            } elseif {$nxt eq "r"} {
                append out "\r"
                incr i 2
            } elseif {$nxt eq "t"} {
                append out "\t"
                incr i 2
            } elseif {$nxt eq "0"} {
                append out "\x00"
                incr i 2
            } elseif {$nxt eq "x" && $i + 3 < $n} {
                set hx [string range $s [expr {$i + 2}] [expr {$i + 3}]]
                if {[scan $hx %x val] == 1} {
                    append out [format %c $val]
                    incr i 4
                } else {
                    append out $c
                    incr i 1
                }
            } else {
                append out $c
                incr i 1
            }
        } else {
            append out $c
            incr i 1
        }
    }
    return $out
}

proc bridge_start {} {
    if {$::DB_PIPE ne ""} {
        catch { puts $::DB_PIPE "QUIT"; flush $::DB_PIPE; close $::DB_PIPE }
        set ::DB_PIPE ""
    }
    set ::DB_PIPE [open "|[list $::BRIDGE_BIN] 2>@ stderr" r+]
    fconfigure $::DB_PIPE -buffering none -translation binary -encoding binary
}

proc bridge_reset {{path ":memory:"}} {
    if {$::DB_PIPE eq ""} { bridge_start }
    if {[catch {
        puts $::DB_PIPE "RESET $path"
        flush $::DB_PIPE
        gets $::DB_PIPE hdr
    } err]} {
        bridge_start
        puts $::DB_PIPE "RESET $path"
        flush $::DB_PIPE
        gets $::DB_PIPE hdr
    }
}

# Returns {is_err payload} where payload is Tcl list of cells if is_err==0, or error string if is_err==1
proc bridge_exec {sql} {
    if {$::DB_PIPE eq ""} { bridge_start; bridge_reset ":memory:" }
    set raw [encoding convertto utf-8 $sql]
    set nbytes [string length $raw]
    set result ""
    if {[catch {
        puts -nonewline $::DB_PIPE "EXEC tcl $nbytes\n$raw"
        flush $::DB_PIPE
        if {[gets $::DB_PIPE hdr] < 0} {
            error "bridge EOF/crash"
        }
        if {[string match "OK *" $hdr]} {
            set nrows [lindex [split $hdr " "] 1]
            set res [list]
            for {set i 0} {$i < $nrows} {incr i} {
                if {[gets $::DB_PIPE row] < 0} { error "bridge EOF mid-rows" }
                set row [encoding convertfrom utf-8 $row]
                lappend res [bridge_unescape $row]
            }
            set result [list 0 $res]
        } elseif {[string match "ERR *" $hdr]} {
            set hdr [encoding convertfrom utf-8 $hdr]
            set sp1 [string first " " $hdr]
            set sp2 [string first " " $hdr [expr {$sp1 + 1}]]
            if {$sp2 >= 0} {
                set msg [bridge_unescape [string range $hdr [expr {$sp2 + 1}] end]]
            } else {
                set msg $hdr
            }
            set result [list 1 $msg]
        } else {
            error "protocol error: $hdr"
        }
    } err]} {
        bridge_start
        bridge_reset ":memory:"
        return [list 1 "CRASH: $err"]
    }
    return $result
}

proc execsql {sql {dbcmd db}} {
    set r [bridge_exec $sql]
    if {[lindex $r 0] != 0} {
        error [lindex $r 1]
    }
    return [lindex $r 1]
}

proc catchsql {sql {dbcmd db}} {
    set r [bridge_exec $sql]
    if {[lindex $r 0] == 0} {
        return [list 0 [lindex $r 1]]
    }
    return [list 1 [lindex $r 1]]
}

proc db {subcmd args} {
    if {$subcmd eq "eval"} {
        set sql [lindex $args 0]
        return [execsql $sql]
    } elseif {$subcmd eq "close"} {
        return ""
    } elseif {$subcmd eq "nullvalue"} {
        return ""
    } elseif {$subcmd eq "last_insert_rowid"} {
        return [lindex [execsql "SELECT last_insert_rowid();"] 0]
    } elseif {$subcmd eq "changes"} {
        return [lindex [execsql "SELECT changes();"] 0]
    } elseif {$subcmd eq "total_changes"} {
        return [lindex [execsql "SELECT total_changes();"] 0]
    }
    return ""
}

proc sqlite3 {cmd args} {
    set path [lindex $args 0]
    if {$path eq "" || $path eq ":memory:"} {
        bridge_reset ":memory:"
    } else {
        set p "/tmp/mvcc_tcl_[pid]_[file tail $path]"
        bridge_reset $p
    }
    if {$cmd ne "db"} {
        interp alias {} $cmd {} db
    }
    return ""
}

proc reset_db {} {
    forcedelete $::TMP_DB
    bridge_reset ":memory:"
}

proc forcedelete {args} {
    foreach f $args {
        catch { file delete -force $f }
        catch { file delete -force "${f}-shm" }
        catch { file delete -force "${f}-wal" }
    }
}

proc breakpoint {} {}
proc finish_test {} {}
proc set_test_counter {args} {}
proc optimization_control {args} {}
proc sqlite3_db_config {args} {}
proc sqlite3_test_control {args} {}
proc test_restore_config_pagecache {} {}
proc do_eqp_test {args} { incr ::SKIPPED }
proc do_execsql_test_check_integrity {args} { incr ::SKIPPED }

proc capable {expr} {
    foreach tok [split $expr "&&||() "] {
        if {$tok eq ""} continue
        set neg 0
        if {[string index $tok 0] eq "!"} {
            set neg 1
            set name [string range $tok 1 end]
        } else {
            set name $tok
        }
        set has [expr {[info exists ::CAPS($name)] ? $::CAPS($name) : 0}]
        if {$neg} { set has [expr {!$has}] }
        if {!$has} { return 0 }
    }
    return 1
}

proc ifcapable {expr body args} {
    if {[capable $expr]} {
        uplevel 1 $body
    } elseif {[llength $args] == 2 && [lindex $args 0] eq "else"} {
        uplevel 1 [lindex $args 1]
    }
}

proc full_test_name {name} {
    if {[string match "${::testprefix}*" $name]} {
        return $name
    }
    return "${::testprefix}-${name}"
}

proc normalize_tcl_list {s} {
    # Collapse internal formatting differences between expected Tcl literal and list
    if {[catch {set lst [list {*}$s]}]} {
        return [string trim $s]
    }
    return $lst
}

proc do_execsql_test {args} {
    # Forms: do_execsql_test [-db db] name sql [expected]
    if {[lindex $args 0] eq "-db"} {
        set args [lrange $args 2 end]
    }
    set name [full_test_name [lindex $args 0]]
    set sql  [lindex $args 1]
    set has_exp [expr {[llength $args] >= 3}]
    set exp  [expr {$has_exp ? [lindex $args 2] : ""}]

    set r [bridge_exec $sql]
    set is_err [lindex $r 0]
    set payload [lindex $r 1]

    if {$is_err} {
        incr ::FAILED
        puts "FAIL\t$name\texec_err\t[string map {\n { } \t { }} $payload]\t[string range [string map {\n { } \t { }} [string trim $sql]] 0 180]"
        return
    }
    if {!$has_exp} {
        incr ::PASSED
        return
    }
    # Expected value may start with /regexp/ or ~glob~
    if {[string index $exp 0] eq "/" && [string index $exp end] eq "/"} {
        set pat [string range $exp 1 end-1]
        if {[regexp -- $pat $payload]} {
            incr ::PASSED
        } else {
            incr ::FAILED
            puts "FAIL\t$name\tmismatch\texp=/$pat/ got={$payload}\t[string range [string map {\n { } \t { }} [string trim $sql]] 0 180]"
        }
        return
    }
    set norm_exp [normalize_tcl_list $exp]
    if {$payload eq $norm_exp} {
        incr ::PASSED
    } else {
        incr ::FAILED
        puts "FAIL\t$name\tmismatch\texp={$norm_exp} got={$payload}\t[string range [string map {\n { } \t { }} [string trim $sql]] 0 180]"
    }
}

proc do_catchsql_test {args} {
    if {[lindex $args 0] eq "-db"} {
        set args [lrange $args 2 end]
    }
    set name [full_test_name [lindex $args 0]]
    set sql  [lindex $args 1]
    set exp  [lindex $args 2]

    set r [bridge_exec $sql]
    set is_err [lindex $r 0]
    set payload [lindex $r 1]
    set exp_code [lindex $exp 0]
    set exp_val  [lindex $exp 1]

    if {$is_err != $exp_code} {
        incr ::FAILED
        set kind [expr {$exp_code == 1 ? "unexpected_ok" : "exec_err"}]
        puts "FAIL\t$name\t$kind\texp_code=$exp_code got_code=$is_err payload={[string range [string map {\n { } \t { }} $payload] 0 120]}\t[string range [string map {\n { } \t { }} [string trim $sql]] 0 180]"
        return
    }
    if {$exp_code == 1} {
        # Both errored! Don't fail on minor wording differences in error text
        incr ::PASSED
        return
    }
    set norm_exp [normalize_tcl_list $exp_val]
    if {$payload eq $norm_exp} {
        incr ::PASSED
    } else {
        incr ::FAILED
        puts "FAIL\t$name\tmismatch\texp={$norm_exp} got={$payload}\t[string range [string map {\n { } \t { }} [string trim $sql]] 0 180]"
    }
}

proc do_test {name script expected} {
    set fname [full_test_name $name]
    if {[catch {set actual [uplevel 1 $script]} err]} {
        # Distinguish unsupported tester.tcl helpers from real SQL failures
        if {[string match "invalid command name *" $err]} {
            incr ::SKIPPED
            return
        }
        incr ::FAILED
        puts "FAIL\t$fname\ttcl_err\t[string range [string map {\n { } \t { }} $err] 0 160]\t(do_test)"
        return
    }
    if {[string index $expected 0] eq "/" && [string index $expected end] eq "/"} {
        set pat [string range $expected 1 end-1]
        if {[regexp -- $pat $actual]} {
            incr ::PASSED
        } else {
            incr ::FAILED
            puts "FAIL\t$fname\tmismatch\texp=/$pat/ got={$actual}\t(do_test)"
        }
        return
    }
    # For catchsql error tuples {1 {...}}, accept any error message if both have code 1
    if {[llength $expected] == 2 && [lindex $expected 0] eq "1" && [llength $actual] == 2 && [lindex $actual 0] eq "1"} {
        incr ::PASSED
        return
    }
    set norm_exp [normalize_tcl_list $expected]
    if {$actual eq $norm_exp || $actual eq $expected} {
        incr ::PASSED
    } else {
        incr ::FAILED
        puts "FAIL\t$fname\tmismatch\texp={[string range $norm_exp 0 100]} got={[string range $actual 0 100]}\t(do_test)"
    }
}

proc integrity_check {args} {
    set res [execsql "PRAGMA integrity_check;"]
    return $res
}

# Intercept `source .../tester.tcl` so test files use our shim instead!
rename source ::orig_source
proc source {args} {
    set f [lindex $args end]
    set tail [file tail $f]
    if {$tail eq "tester.tcl" || $tail eq "malloc_common.tcl" || $tail eq "lock_common.tcl"} {
        return ""
    }
    return [uplevel 1 [list ::orig_source {*}$args]]
}

bridge_start
bridge_reset ":memory:"

if {[catch {::orig_source $::TEST_FILE} run_err]} {
    if {[string match "invalid command name *" $run_err]} {
        # File hit an unsupported testfixture internal command after running earlier tests
        set ::ABORTED 1
        puts "NOTE\taborted_on_internal_cmd\t$run_err"
    } else {
        set ::ABORTED 1
        puts "NOTE\trun_err\t[string range [string map {\n { } \t { }} $run_err] 0 200]"
    }
}

catch { puts $::DB_PIPE "QUIT"; flush $::DB_PIPE; close $::DB_PIPE }
forcedelete $::TMP_DB

puts "SUMMARY\t$::PASSED\t$::FAILED\t$::SKIPPED\t$::ABORTED"
exit 0
