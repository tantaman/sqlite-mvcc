target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

; read-and-mark: ghost n erased; abort lowered to a (tag, value) result
define internal { i1, i16 } @read_and_mark(ptr %pkt, i64 %off) {
entry:
  %b0 = load i8, ptr %pkt, align 1
  %bad = icmp ne i8 %b0, -86
  br i1 %bad, label %abort, label %ok
abort:
  ret { i1, i16 } { i1 true, i16 0 }
ok:
  %p1 = getelementptr i8, ptr %pkt, i64 1
  store i8 1, ptr %p1, align 1
  %plo = getelementptr i8, ptr %pkt, i64 %off
  %lo8 = load i8, ptr %plo, align 1
  %off1 = add i64 %off, 1
  %phi = getelementptr i8, ptr %pkt, i64 %off1
  %hi8 = load i8, ptr %phi, align 1
  %lo16 = zext i8 %lo8 to i16
  %hi16 = zext i8 %hi8 to i16
  %sh = shl i16 %hi16, 8
  %val = or i16 %lo16, %sh
  %r0 = insertvalue { i1, i16 } { i1 false, i16 undef }, i16 %val, 1
  ret { i1, i16 } %r0
}

define i32 @process_packet(ptr %pkt, i64 %len, i64 %off) {
entry:
  %c1 = icmp uge i64 %len, 8
  %lim = sub i64 %len, 2
  %c2 = icmp ule i64 %off, %lim
  %ok = and i1 %c1, %c2
  br i1 %ok, label %call, label %bad_bounds
call:
  %res = call { i1, i16 } @read_and_mark(ptr %pkt, i64 %off)
  %tag = extractvalue { i1, i16 } %res, 0
  br i1 %tag, label %handler, label %cont
cont:
  %v = extractvalue { i1, i16 } %res, 1
  %r = zext i16 %v to i32
  ret i32 %r
handler:
  ret i32 -1
bad_bounds:
  ret i32 -2
}
