target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

define i32 @process_packet(ptr %pkt, i64 %len, i64 %off) {
entry:
  %c1 = icmp uge i64 %len, 8
  %lim = sub i64 %len, 2
  %c2 = icmp ule i64 %off, %lim
  %ok = and i1 %c1, %c2
  br i1 %ok, label %body, label %bad_bounds
body:
  %b0 = load i8, ptr %pkt, align 1
  %is_magic = icmp eq i8 %b0, -86
  br i1 %is_magic, label %good, label %bad_magic
good:
  %p1 = getelementptr inbounds i8, ptr %pkt, i64 1
  store i8 1, ptr %p1, align 1
  %plo = getelementptr inbounds i8, ptr %pkt, i64 %off
  %lo8 = load i8, ptr %plo, align 1
  %off1 = add i64 %off, 1
  %phi = getelementptr inbounds i8, ptr %pkt, i64 %off1
  %hi8 = load i8, ptr %phi, align 1
  %lo16 = zext i8 %lo8 to i16
  %hi16 = zext i8 %hi8 to i16
  %sh = shl i16 %hi16, 8
  %val = or i16 %lo16, %sh
  %r = zext i16 %val to i32
  ret i32 %r
bad_magic:
  ret i32 -1
bad_bounds:
  ret i32 -2
}
