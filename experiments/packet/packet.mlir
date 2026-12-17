module {
  func.func @process_packet(%ptr: !llvm.ptr, %len: i64, %off: i64) -> i32 {
    %c0 = arith.constant 0 : i64
    %c1 = arith.constant 1 : i64
    %c2 = arith.constant 2 : i64
    %c8 = arith.constant 8 : i64
    %c8_16 = arith.constant 8 : i16
    %magic = arith.constant 170 : i8
    %mark = arith.constant 1 : i8
    %err_magic = arith.constant -1 : i32
    %err_bounds = arith.constant -2 : i32

    %c1_ok = arith.cmpi uge, %len, %c8 : i64
    %lim = arith.subi %len, %c2 : i64
    %c2_ok = arith.cmpi ule, %off, %lim : i64
    %in_bounds = arith.andi %c1_ok, %c2_ok : i1

    %res = scf.if %in_bounds -> (i32) {
      %b0 = llvm.load %ptr : !llvm.ptr -> i8
      %is_magic = arith.cmpi eq, %b0, %magic : i8

      %inner = scf.if %is_magic -> (i32) {
        %p1 = llvm.getelementptr inbounds %ptr[%c1] : (!llvm.ptr, i64) -> !llvm.ptr, i8
        llvm.store %mark, %p1 : i8, !llvm.ptr

        %p_lo = llvm.getelementptr inbounds %ptr[%off] : (!llvm.ptr, i64) -> !llvm.ptr, i8
        %lo8 = llvm.load %p_lo : !llvm.ptr -> i8

        %off1 = arith.addi %off, %c1 : i64
        %p_hi = llvm.getelementptr inbounds %ptr[%off1] : (!llvm.ptr, i64) -> !llvm.ptr, i8
        %hi8 = llvm.load %p_hi : !llvm.ptr -> i8

        %lo16 = arith.extui %lo8 : i8 to i16
        %hi16 = arith.extui %hi8 : i8 to i16
        %hi_sh = arith.shli %hi16, %c8_16 : i16
        %val16 = arith.ori %lo16, %hi_sh : i16
        %val32 = arith.extui %val16 : i16 to i32
        scf.yield %val32 : i32
      } else {
        scf.yield %err_magic : i32
      }
      scf.yield %inner : i32
    } else {
      scf.yield %err_bounds : i32
    }
    return %res : i32
  }
}
