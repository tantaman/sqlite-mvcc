//! `dlopen` / `dlsym` / `dlerror`. WebAssembly builds have no dynamic loader, so there
//! every load fails and callers report the library as missing.

#[cfg(not(target_family = "wasm"))]
mod imp {
    use std::os::raw::{c_char, c_int, c_void};

    extern "C" {
        pub fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        pub fn dlerror() -> *const c_char;
    }
}

#[cfg(target_family = "wasm")]
mod imp {
    use std::os::raw::{c_char, c_int, c_void};

    pub unsafe fn dlopen(_filename: *const c_char, _flag: c_int) -> *mut c_void {
        std::ptr::null_mut()
    }
    pub unsafe fn dlsym(_handle: *mut c_void, _symbol: *const c_char) -> *mut c_void {
        std::ptr::null_mut()
    }
    pub unsafe fn dlerror() -> *const c_char {
        std::ptr::null()
    }
}

pub use imp::{dlerror, dlopen, dlsym};
