//! Uses a caller-supplied `PROTOC` if set, otherwise falls back to the
//! vendored `protoc` binary from `protoc-bin-vendored`.
#![allow(unsafe_code)]
#![allow(clippy::expect_used)]

fn main() {
    if std::env::var_os("PROTOC").is_none() {
        let protoc_path = protoc_bin_vendored::protoc_bin_path()
            .expect("protoc-bin-vendored ships a protoc binary for every tier-1 target");
        // Single-threaded build script context.
        unsafe {
            std::env::set_var("PROTOC", protoc_path);
        }
    }
    tonic_build::compile_protos("proto/cip.proto").expect("proto/cip.proto must compile");
}
