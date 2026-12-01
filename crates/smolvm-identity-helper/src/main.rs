// SPDX-License-Identifier: Apache-2.0
#[cfg(target_os = "linux")]
mod linux;

fn main() {
    #[cfg(target_os = "linux")]
    {
        let result = if std::env::args_os().skip(1).eq([std::ffi::OsStr::new("--prepare-warm")]) {
            linux::prepare_warm()
        } else {
            linux::run()
        };
        if result.is_ok() { return; }
    }
    std::process::exit(1);
}
