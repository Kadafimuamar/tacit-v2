//! Builds both pool S Ziren guests with locked dependencies (the shape of contracts/poolv2/ziren-fri72/host/build.rs).
use zkm_build::{build_program_with_args, BuildArgs};

fn main() {
    build_program_with_args("../relay", BuildArgs { locked: true, ..Default::default() });
    build_program_with_args("../mint", BuildArgs { locked: true, ..Default::default() });
}
