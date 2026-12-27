//! Builds the slow-mode guest program (`../guest`) for Ziren.
use zkm_build::{build_program_with_args, BuildArgs};

fn main() {
    build_program_with_args("../guest", BuildArgs { locked: true, ..Default::default() });
}
