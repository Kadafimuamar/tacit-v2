//! The bridge operator's off-chain tool: Bitcoin blocks and the gate's cross-out log in, witness streams for the relay
//! and mint guests out. See README.md. The deterministic core is `cxfer_core::gate_mirror::GateAssembler`; this crate
//! is the network edges that module leaves out, and it checks every stream it writes through the guests' own functions.

pub mod blocks;
pub mod ethlog;
pub mod mint;
pub mod relay;
pub mod rpc;
pub mod stream;
pub mod util;
