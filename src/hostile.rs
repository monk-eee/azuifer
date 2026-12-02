//! Tooling for tests that feed hostile text to the parsers of untrusted wire input.
//!
//! A parser of request text must answer any input with a value or an error: never panic,
//! recurse until the stack overflows, or take time that grows faster than the input. These
//! helpers build the inputs; each parser's tests decide what a correct answer is.

mod bolero;
mod corpus;
pub(crate) use azuifer_core::hostile_sweep::{on_small_stack, sweep, variants};
pub(crate) use corpus::replay;
