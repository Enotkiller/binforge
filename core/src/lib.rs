#![allow(unused_imports)]

pub mod archive;
pub mod codec;
pub mod error;
pub mod pipeline;
pub mod types;
pub mod value;

pub mod prelude {
    pub use crate::error::*;
    pub use crate::types::*;
    pub use crate::value::*;

    pub use log::{debug, error, info, trace, warn};
}

pub fn add(left: u64, right: u64) -> u64 {
    left + right
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let result = add(2, 2);
        assert_eq!(result, 4);
    }
}
