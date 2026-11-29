#[allow(unused_imports)]
use log::{debug, error, info, trace, warn};

pub mod archive;
pub mod error;
pub mod format;
pub mod pipeline;
pub mod value;

pub mod prelude {
    pub use crate::format::*;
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
