//! A headless Chrome for rendered crawling: fetched on first use and cached
//! in the catalog ([`install`]), then driven over CDP ([`fs`]).
pub mod fs;
pub mod install;
