//! Domain names by the public suffix list, so `cdn.app.example.co.uk` is
//! known to belong to `example.co.uk`.

/// The registrable domain `name` belongs to (`example.co.uk` for
/// `cdn.example.co.uk`), lowercased. None for a bare suffix or an IP.
pub fn registrable(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    psl::domain_str(&name).map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_part_suffixes_are_suffixes() {
        assert_eq!(
            registrable("www.google.co.uk").as_deref(),
            Some("google.co.uk")
        );
        assert_eq!(
            registrable("CDN.NewPhish.com.").as_deref(),
            Some("newphish.com")
        );
        assert_eq!(registrable("apple.com.cn").as_deref(), Some("apple.com.cn"));
        assert_eq!(registrable("co.uk"), None);
    }
}
