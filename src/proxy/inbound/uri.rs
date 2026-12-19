use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::net::{IpAddr, Ipv6Addr};
use url::Url;

const RFC3986_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(crate) fn encode_uri_component(value: &str) -> String {
    utf8_percent_encode(value, RFC3986_COMPONENT).to_string()
}

pub(crate) struct SubUri {
    url: Url,
}

impl SubUri {
    pub(crate) fn new(scheme: &str, host: &str, port: u16) -> Option<Self> {
        if host.is_empty() {
            return None;
        }
        let mut url = Url::parse(&format!("{scheme}://placeholder")).ok()?;
        // Non-special schemes cause set_host to truncate bare IPv6 at ':', so parse IPs explicitly.
        if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let ip: Ipv6Addr = inner.parse().ok()?;
            url.set_ip_host(IpAddr::V6(ip)).ok()?;
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            url.set_ip_host(ip).ok()?;
        } else if host.contains(':') {
            return None;
        } else {
            url.set_host(Some(host)).ok()?;
        }
        url.set_port(Some(port)).ok()?;
        Some(Self { url })
    }

    pub(crate) fn userinfo(&mut self, value: &str) -> &mut Self {
        // WHATWG USERINFO/FRAGMENT sets leave '%' and non-ASCII unencoded; pre-encoding avoids double-encoding.
        let _ = self.url.set_username(&encode_uri_component(value));
        self
    }

    pub(crate) fn credentials(&mut self, username: &str, password: &str) -> &mut Self {
        let _ = self.url.set_username(&encode_uri_component(username));
        let _ = self.url.set_password(Some(&encode_uri_component(password)));
        self
    }

    pub(crate) fn path(&mut self, path: &str) -> &mut Self {
        self.url.set_path(path);
        self
    }

    pub(crate) fn query(&mut self, key: &str, value: &str) -> &mut Self {
        self.url.query_pairs_mut().append_pair(key, value);
        self
    }

    pub(crate) fn fragment(&mut self, value: &str) -> &mut Self {
        if !value.is_empty() {
            self.url.set_fragment(Some(&encode_uri_component(value)));
        }
        self
    }

    pub(crate) fn finish(self) -> String {
        self.url.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use percent_encoding::percent_decode_str;

    #[test]
    fn encode_uri_component_matches_rfc3986_unreserved() {
        assert_eq!(encode_uri_component("my tag"), "my%20tag");
        assert_eq!(encode_uri_component("a&b=c"), "a%26b%3Dc");
        assert_eq!(encode_uri_component("<tag>"), "%3Ctag%3E");
        assert_eq!(encode_uri_component("100%safe"), "100%25safe");
        assert_eq!(encode_uri_component("a-b.c_d~e"), "a-b.c_d~e");
        assert_eq!(encode_uri_component("cdn.example.com"), "cdn.example.com");
    }

    #[test]
    fn new_handles_valid_and_invalid_hosts() {
        let v4 = SubUri::new("sq", "1.2.3.4", 443).unwrap().finish();
        assert_eq!(v4, "sq://1.2.3.4:443");

        let bare_v6 = SubUri::new("sq", "2001:db8::1", 443).unwrap().finish();
        assert_eq!(bare_v6, "sq://[2001:db8::1]:443");

        let bracket_v6 = SubUri::new("sq", "[2001:db8::1]", 443).unwrap().finish();
        assert_eq!(bracket_v6, "sq://[2001:db8::1]:443");

        let domain = SubUri::new("sq", "cdn.example.com", 8443)
            .unwrap()
            .finish();
        assert_eq!(domain, "sq://cdn.example.com:8443");

        for invalid in ["", "[1.2.3.4]", "bad host", "a/b", "foo:bar"] {
            assert!(
                SubUri::new("sq", invalid, 443).is_none(),
                "expected invalid host to return None: {invalid:?}"
            );
        }
    }

    #[test]
    fn credentials_and_fragment_round_trip_special_chars() {
        let user = "u%1:a@b+c/d";
        let pass = "100%safe:p@ss+word/1";
        let frag = "香港 Node #1 100%";

        let mut uri = SubUri::new("sq", "2001:db8::1", 443).unwrap();
        uri.credentials(user, pass).fragment(frag);
        let built = uri.finish();

        let parsed = Url::parse(&built).unwrap();
        assert_eq!(parsed.scheme(), "sq");
        assert_eq!(parsed.host_str(), Some("[2001:db8::1]"));
        assert_eq!(parsed.port(), Some(443));
        assert_eq!(
            percent_decode_str(parsed.username())
                .decode_utf8()
                .unwrap(),
            user
        );
        assert_eq!(
            percent_decode_str(parsed.password().unwrap())
                .decode_utf8()
                .unwrap(),
            pass
        );
        assert_eq!(
            percent_decode_str(parsed.fragment().unwrap())
                .decode_utf8()
                .unwrap(),
            frag
        );
        assert_eq!(parsed.query(), None);
        assert!(!built.contains('?'));
    }

    #[test]
    fn path_and_query_formatting() {
        let mut with_query = SubUri::new("anytls", "1.2.3.4", 443).unwrap();
        with_query
            .userinfo("pw")
            .path("/")
            .query("a", "1")
            .query("b", "2")
            .fragment("node");
        assert_eq!(with_query.finish(), "anytls://pw@1.2.3.4:443/?a=1&b=2#node");

        let mut without_query = SubUri::new("anytls", "1.2.3.4", 443).unwrap();
        without_query.userinfo("pw").path("/").fragment("node");
        assert_eq!(without_query.finish(), "anytls://pw@1.2.3.4:443/#node");
    }
}
