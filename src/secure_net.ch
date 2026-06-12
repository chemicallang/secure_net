public namespace net {

    public struct TlsClient {
        var default_timeout_secs: long;
        var max_response_header_bytes: usize;
        var ca_path: std::string;

        @constructor func constructor() {
            return TlsClient {
                default_timeout_secs = 10,
                max_response_header_bytes = 64u * 1024u,
                ca_path = std::string::make_no_len("/etc/ssl/certs/ca-certificates.crt")
            }
        }

        func https_request(&self, req_builder: &http::RequestBuilder) : std::Result<http::Response, std::string> {
            var host = &req_builder.url.host;
            var port = req_builder.url.port;
            if(port == 0u) { port = 443u }

            var req_data = req_builder.build();

            var response_data : *mut u8 = null;
            var response_len : usize = 0u;

            var ca_str = &self.ca_path;
            var ca_cstr = ca_str.data();
            if(ca_cstr == null || ca_cstr[0] == '\0') { ca_cstr = null }

            var ret = mbedtls::ffi.mbedtls_https_request(
                host.data(), port as u16,
                req_data.data(), req_data.size(),
                &raw mut response_data, &raw mut response_len,
                ca_cstr,
                req_builder.timeout_secs
            );

            if(ret != 0) {
                return std::Result.Err<http::Response, std::string>(std::string::make_no_len("HTTPS request failed"));
            }

            var buf = new io::Buffer();
            buf.append_bytes(response_data, response_len);
            mbedtls::ffi.mbedtls_free_response(response_data);

            var res_opt = http::read_response_incremental(0 as net::Socket, &mut *buf, self.default_timeout_secs, self.max_response_header_bytes);
            if(res_opt is std::Option.None) {
                delete buf;
                return std::Result.Err<http::Response, std::string>(std::string::make_no_len("failed to parse HTTPS response"));
            }

            var res = res_opt.take();
            res.body.owns_buf = true;
            return std::Result.Ok<http::Response, std::string>(res);
        }

        func http_request(&self, req_builder: &http::RequestBuilder) : std::Result<http::Response, std::string> {
            var client = net::Client();
            client.default_timeout_secs = self.default_timeout_secs;
            client.max_response_header_bytes = self.max_response_header_bytes;
            return client.request(req_builder);
        }

        public func request(&self, req_builder: &http::RequestBuilder) : std::Result<http::Response, std::string> {
            if(req_builder.url.scheme.equals_with_len("https", 5)) {
                return self.https_request(req_builder);
            }
            return self.http_request(req_builder);
        }

        public func get(&self, url_str: &std::string_view) : std::Result<http::Response, std::string> {
            var u_opt = http::URL::parse(url_str);
            if(u_opt is std::Option.None) return std::Result.Err<http::Response, std::string>(std::string::make_no_len("invalid URL"));
            var Some(u) = u_opt else unreachable;
            var rb = http::RequestBuilder("GET", std::replace(&mut u, http::URL()));
            rb.timeout(self.default_timeout_secs);
            return self.request(&rb);
        }

        public func post(&self, url_str: &std::string_view, body: &std::string_view, content_type: *char = "text/plain") : std::Result<http::Response, std::string> {
            var u_opt = http::URL::parse(url_str);
            if(u_opt is std::Option.None) return std::Result.Err<http::Response, std::string>(std::string::make_no_len("invalid URL"));
            var Some(u) = u_opt else unreachable;
            var rb = http::RequestBuilder("POST", std::replace(&mut u, http::URL()));
            rb.set_body(body, content_type);
            rb.timeout(self.default_timeout_secs);
            return self.request(&rb);
        }

        public func put(&self, url_str: &std::string_view, body: &std::string_view, content_type: *char = "text/plain") : std::Result<http::Response, std::string> {
            var u_opt = http::URL::parse(url_str);
            if(u_opt is std::Option.None) return std::Result.Err<http::Response, std::string>(std::string::make_no_len("invalid URL"));
            var Some(u) = u_opt else unreachable;
            var rb = http::RequestBuilder("PUT", std::replace(&mut u, http::URL()));
            rb.set_body(body, content_type);
            rb.timeout(self.default_timeout_secs);
            return self.request(&rb);
        }

        public func patch(&self, url_str: &std::string_view, body: &std::string_view, content_type: *char = "text/plain") : std::Result<http::Response, std::string> {
            var u_opt = http::URL::parse(url_str);
            if(u_opt is std::Option.None) return std::Result.Err<http::Response, std::string>(std::string::make_no_len("invalid URL"));
            var Some(u) = u_opt else unreachable;
            var rb = http::RequestBuilder("PATCH", std::replace(&mut u, http::URL()));
            rb.set_body(body, content_type);
            rb.timeout(self.default_timeout_secs);
            return self.request(&rb);
        }

        public func delete(&self, url_str: &std::string_view) : std::Result<http::Response, std::string> {
            var u_opt = http::URL::parse(url_str);
            if(u_opt is std::Option.None) return std::Result.Err<http::Response, std::string>(std::string::make_no_len("invalid URL"));
            var Some(u) = u_opt else unreachable;
            var rb = http::RequestBuilder("DELETE", std::replace(&mut u, http::URL()));
            rb.timeout(self.default_timeout_secs);
            return self.request(&rb);
        }

        public func head(&self, url_str: &std::string_view) : std::Result<http::Response, std::string> {
            var u_opt = http::URL::parse(url_str);
            if(u_opt is std::Option.None) return std::Result.Err<http::Response, std::string>(std::string::make_no_len("invalid URL"));
            var Some(u) = u_opt else unreachable;
            var rb = http::RequestBuilder("HEAD", std::replace(&mut u, http::URL()));
            rb.timeout(self.default_timeout_secs);
            return self.request(&rb);
        }
    }
}
