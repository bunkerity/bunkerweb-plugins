-- luacheck: std min+busted
local helpers = require("authentik/authentik_helpers")

describe("authentik helpers", function()
	describe("starts_with", function()
		it("matches a prefix", function()
			assert.is_true(helpers.starts_with("x-authentik-username", "x-authentik-"))
		end)
		it("rejects a non-match", function()
			assert.is_false(helpers.starts_with("authorization", "x-authentik-"))
		end)
		it("is safe on nil / empty inputs", function()
			assert.is_false(helpers.starts_with(nil, "x-"))
			assert.is_false(helpers.starts_with("x", ""))
			assert.is_false(helpers.starts_with("x", nil))
		end)
	end)

	describe("rstrip_slash", function()
		it("strips a single trailing slash", function()
			assert.equals("/outpost", helpers.rstrip_slash("/outpost/"))
		end)
		it("strips repeated trailing slashes", function()
			assert.equals("/a", helpers.rstrip_slash("/a///"))
		end)
		it("leaves a slash-free string untouched", function()
			assert.equals("http://x:9000", helpers.rstrip_slash("http://x:9000"))
		end)
		it("passes nil / empty through", function()
			assert.is_nil(helpers.rstrip_slash(nil))
			assert.equals("", helpers.rstrip_slash(""))
		end)
	end)

	describe("split_headers", function()
		it("splits on spaces and commas", function()
			assert.same({ "X-A", "X-B", "X-C" }, helpers.split_headers("X-A, X-B  X-C"))
		end)
		it("returns an empty table for nil", function()
			assert.same({}, helpers.split_headers(nil))
		end)
		it("handles a single header", function()
			assert.same({ "X-Only" }, helpers.split_headers("X-Only"))
		end)
	end)

	describe("parse_location", function()
		local function parsed(url)
			local rule, err = helpers.parse_location(url)
			assert.is_nil(err)
			return { rule.kind, rule.value, rule.options }
		end

		it("reads every nginx modifier", function()
			assert.same({ "prefix", "/api/public", "" }, parsed("/api/public"))
			assert.same({ "exact", "/health", "" }, parsed("= /health"))
			assert.same({ "priority", "/static", "" }, parsed("^~ /static"))
			assert.same({ "regex", "^/api/v[0-9]+/docs", "" }, parsed("~ ^/api/v[0-9]+/docs"))
			assert.same({ "regex", "\\.png$", "i" }, parsed("~* \\.png$"))
		end)
		it("treats a bare ^... or ...$ as a regex, like REVERSE_PROXY_URL", function()
			assert.same({ "regex", "^/a", "" }, parsed("^/a"))
			assert.same({ "regex", "/a$", "" }, parsed("/a$"))
		end)
		it("drops one matched pair of quotes, like REVERSE_PROXY_URL", function()
			assert.same({ "prefix", "/api/public", "" }, parsed('"/api/public"'))
			assert.same({ "regex", "^/api", "" }, parsed("~ '^/api'"))
		end)
		it("accepts spaces, and ignores the ones nginx ignores", function()
			assert.same({ "prefix", "/my docs", "" }, parsed("/my docs"))
			assert.same({ "regex", "^/(admin|team docs)", "" }, parsed("~  ^/(admin|team docs) "))
		end)
		it("keeps the original value for logs and the web UI", function()
			assert.equals("= /health", helpers.parse_location("= /health").url)
		end)
		it("rejects a path that nginx could never match", function()
			for _, url in ipairs({
				"api/public",
				"/a?x=1",
				"= /a#b",
				"@named",
				-- Rules are compared with the decoded, normalised URI.
				"/my%20docs",
				"~ ^/my%20docs",
				"//admin",
				"/a/../admin",
				-- A modifier glued to its value would silently become part of it.
				"~^/admin$",
				"^~/admin",
				"=/admin",
				"~",
				"= ",
			}) do
				local rule, err = helpers.parse_location(url)
				assert.is_nil(rule, url)
				assert.is_string(err, url)
			end
		end)
	end)

	describe("location rules", function()
		-- Stand-in for ngx.re.match: Lua patterns instead of PCRE, "BAD" never compiles.
		local seen_options
		local function match(subject, pattern, options)
			seen_options = options
			if pattern == "BAD" then
				return nil, "boom"
			end
			return (subject:find(pattern))
		end
		local function ruleset(...)
			local entries = {}
			for _, entry in ipairs({ ... }) do
				entries[#entries + 1] = { url = entry[1], protect = entry[2] }
			end
			return helpers.build_ruleset(entries, match)
		end
		local function decide(rules, uri, request_uri)
			return { helpers.decide(rules, uri, request_uri or uri, match) }
		end

		local rules = ruleset(
			{ "/api/public", false },
			{ "= /health", false },
			{ "~ ^/api/v%d+/docs", false },
			{ "/api/public/admin", true }
		)

		it("protects a URI that no rule matches", function()
			assert.same({ true, "no_rule" }, decide(rules, "/"))
			assert.same({ true, "no_rule" }, decide(ruleset(), "/"))
		end)
		it("exempts a prefix, without a segment boundary, like nginx", function()
			assert.same({ false, "rule", "/api/public" }, decide(rules, "/api/public/list"))
			assert.same({ false, "rule", "/api/public" }, decide(rules, "/api/publicdata"))
		end)
		it("lets the longest prefix win", function()
			assert.same({ true, "rule", "/api/public/admin" }, decide(rules, "/api/public/admin/users"))
		end)
		it("limits an exact rule to its own URI", function()
			assert.same({ false, "rule", "= /health" }, decide(rules, "/health"))
			assert.same({ true, "no_rule" }, decide(rules, "/health/db"))
		end)
		it("exempts a regex", function()
			assert.same({ false, "rule", "~ ^/api/v%d+/docs" }, decide(rules, "/api/v2/docs"))
		end)
		it("protects a single path when the root is exempt", function()
			local only_admin = ruleset({ "/", false }, { "/admin", true })
			assert.is_false(decide(only_admin, "/x")[1])
			assert.is_true(decide(only_admin, "/admin/x")[1])
		end)
		it("prefers a regex over a prefix, unless the prefix is ^~", function()
			assert.is_false(decide(ruleset({ "/static", true }, { "~ png", false }), "/static/a.png")[1])
			assert.is_true(decide(ruleset({ "^~ /static", true }, { "~ png", false }), "/static/a.png")[1])
		end)
		it("takes the first matching regex", function()
			assert.is_true(decide(ruleset({ "~ ^/a", true }, { "~ b$", false }), "/ab")[1])
			assert.is_false(decide(ruleset({ "~ b$", false }, { "~ ^/a", true }), "/ab")[1])
		end)
		it("protects when the same URL is both protected and exempt", function()
			assert.is_true(decide(ruleset({ "/a", false }, { "/a", true }), "/a")[1])
			assert.is_true(decide(ruleset({ "/a", true }, { "/a", false }), "/a")[1])
			assert.is_true(decide(ruleset({ "= /a", false }, { "= /a", true }), "/a")[1])
			assert.is_true(decide(ruleset({ "/a", false }, { "^~ /a", true }), "/a")[1])
			assert.same({ true, "rule", "^/a" }, decide(ruleset({ "~ ^/a", false }, { "^/a", true }), "/a"))
		end)
		it("passes the case-insensitive option of ~*", function()
			decide(ruleset({ "~* png", false }), "/a.png")
			assert.equals("i", seen_options)
		end)
		it("disables every exemption when one rule is invalid", function()
			for _, bad in ipairs({ "~ BAD", "api/public" }) do
				local broken = ruleset({ "/api/public", false }, { bad, true })
				assert.equals(bad, broken.invalid)
				assert.same({ true, "invalid_rule", bad }, decide(broken, "/api/public/list"))
			end
		end)
		it("protects when a regex fails while matching", function()
			local function failing()
				return nil, "pcre_exec() failed"
			end
			local protect, reason, url = helpers.decide(ruleset({ "~ ^/a", false }), "/a", "/a", failing)
			assert.same({ true, "regex_error", "~ ^/a" }, { protect, reason, url })
		end)
		it("never exempts a path the upstream may resolve elsewhere", function()
			for uri, request_uri in pairs({
				["/api/public/..;/admin"] = "/api/public/..;/admin",
				["/api/public;/admin"] = "/api/public;/admin",
				["/api/public/..\\admin"] = "/api/public/..%5cadmin",
				["/api/public/%2e%2e/admin"] = "/api/public/%252e%252e/admin",
				["/api/public/y"] = "/api/public/x/../y",
				-- An upstream that parses a URL takes what follows "//" for a host.
				["/api/public/x"] = "//api/public/x",
				["/api/public/z"] = "/%2Fapi/public/z",
				-- "." in a protecting regex does not match a newline.
				["/api/public/x\n5"] = "/api/public/x%0a5",
				-- Overlong UTF-8 for a dot, which old servers still decode.
				["/api/public/\192\174\192\174/admin"] = "/api/public/%c0%ae%c0%ae/admin",
			}) do
				assert.same({ true, "suspicious", "/api/public" }, decide(rules, uri, request_uri))
			end
		end)
		it("still exempts harmless look-alikes", function()
			assert.is_false(decide(rules, "/api/public/a", "/api/public/a?next=/../b;c")[1])
			assert.is_false(decide(rules, "/api/public/100%.pdf", "/api/public/100%25.pdf")[1])
			assert.is_false(decide(rules, "/api/public/v1..2")[1])
			assert.is_false(decide(rules, "/api/public/x", "/api//public/x")[1])
		end)
	end)

	describe("collect_entries", function()
		it("sorts by number and protects by default", function()
			assert.same(
				{
					{ url = "/zero", protect = true },
					{ url = "/two", protect = false },
					{ url = "/ten", protect = true },
				},
				helpers.collect_entries({
					AUTHENTIK_LOCATION_URL_10 = "/ten",
					AUTHENTIK_LOCATION_URL_2 = "/two",
					AUTHENTIK_LOCATION_PROTECT_2 = "no",
					AUTHENTIK_LOCATION_URL = "/zero",
				}, {})
			)
		end)
		it("lets a service inherit, change or drop a global rule", function()
			local global_vars = {
				AUTHENTIK_LOCATION_URL = "/a",
				AUTHENTIK_LOCATION_PROTECT = "no",
				AUTHENTIK_LOCATION_URL_1 = "/b",
				AUTHENTIK_LOCATION_PROTECT_1 = "no",
			}
			assert.same(
				{ { url = "/a", protect = false }, { url = "/b", protect = false } },
				helpers.collect_entries({}, global_vars)
			)
			assert.same(
				{ { url = "/b", protect = true } },
				helpers.collect_entries(
					{ AUTHENTIK_LOCATION_URL = "", AUTHENTIK_LOCATION_PROTECT_1 = "yes" },
					global_vars
				)
			)
		end)
	end)

	describe("collect_entries with a number shared by a global rule", function()
		local global_vars = { AUTHENTIK_LOCATION_URL_5 = "/open", AUTHENTIK_LOCATION_PROTECT_5 = "no" }

		-- BunkerWeb hands over service values already merged with the global ones.
		it("never applies the global exemption to the URL of a service", function()
			assert.same(
				{ { url = "/admin", protect = true, ambiguous = true } },
				helpers.collect_entries(
					{ AUTHENTIK_LOCATION_URL_5 = "/admin", AUTHENTIK_LOCATION_PROTECT_5 = "no" },
					global_vars
				)
			)
		end)
		it("still inherits the global rule itself", function()
			assert.same(
				{ { url = "/open", protect = false } },
				helpers.collect_entries(
					{ AUTHENTIK_LOCATION_URL_5 = "/open", AUTHENTIK_LOCATION_PROTECT_5 = "no" },
					global_vars
				)
			)
			assert.same({ { url = "/open", protect = false } }, helpers.collect_entries(global_vars, global_vars))
		end)
	end)

	describe("normalize_uri", function()
		it("resolves a path the way nginx does", function()
			for raw, expected in pairs({
				["/a//b"] = "/a/b",
				["/a/./b"] = "/a/b",
				["/a/b/.."] = "/a/",
				["/a/%2e%2e/b"] = "/b",
				["/a/..%2fb"] = "/b",
				["/%61?x=1"] = "/a",
				["/a%3Fb"] = "/a?b",
				["/a/..;/b"] = "/a/..;/b",
				["/"] = "/",
				["/a/"] = "/a/",
			}) do
				assert.equals(expected, helpers.normalize_uri(raw), raw)
			end
		end)
	end)

	describe("site_host", function()
		it("keeps the Host header, port included, when it names the site", function()
			assert.equals("app.example.com:8443", helpers.site_host("app.example.com:8443", "app.example.com"))
			assert.equals("App.Example.com.", helpers.site_host("App.Example.com.", "app.example.com"))
			assert.equals("[::1]:8443", helpers.site_host("[::1]:8443", "[::1]"))
		end)
		it("ignores a Host header that names another site than the one served", function()
			assert.equals("s6.example.com", helpers.site_host("s5.example.com", "s6.example.com"))
			assert.equals("s6.example.com", helpers.site_host("s6.example.com.evil", "s6.example.com"))
			assert.equals("s6.example.com", helpers.site_host("", "s6.example.com"))
			assert.equals("s6.example.com", helpers.site_host(nil, "s6.example.com"))
		end)
	end)

	describe("is_outpost_uri", function()
		it("covers the path itself and what is below it", function()
			assert.is_true(helpers.is_outpost_uri("/ak", "/ak", "/ak"))
			assert.is_true(helpers.is_outpost_uri("/ak/start", "/ak/start?rd=/a;b", "/ak"))
			assert.is_false(helpers.is_outpost_uri("/akx", "/akx", "/ak"))
		end)
		it("refuses a path the upstream may resolve elsewhere", function()
			assert.is_false(helpers.is_outpost_uri("/ak/..;/admin", "/ak/..;/admin", "/ak"))
			assert.is_false(helpers.is_outpost_uri("/ak/admin", "//ak/admin", "/ak"))
		end)
	end)

	describe("dry_run", function()
		local function match(subject, pattern)
			return (subject:find(pattern))
		end
		local rules = { { url = "/api/public", protect = false }, { url = "", protect = false } }

		it("answers every URI in order, resolved like nginx would", function()
			assert.same({
				{ uri = "/api//public/x?a=1", protect = false, reason = "rule", url = "/api/public" },
				{ uri = "/", protect = true, reason = "no_rule" },
			}, helpers.dry_run({ rules = rules, uris = { "/api//public/x?a=1", "/" } }, match))
		end)
		it("knows the outpost path is always open", function()
			local function outcome(outpost_path, uri)
				return helpers.dry_run({ rules = {}, uris = { uri }, outpost_path = outpost_path }, match)[1].reason
			end
			assert.equals("outpost", outcome(nil, "/outpost.goauthentik.io/start"))
			assert.equals("outpost", outcome("/ak/", "/ak/start"))
			assert.equals("no_rule", outcome("/ak", "/outpost.goauthentik.io/start"))
			assert.same(
				{ { uri = "/ak", protect = false, reason = "outpost" } },
				helpers.dry_run({ rules = {}, uris = { "/ak" }, outpost_path = "/ak" }, match)
			)
		end)
		it("gives no verdict on a URI nginx refuses", function()
			for _, uri in ipairs({ "/%zz", "/a%2", "/%00", "/..", "/a/../../b", "/%2e%2e/a" }) do
				assert.same(
					{ { uri = uri, protect = true, reason = "refused" } },
					helpers.dry_run({ rules = { { url = "/", protect = false } }, uris = { uri } }, match)
				)
			end
			for _, uri in ipairs({ "/a/..", "/a?x=%zz", "/a#%zz", "/100%25" }) do
				assert.is_not.equals("refused", helpers.dry_run({ rules = {}, uris = { uri } }, match)[1].reason)
			end
		end)
		it("names the invalid rule", function()
			assert.same(
				{ { uri = "/", protect = true, reason = "invalid_rule", url = "nope" } },
				helpers.dry_run({ rules = { { url = "nope", protect = true } }, uris = { "/" } }, match)
			)
		end)
		it("accepts exactly the documented limits", function()
			local many_rules, many_uris = {}, {}
			for i = 1, 100 do
				many_rules[i] = { url = "/" .. ("a"):rep(2047), protect = false }
				many_uris[i] = "/" .. ("a"):rep(2047)
			end
			assert.equals(100, #helpers.dry_run({ rules = many_rules, uris = many_uris }, match))
			many_uris[101] = "/"
			assert.is_nil((helpers.dry_run({ rules = {}, uris = many_uris }, match)))
			many_rules[101] = { url = "/", protect = false }
			assert.is_nil((helpers.dry_run({ rules = many_rules, uris = { "/" } }, match)))
		end)
		it("refuses anything malformed with a reason", function()
			local too_long = "/" .. ("a"):rep(2048)
			for name, payload in pairs({
				["not an object"] = "x",
				["no rules"] = { uris = { "/" } },
				["rules not a list"] = { rules = "x", uris = { "/" } },
				["no URI"] = { rules = {}, uris = {} },
				["URI without a slash"] = { rules = {}, uris = { "x" } },
				["URI not a string"] = { rules = {}, uris = { 1 } },
				["URI too long"] = { rules = {}, uris = { too_long } },
				["rule not an object"] = { rules = { "x" }, uris = { "/" } },
				["rule too long"] = { rules = { { url = too_long, protect = true } }, uris = { "/" } },
				["outpost path not a string"] = { rules = {}, uris = { "/" }, outpost_path = 1 },
				["protect missing"] = { rules = { { url = "/a" } }, uris = { "/" } },
			}) do
				local results, err = helpers.dry_run(payload, match)
				assert.is_nil(results, name)
				assert.is_string(err, name)
			end
		end)
	end)

	describe("is_identity_header", function()
		it("matches dashes and underscores in any case", function()
			for _, name in ipairs({
				"x-authentik-username",
				"X-Authentik-Uid",
				"x_authentik_groups",
				"X-authentik_email",
			}) do
				assert.is_true(helpers.is_identity_header(name), name)
			end
		end)
		it("leaves every other header alone", function()
			assert.is_false(helpers.is_identity_header("authorization"))
			assert.is_false(helpers.is_identity_header("x-authentikfoo"))
			assert.is_false(helpers.is_identity_header(nil))
			assert.is_false(helpers.is_identity_header(1))
		end)
	end)
end)
