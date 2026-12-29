-- luacheck: std min+busted
local fake = require("spec/helpers/fake_ipmatcher")
local helpers = require("cloudflare/cloudflare_helpers")

describe("cloudflare helpers", function()
	describe("failure", function()
		local bw = { start_time = 123, server_name = "example.com", remote_addr = "203.0.113.1" }
		local peer = "192.0.2.10"

		it("records the peer and dates the failure even without a stream start time", function()
			local reason = peer .. " is not trusted"
			assert.same(
				{ date = 123, server_name = "example.com", ip = peer, denied = true, reason = reason },
				helpers.failure(bw, peer, reason, true, "block")
			)
			local before = os.time()
			local stream = helpers.failure({ server_name = "stream.example.com" }, peer, reason, true, "block")
			assert.is_number(stream.date)
			assert.is_true(stream.date >= before and stream.date <= os.time())
		end)

		it("reports no denial in AOP log mode or BunkerWeb detection mode", function()
			assert.is_false(helpers.failure(bw, peer, "no certificate", false, "block").denied)
			assert.is_false(helpers.failure(bw, peer, "no certificate", true, "detect").denied)
			assert.is_false(helpers.failure(bw, peer, "untrusted", true, "detect").denied)
		end)
	end)

	describe("aop_allowed", function()
		local state = {
			zones = {
				a = { name = "example.com", certificates = { "old", "new" } },
				b = { name = "example.net", certificates = { "second" } },
				c = { name = "example.org", certificates = { "other" } },
			},
			services = {
				ready = { zones = { "a", "b" }, only = true },
				waiting = { zones = { "a", "b" }, only = false },
				missing = { zones = {}, only = false },
			},
		}
		local failed = "FAILED:unable to verify the first certificate"
		for _, scope in ipairs({ "global", "zone" }) do
			it("requires a verified certificate before the first delivery in " .. scope, function()
				assert.is_true(helpers.aop_allowed(scope, nil, "ready", "SUCCESS", "shared"))
				assert.is_false(helpers.aop_allowed(scope, nil, "ready", failed, "old"))
				assert.is_false(helpers.aop_allowed(scope, nil, "ready", nil, nil))
			end)
			for _, name in ipairs({ "ready", "waiting", "missing", "unknown" }) do
				it("checks the certificates of " .. name .. " in " .. scope, function()
					local function allowed(verify, cert)
						return helpers.aop_allowed(scope, state, name, verify, cert)
					end
					assert.equals(scope == "global" or name ~= "ready", allowed("SUCCESS", "shared"))
					assert.equals(scope == "global" or name ~= "ready", allowed(failed, "other"))
					assert.is_true(allowed(failed, "old"))
					assert.is_true(allowed(failed, "\tn e\r\nw\n"))
					assert.is_true(allowed(failed, "second"))
					assert.is_true(allowed("SUCCESS", "old"))
					assert.is_false(allowed(failed, "old-more"))
					assert.is_false(allowed("NONE", nil))
					assert.is_false(allowed(failed, ""))
					assert.is_false(allowed(nil, nil))
				end)
			end
			it("with a custom CA, only knows the certificate of the zone of the host in " .. scope, function()
				local known = {
					zones = state.zones,
					services = state.services,
					names = {
						["example.com"] = "a",
						["www.example.com"] = "a",
						["sub.example.com"] = "unmanaged",
						["shop.example.com"] = "b",
					},
				}
				local function allowed(name, cert, host)
					return helpers.aop_allowed(scope, known, name, failed, cert, host)
				end
				for _, name in ipairs({ "waiting", "missing", "unknown" }) do
					assert.is_true(allowed(name, "old", "example.com"))
					assert.is_true(allowed(name, "old", "www.example.com"))
					assert.is_false(allowed(name, "other", "www.example.com"))
					assert.is_false(allowed(name, "old", "badexample.com"))
					assert.is_false(allowed(name, "old", "com"))
					-- A zone of its own, then one imposed by CLOUDFLARE_ZONE_ID.
					assert.is_false(allowed(name, "old", "sub.example.com"))
					assert.is_false(allowed(name, "old", "shop.example.com"))
					assert.is_true(allowed(name, "second", "shop.example.com"))
					assert.is_false(allowed(name, "old", "unknown.example.com"))
					assert.is_false(helpers.aop_allowed(scope, state, name, failed, "old", "www.example.com"))
					assert.is_true(helpers.aop_allowed(scope, state, name, "SUCCESS", "custom", "www.example.com"))
				end
			end)
		end
	end)

	describe("parse_additional", function()
		it("returns an empty list for nil or empty input", function()
			assert.same({}, helpers.parse_additional(nil))
			assert.same({}, helpers.parse_additional(""))
			assert.same({}, helpers.parse_additional("   "))
		end)
		it("splits on arbitrary whitespace", function()
			assert.same({ "1.2.3.4", "5.6.7.0/24", "::1" }, helpers.parse_additional("  1.2.3.4   5.6.7.0/24\t::1 "))
		end)
	end)

	describe("cert_key", function()
		it("finds the certificate whatever the case of the name", function()
			assert.are.equal(helpers.cert_key("www.example.com"), helpers.cert_key("WWW.Example.COM"))
			assert.are_not.equal(helpers.cert_key("www.example.com"), helpers.cert_key("example.com"))
		end)
	end)

	describe("cache_key", function()
		it("keeps the verdicts of different ranges apart", function()
			-- An old worker still writes verdicts after a reload purged the cache.
			assert.equals("plugin_cloudflare_a1b2_1.2.3.4", helpers.cache_key("a1b2", "1.2.3.4"))
			assert.are_not.equals(helpers.cache_key("a1b2", "1.2.3.4"), helpers.cache_key("c3d4", "1.2.3.4"))
		end)
		it("separates the two parts so they can't collide", function()
			assert.are_not.equals(helpers.cache_key("a1b2", "1.2.3.4"), helpers.cache_key("a1b21", ".2.3.4"))
		end)
	end)

	describe("classify_cache", function()
		it("maps a miss (nil) to 'miss'", function()
			assert.equals("miss", helpers.classify_cache(nil))
		end)
		it("maps a cached 'ko' to 'deny' (regression: was wrongly allowed)", function()
			-- This is the bug that silently disabled CLOUDFLARE_DENY_NON_TRUSTED_IPS:
			-- a cached not-trusted verdict must deny, not allow.
			assert.equals("deny", helpers.classify_cache("ko"))
		end)
		it("maps a cached trust type to 'allow'", function()
			assert.equals("allow", helpers.classify_cache("ipv4"))
			assert.equals("allow", helpers.classify_cache("ipv6"))
			assert.equals("allow", helpers.classify_cache("additional"))
		end)
	end)

	describe("parse_trusted_ips", function()
		it("reads the directives nginx reads, and nothing else", function()
			local text = "# set_real_ip_from 9.9.9.0/24;\n\nset_real_ip_from 173.245.48.0/20;\n"
				.. "  set_real_ip_from\t2400:cb00::/32 ;\nset_real_ip_from 104.16.0.0/13; # edge\nreal_ip_recursive off;\n"
			assert.same(
				{ ipv4 = { "173.245.48.0/20", "104.16.0.0/13" }, ipv6 = { "2400:cb00::/32" } },
				helpers.parse_trusted_ips(text)
			)
		end)
		it("returns two empty families for an empty file", function()
			assert.same({ ipv4 = {}, ipv6 = {} }, helpers.parse_trusted_ips(""))
		end)
		it("finds both families in the copy shipped with the plugin", function()
			local file = assert(io.open("cloudflare/data/trusted_ips.conf"))
			local trusted_ips = helpers.parse_trusted_ips(file:read("*a"))
			file:close()
			assert.is_false(helpers.trusted_list_empty(trusted_ips))
			assert.equals("173.245.48.0/20", trusted_ips.ipv4[1])
			assert.equals("2400:cb00::/32", trusted_ips.ipv6[1])
		end)
	end)

	describe("trusted_list_empty", function()
		it("is true for nil / all-empty categories", function()
			assert.is_true(helpers.trusted_list_empty(nil))
			assert.is_true(helpers.trusted_list_empty({}))
			assert.is_true(helpers.trusted_list_empty({ ipv4 = {}, ipv6 = {}, additional = {} }))
		end)
		it("is true as soon as one Cloudflare family is missing, whatever the additional ranges", function()
			-- Counting the additional ranges denied every Cloudflare visitor while the lists were missing.
			local additional = { "9.9.9.0/24" }
			assert.is_true(helpers.trusted_list_empty({ ipv4 = {}, ipv6 = {}, additional = additional }))
			assert.is_true(helpers.trusted_list_empty({ ipv4 = { "1.2.3.0/24" }, ipv6 = {}, additional = additional }))
			assert.is_true(helpers.trusted_list_empty({ ipv6 = { "2400:cb00::/32" }, additional = additional }))
		end)
		it("is false once both Cloudflare families are loaded", function()
			assert.is_false(helpers.trusted_list_empty({ ipv4 = { "1.2.3.0/24" }, ipv6 = { "2400:cb00::/32" } }))
		end)
	end)

	describe("is_spoofed_header", function()
		local cloudflare = { "cf-connecting-ip", "cF-rAy", "Cf-Access-Jwt-Assertion", "True-Client-IP" }
		local underscored = { "CF_Connecting_IP", "cf-access_jwt-assertion", "cf_ray", "True_Client-IP" }
		local unrelated = { "cfoo", "cf", "x-cf-ray", "X_Cf_Ray", "true-client-ipv6", "x_forwarded_for", "cookie" }

		it("rejects every Cloudflare name from an untrusted peer, whatever the case or separator", function()
			for _, name in ipairs(cloudflare) do
				assert.is_true(helpers.is_spoofed_header(name, false), name)
			end
			for _, name in ipairs(underscored) do
				assert.is_true(helpers.is_spoofed_header(name, false), name)
			end
		end)
		it("rejects only the underscore variants from a trusted peer", function()
			for _, name in ipairs(cloudflare) do
				assert.is_false(helpers.is_spoofed_header(name, true), name)
			end
			for _, name in ipairs(underscored) do
				assert.is_true(helpers.is_spoofed_header(name, true), name)
			end
		end)
		it("leaves the other headers alone", function()
			for _, name in ipairs(unrelated) do
				assert.is_false(helpers.is_spoofed_header(name, false), name)
				assert.is_false(helpers.is_spoofed_header(name, true), name)
			end
		end)
	end)

	describe("match_trusted", function()
		local function ips(t)
			return { ipv4 = t.ipv4 or {}, ipv6 = t.ipv6 or {}, additional = t.additional or {} }
		end

		it("matches an ipv4 address and labels it", function()
			assert.same({ true, "ipv4" }, { helpers.match_trusted(ips({ ipv4 = { "1.2.3.4" } }), "1.2.3.4", fake.new) })
		end)
		it("matches ipv6 and labels it", function()
			assert.same({ true, "ipv6" }, { helpers.match_trusted(ips({ ipv6 = { "::1" } }), "::1", fake.new) })
		end)
		it("falls back to the additional list", function()
			assert.same(
				{ true, "additional" },
				{ helpers.match_trusted(ips({ additional = { "9.9.9.9" } }), "9.9.9.9", fake.new) }
			)
		end)
		it("checks ipv4 before additional (order matters)", function()
			local t = ips({ ipv4 = { "1.2.3.4" }, additional = { "1.2.3.4" } })
			assert.same({ true, "ipv4" }, { helpers.match_trusted(t, "1.2.3.4", fake.new) })
		end)
		it("returns false/'ko' when nothing matches", function()
			assert.same({ false, "ko" }, { helpers.match_trusted(ips({ ipv4 = { "1.2.3.4" } }), "8.8.8.8", fake.new) })
		end)
		it("treats missing categories as empty (no nil index)", function()
			assert.same({ false, "ko" }, { helpers.match_trusted({}, "8.8.8.8", fake.new) })
		end)
		it("propagates a matcher construction error", function()
			local trusted, err = helpers.match_trusted(ips({}), "1.2.3.4", fake.new_err)
			assert.is_nil(trusted)
			assert.equals("construction boom", err)
		end)
		it("propagates a matcher :match error", function()
			local trusted, err = helpers.match_trusted(ips({ ipv4 = { "1.2.3.4" } }), "1.2.3.4", fake.new_match_err)
			assert.is_nil(trusted)
			assert.equals("match boom", err)
		end)
	end)
end)
