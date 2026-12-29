-- Pure helpers extracted from cloudflare.lua so they can be unit-tested with
-- busted outside the OpenResty runtime. No ngx/resty dependencies (the IP matcher
-- is injected) — see spec/cloudflare_helpers_spec.lua.

local _M = {}

function _M.failure(bw, peer, reason, enforce, security_mode)
	return {
		date = bw.start_time or os.time(),
		ip = peer,
		server_name = bw.server_name,
		denied = enforce and security_mode ~= "detect",
		reason = reason,
	}
end

-- A zone certificate is presented to every origin in the zone, including those still in global scope.
-- The shared CA already lets in any customer of Cloudflare, so the certificate of any known zone is as good,
-- custom hostnames included. Another CA is stricter: "host" is then given, and has to belong to the zone.
function _M.aop_allowed(scope, state, server, verify, raw, host)
	local service = scope == "zone" and state and state.services[server]
	local exclusive = service and service.only
	if verify == "SUCCESS" and not exclusive then
		return true
	end
	if not state or not verify or not raw or raw == "" then
		return false
	end
	local cert = raw:gsub("%s", "")
	for key, value in pairs(exclusive and service.zones or state.zones) do
		local zone = state.zones[exclusive and value or key]
		-- With a custom CA, the zone that the scheduler found for this name: sub.example.com may be a zone of its own.
		if zone and (exclusive or not host or (state.names or {})[host] == key) then
			for _, known in ipairs(zone.certificates) do
				if known == cert then
					return true
				end
			end
		end
	end
	return false
end

-- Split a space-separated string of IPs/networks into a list. Tolerates nil/empty
-- (the setting may be absent in the phase where initialize() runs).
function _M.parse_additional(str)
	local list = {}
	for data in (str or ""):gmatch("%S+") do
		list[#list + 1] = data
	end
	return list
end

-- Parse trusted_ips.conf, the file nginx includes as is: one "set_real_ip_from <range>;" per line.
function _M.parse_trusted_ips(text)
	local trusted_ips = { ipv4 = {}, ipv6 = {} }
	for line in text:gmatch("[^\n]+") do
		local range = line:match("^%s*set_real_ip_from%s+([^;%s]+)%s*;")
		if range then
			local list = trusted_ips[range:find(":", 1, true) and "ipv6" or "ipv4"]
			list[#list + 1] = range
		end
	end
	return trusted_ips
end

-- Build the key of the certificate served for a name. Names are case-insensitive, and nginx gives the
-- SNI as the client wrote it.
function _M.cert_key(server_name)
	return "plugin_cloudflare_" .. server_name:lower()
end

-- Build the cache key of a verdict. ranges_id identifies the ranges it was computed from: during
-- a reload the old workers still write verdicts after the cache was purged, and without it the
-- new workers would apply those for a whole day.
function _M.cache_key(ranges_id, ele)
	return "plugin_cloudflare_" .. tostring(ranges_id) .. "_" .. tostring(ele)
end

-- Map a cached trust verdict to an action. The cache stores the *string* result of
-- match_trusted ("ipv4"/"ipv6"/"additional" when trusted, "ko" when not, nil on a
-- miss). Returning a boolean here is what silently disabled the deny feature before
-- (a cached "ko" took the allow branch), hence this is unit-tested.
function _M.classify_cache(cached)
	if cached == nil then
		return "miss"
	end
	if cached == "ko" then
		return "deny"
	end
	return "allow"
end

-- True while a Cloudflare family is missing. The deny feature must fail OPEN in this state
-- instead of denying the visitors that come through the missing ranges. The additional ranges
-- don't count: they say nothing about Cloudflare's own.
function _M.trusted_list_empty(trusted_ips)
	trusted_ips = trusted_ips or {}
	return (trusted_ips.ipv4 or {})[1] == nil or (trusted_ips.ipv6 or {})[1] == nil
end

-- True when a request header must not reach the upstream. Many applications read CF_Connecting_IP
-- as CF-Connecting-IP, and Cloudflare never sends the underscore form: it is rejected even from a
-- trusted peer, which may otherwise send every Cloudflare header.
function _M.is_spoofed_header(name, trusted)
	local normalized = name:lower():gsub("_", "-")
	if normalized:sub(1, 3) ~= "cf-" and normalized ~= "true-client-ip" then
		return false
	end
	return not trusted or name:find("_", 1, true) ~= nil
end

-- Decide whether addr is a trusted Cloudflare/additional IP. Checks ipv4, then ipv6,
-- then additional, returning (true, "<kind>") on the first match, (false, "ko") when
-- nothing matches, or (nil, err) if a matcher can't be built / errors. new_matcher is
-- injected (resty.ipmatcher.new in production, a fake in tests).
function _M.match_trusted(trusted_ips, addr, new_matcher)
	for _, kind in ipairs({ "ipv4", "ipv6", "additional" }) do
		local matcher, err = new_matcher(trusted_ips[kind] or {})
		if not matcher then
			return nil, err
		end
		local matched, merr = matcher:match(addr)
		if merr then
			return nil, merr
		end
		if matched then
			return true, kind
		end
	end
	return false, "ko"
end

return _M
