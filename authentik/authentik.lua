local cjson = require("cjson")
local class = require("middleclass")
local http = require("resty.http")
local plugin = require("bunkerweb.plugin")
local utils = require("bunkerweb.utils")

local authentik = class("authentik", plugin)

local ngx = ngx
local ngx_req = ngx.req
local ERR = ngx.ERR
local WARN = ngx.WARN
local HTTP_BAD_REQUEST = ngx.HTTP_BAD_REQUEST
local HTTP_INTERNAL_SERVER_ERROR = ngx.HTTP_INTERNAL_SERVER_ERROR
local HTTP_MOVED_TEMPORARILY = ngx.HTTP_MOVED_TEMPORARILY
local HTTP_OK = ngx.HTTP_OK
local decode = cjson.decode
local open = io.open
local http_new = http.new
local re_match = ngx.re.match
local now = ngx.now
local update_time = ngx.update_time
local has_variable = utils.has_variable
local get_multiple_variables = utils.get_multiple_variables
local tostring = tostring
local tonumber = tonumber

-- Pure string helpers live in a sibling module so busted can unit-test them
-- outside OpenResty (see spec/authentik_helpers_spec.lua). BunkerWeb requires
-- plugins as "<id>/<id>", so the sibling resolves as "authentik/authentik_helpers".
local helpers = require("authentik/authentik_helpers")
local rstrip_slash = helpers.rstrip_slash
local split_headers = helpers.split_headers

local LOCATIONS_KEY = "plugin_authentik_locations"

-- "o" keeps the compiled pattern in the worker, "j" makes a pathological one ten times cheaper.
-- nginx caps the length of a URI and PCRE the work of a match: past it, the request is protected.
local function cached_match(subject, pattern, options)
	return re_match(subject, pattern, "jo" .. options)
end

function authentik:initialize(ctx)
	plugin.initialize(self, "authentik", ctx)
end

function authentik:is_needed()
	if self.is_loading then
		return false
	end
	if self.is_request and (self.ctx.bw.server_name ~= "_") then
		-- No is_internal() check: core already keeps genuine internal requests away from the
		-- plugins. The internal requests it does hand over were only rewritten by a custom
		-- configuration, and skipping those would let them in without authentication.
		return self.variables["USE_AUTHENTIK"] == "yes"
	end
	local is_needed, err = has_variable("USE_AUTHENTIK", "yes")
	if is_needed == nil then
		self.logger:log(ERR, "can't check USE_AUTHENTIK variable : " .. err)
	end
	return is_needed
end

-- Prepare the location rules of every service. Runs once per configuration load, in the
-- master, so the workers inherit the result.
function authentik:init()
	if not self:is_needed() then
		return self:ret(true, "init not needed")
	end
	local variables, err = get_multiple_variables({ "AUTHENTIK_LOCATION_URL", "AUTHENTIK_LOCATION_PROTECT" })
	if not variables then
		return self:ret(false, err)
	end
	local rulesets = {}
	for server, vars in pairs(variables) do
		local entries = helpers.collect_entries(vars, variables["global"] or {})
		for _, entry in ipairs(entries) do
			if entry.ambiguous then
				self.logger:log(
					WARN,
					"AUTHENTIK_LOCATION_URL "
						.. entry.url
						.. " of "
						.. server
						.. " uses the number of a global exemption, protecting it : use another number"
				)
			end
		end
		local ruleset = helpers.build_ruleset(entries, cached_match)
		if ruleset.invalid then
			self.logger:log(
				ERR,
				"invalid AUTHENTIK_LOCATION_URL "
					.. ruleset.invalid
					.. " for "
					.. server
					.. " ("
					.. ruleset.err
					.. "), all exemptions are disabled"
			)
		end
		rulesets[server] = ruleset
	end
	local ok
	ok, err = self.internalstore:set(LOCATIONS_KEY, rulesets, nil, true)
	if not ok then
		return self:ret(false, "can't store location rules : " .. err)
	end
	return self:ret(true, "location rules loaded")
end

-- Anti-spoofing: strip EVERY client-supplied X-authentik-* request header, whatever happens
-- to the request next. A client must never be able to inject its own identity. This can't
-- wait for access(), which BunkerWeb skips for a whitelisted client.
function authentik:set()
	if not self:is_needed() then
		return self:ret(true, "authentik not activated")
	end
	-- get_headers(0) lifts the default 100-header cap so a header flood can't hide an entry
	-- past the limit.
	for name in pairs(ngx_req.get_headers(0)) do
		if helpers.is_identity_header(name) then
			ngx_req.clear_header(name)
		end
	end
	return self:ret(true, "client identity headers cleared")
end

-- Whether the current URI needs authentik, and the rule that decided.
function authentik:is_protected(uri, request_uri)
	local rulesets, err = self.internalstore:get(LOCATIONS_KEY, true)
	local ruleset = rulesets and (rulesets[self.ctx.bw.server_name] or rulesets["global"])
	if not ruleset then
		self.logger:log(ERR, "can't get location rules, protecting the request : " .. tostring(err))
		return true
	end
	local protect, reason, url = helpers.decide(ruleset, uri, request_uri, cached_match)
	if reason == "regex_error" then
		self.logger:log(ERR, "AUTHENTIK_LOCATION_URL " .. url .. " failed to match, protecting the request")
	end
	return protect, url
end

function authentik:access()
	if not self:is_needed() then
		return self:ret(true, "authentik not activated")
	end

	-- Outpost endpoints handle their own flow, and the /auth/nginx subrequest must not loop
	-- into us. Judge the URI being served: one rewritten to another place is not for the outpost.
	local outpost_path = helpers.outpost_path(self.variables["AUTHENTIK_OUTPOST_PATH"])
	local served_uri = ngx.var.uri or ""
	local uri = self.ctx.bw.uri or served_uri
	local request_uri = ngx.var.request_uri or uri
	if helpers.is_outpost_uri(served_uri, request_uri, outpost_path) then
		return self:ret(true, "outpost endpoint, no auth check")
	end

	-- After a rewrite, both the URI being served and the one the client asked for must be exempt.
	local protected, location = self:is_protected(served_uri, request_uri)
	if not protected and uri ~= served_uri then
		protected, location = self:is_protected(uri, request_uri)
	end
	if not protected then
		return self:ret(true, "location " .. location .. " is exempt from authentik")
	end

	local upstream = rstrip_slash(self.variables["AUTHENTIK_URL"])
	if upstream == nil or upstream == "" then
		self.logger:log(WARN, "USE_AUTHENTIK is yes but AUTHENTIK_URL is empty, denying request")
		return self:ret(true, "AUTHENTIK_URL not configured", HTTP_INTERNAL_SERVER_ERROR)
	end

	local scheme = ngx.var.scheme
	local host = helpers.site_host(ngx.var.http_host, ngx.var.host)
	local original_url = scheme .. "://" .. host .. request_uri

	local headers, err = ngx_req.get_headers()
	if err == "truncated" then
		self.logger:log(WARN, "too many request headers, auth check may be incomplete")
		headers = headers or {}
	end

	local fwd_headers = {
		["Host"] = host,
		["X-Original-URL"] = original_url,
		["X-Original-URI"] = request_uri,
		["X-Forwarded-For"] = self.ctx.bw.remote_addr,
		["X-Forwarded-Host"] = host,
		["X-Forwarded-Proto"] = scheme,
	}
	for _, h in ipairs({ "cookie", "user-agent", "accept", "accept-language", "authorization" }) do
		if headers[h] then
			fwd_headers[h] = headers[h]
		end
	end

	local httpc
	httpc, err = http_new()
	if not httpc then
		return self:ret(true, "failed to create http client : " .. err, HTTP_INTERNAL_SERVER_ERROR)
	end
	httpc:set_timeout(tonumber(self.variables["AUTHENTIK_TIMEOUT"]) or 5000)

	local ssl_verify = self.variables["AUTHENTIK_SSL_VERIFY"] ~= "no"
	local auth_url = upstream .. "/outpost.goauthentik.io/auth/nginx"

	local res
	res, err = httpc:request_uri(auth_url, {
		method = "GET",
		headers = fwd_headers,
		ssl_verify = ssl_verify,
		keepalive = true,
	})
	if not res then
		return self:ret(true, "auth subrequest failed : " .. tostring(err), HTTP_INTERNAL_SERVER_ERROR)
	end

	-- Forward any Set-Cookie from Authentik back to the client so the session
	-- cookie / refresh lands on the protected domain.
	local set_cookie = res.headers["Set-Cookie"]
	if set_cookie then
		ngx.header["Set-Cookie"] = set_cookie
	end

	if res.status == 200 then
		-- Optionally forward Authentik's identity headers to a trusted-header backend
		-- (Grafana, Nextcloud, ...) so it knows who the user is. Only values from
		-- Authentik's auth response are set; client copies were stripped in set().
		if self.variables["AUTHENTIK_PASS_IDENTITY_HEADERS"] == "yes" then
			for _, h in ipairs(split_headers(self.variables["AUTHENTIK_IDENTITY_HEADERS"])) do
				local value = res.headers[h]
				if value then
					ngx_req.set_header(h, value)
				end
			end
		end
		return self:ret(true, "authentik authorized request")
	end

	if res.status == 401 or res.status == 403 then
		local redirect = outpost_path .. "/start?rd=" .. ngx.escape_uri(original_url)
		return self:ret(true, "authentik signin redirect", HTTP_MOVED_TEMPORARILY, redirect)
	end

	return self:ret(
		true,
		"unexpected status from authentik outpost : " .. tostring(res.status),
		HTTP_INTERNAL_SERVER_ERROR
	)
end

-- Dry run for the plugin page: try location rules on URIs without saving anything.
function authentik:api()
	if self.ctx.bw.uri ~= "/authentik/locations" or self.ctx.bw.request_method ~= "POST" then
		return self:ret(false, "success")
	end
	ngx_req.read_body()
	local body = ngx_req.get_body_data()
	if not body then
		-- nginx spools a body larger than its buffer to a file.
		local path = ngx_req.get_body_file()
		local file = path and open(path, "rb")
		if file then
			body = file:read("*a")
			file:close()
		end
	end
	local ok, payload = pcall(decode, body)
	if not ok then
		return self:ret(true, "request body must be JSON", HTTP_BAD_REQUEST)
	end
	-- A slow pattern would hold up every request of this worker: give up after a second. No "o"
	-- option either: patterns being tried must not fill the worker's regex cache.
	update_time()
	local deadline, too_slow = now() + 1, false
	local results, err = helpers.dry_run(payload, function(subject, pattern, options)
		update_time()
		too_slow = too_slow or now() > deadline
		if too_slow then
			return nil, "too slow"
		end
		return re_match(subject, pattern, "j" .. options)
	end)
	if too_slow then
		return self:ret(true, { error = "These regexes are too slow: simplify them or test fewer URIs" }, HTTP_OK)
	end
	if not results then
		return self:ret(true, err, HTTP_BAD_REQUEST)
	end
	return self:ret(true, { results = results }, HTTP_OK)
end

return authentik
