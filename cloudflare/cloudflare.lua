local cjson = require("cjson")
local class = require("middleclass")
local cloudflare_helpers = require("cloudflare.cloudflare_helpers")
local ipmatcher = require("resty.ipmatcher")
local plugin = require("bunkerweb.plugin")
local ssl = require("ngx.ssl")
local utils = require("bunkerweb.utils")

local cloudflare = class("cloudflare", plugin)

local ngx = ngx
local var = ngx.var
local ngx_req = ngx.req
local INFO = ngx.INFO
local WARN = ngx.WARN
local ERR = ngx.ERR
local HTTP_SERVICE_UNAVAILABLE = ngx.HTTP_SERVICE_UNAVAILABLE
local HTTP_INTERNAL_SERVER_ERROR = ngx.HTTP_INTERNAL_SERVER_ERROR
local HTTP_OK = ngx.HTTP_OK
local get_deny_status = utils.get_deny_status
local get_security_mode = utils.get_security_mode
local get_phase = ngx.get_phase
local parse_pem_cert = ssl.parse_pem_cert
local parse_pem_priv_key = ssl.parse_pem_priv_key
local ssl_server_name = ssl.server_name
local get_variable = utils.get_variable
local get_multiple_variables = utils.get_multiple_variables
local has_variable = utils.has_variable
local read_files = utils.read_files
local ipmatcher_new = ipmatcher.new
local aop_allowed = cloudflare_helpers.aop_allowed
local failure = cloudflare_helpers.failure
local match_trusted = cloudflare_helpers.match_trusted
local classify_cache = cloudflare_helpers.classify_cache
local parse_additional = cloudflare_helpers.parse_additional
local cache_key = cloudflare_helpers.cache_key
local cert_key = cloudflare_helpers.cert_key
local parse_trusted_ips = cloudflare_helpers.parse_trusted_ips
local trusted_list_empty = cloudflare_helpers.trusted_list_empty
local is_spoofed_header = cloudflare_helpers.is_spoofed_header
local clear_header = ngx_req.clear_header
local get_headers = ngx_req.get_headers
local md5 = ngx.md5
local tostring = tostring
local pairs = pairs
local open = io.open

local ENOENT = 2
local SHARED_CA_URL = "https://developers.cloudflare.com/ssl/static/authenticated_origin_pull_ca.pem"

-- Strip the request headers an upstream might wrongly believe to come from Cloudflare
-- (CLOUDFLARE_STRIP_SPOOFED_HEADERS). Module-local: it needs no instance state.
local function strip_cf_headers(trusted)
	-- 0: every header, without the default limit of 100.
	for name in pairs(get_headers(0)) do
		if is_spoofed_header(name, trusted) then
			clear_header(name)
		end
	end
end

function cloudflare:initialize(ctx)
	-- Call parent initialize
	plugin.initialize(self, "cloudflare", ctx)
	-- Decode trusted_ips — only in request phases that actually consume it (access/preread).
	-- self.is_request gates out init/ssl_certificate/etc., avoiding a per-handshake build.
	if get_phase() ~= "init" and self.is_request and self:is_needed() then
		local trusted_ips, err = self.datastore:get("plugin_cloudflare_trusted_ips", true)
		if not trusted_ips then
			self.logger:log(ERR, err)
			trusted_ips = {}
		end
		-- Build a FRESH per-request table. self.datastore:get(key, true) returns the
		-- worker-LRU table by reference, so the read-only ipv4/ipv6 lists may be shared,
		-- but "additional" (from the multisite CLOUDFLARE_ADDITIONAL_TRUSTED_FROM setting)
		-- MUST be rebuilt each request — mutating the shared table would leak memory and
		-- bleed one service's additional IPs into every other service.
		self.trusted_ips = {
			ipv4 = trusted_ips.ipv4 or {},
			ipv6 = trusted_ips.ipv6 or {},
			additional = parse_additional(self.variables["CLOUDFLARE_ADDITIONAL_TRUSTED_FROM"]),
		}
		self.ranges_id = md5(tostring(trusted_ips.id) .. tostring(self.variables["CLOUDFLARE_ADDITIONAL_TRUSTED_FROM"]))
	end
end

function cloudflare:is_needed()
	-- Loading case
	if self.is_loading then
		return false
	end
	-- Request phases
	if self.is_request and (self.ctx.bw.server_name ~= "_") then
		return self.variables["USE_CLOUDFLARE"] == "yes"
	end
	-- Other cases : at least one service uses it
	local is_needed, err = has_variable("USE_CLOUDFLARE", "yes")
	if is_needed == nil then
		self.logger:log(ERR, "can't check USE_CLOUDFLARE variable : " .. err)
	end
	return is_needed
end

function cloudflare:set()
	-- Check if set is needed
	if not self:is_needed() then
		return self:ret(true, "set not needed")
	end
	-- Not in access(), which a client in BunkerWeb's whitelist never reaches.
	if self.variables["CLOUDFLARE_STRIP_SPOOFED_HEADERS"] == "yes" then
		local verdict = self:trust_verdict()
		if verdict then
			strip_cf_headers(verdict ~= "ko")
		end
	end
	local https_configured = "no"
	-- Only advertise HTTPS as configured once an origin certificate is actually
	-- loaded for this server, otherwise BunkerWeb may enable a TLS vhost with no
	-- usable certificate until the daily cert job catches up.
	if self.variables["CLOUDFLARE_MANAGE_ORIGIN_CERTS"] == "yes" then
		local data = self.internalstore:get(cert_key(self.ctx.bw.server_name), true)
		if data then
			https_configured = "yes"
			self.ctx.bw.https_configured = "yes"
		end
	end
	return self:ret(true, "set https_configured to " .. https_configured)
end

function cloudflare:init()
	if self.is_loading then
		return self:ret(true, "init not needed")
	end
	if not self:is_needed() then
		-- An explicit opt-out must clear the backup even on the last service.
		return self:load_certificates()
	end
	-- Read the ranges cached by cf-trusted-ips-download.py or, until it has cached any, the ones
	-- shipped with the plugin. "additional" comes from the CLOUDFLARE_ADDITIONAL_TRUSTED_FROM
	-- setting (parsed per-request).
	local data = self:read_cached({ "/var/cache/bunkerweb/cloudflare/trusted_ips.conf" })
	local ok
	if not data then
		ok, data = read_files({ "/etc/bunkerweb/plugins/cloudflare/data/trusted_ips.conf" })
		if not ok then
			self.logger:log(ERR, "can't read any cloudflare trusted IPs list : " .. data)
			data = { "" }
		end
	end
	local trusted_ips = parse_trusted_ips(data[1])
	trusted_ips.id = md5(data[1])
	-- Load them into datastore
	local err
	ok, err = self.datastore:set("plugin_cloudflare_trusted_ips", trusted_ips, nil, true)
	if not ok then
		return self:ret(false, "can't store cloudflare trusted IPs list into datastore : " .. err)
	end
	self.logger:log(INFO, "successfully loaded " .. tostring(#trusted_ips.ipv4 + #trusted_ips.ipv6) .. " IP/network")

	data, err = self:read_cached({ "/var/cache/bunkerweb/cloudflare/aop_zones.json" })
	if data then
		ok, data = pcall(cjson.decode, data[1])
		if not ok or type(data) ~= "table" or type(data.zones) ~= "table" or type(data.services) ~= "table" then
			self.logger:log(ERR, "invalid Cloudflare AOP zone cache")
		else
			ok, err = self.datastore:set("plugin_cloudflare_aop_zones", data, nil, true)
			if not ok then
				self.logger:log(ERR, "can't store Cloudflare AOP zones into datastore : " .. err)
			end
		end
	elseif err then
		self.logger:log(ERR, "can't read Cloudflare AOP zones : " .. err)
	end

	return self:load_certificates()
end

function cloudflare:load_certificates()
	local multisite, err = get_variable("MULTISITE", false)
	if not multisite then
		return self:ret(false, "can't get MULTISITE variable : " .. err)
	end
	local vars
	vars, err = get_multiple_variables({ "SERVER_NAME", "USE_CLOUDFLARE", "CLOUDFLARE_MANAGE_ORIGIN_CERTS" })
	if not vars then
		return self:ret(false, "can't get SERVER_NAME variable : " .. err)
	end
	local ret_ok, ret_err = true, "success"
	for scope, service in pairs(vars) do
		-- Without multisite the only service is described by the global scope
		if (scope == "global") == (multisite ~= "yes") and service["SERVER_NAME"] ~= "" then
			local server_name = scope == "global" and service["SERVER_NAME"]:match("%S+") or scope
			local enabled = service["USE_CLOUDFLARE"] == "yes" and service["CLOUDFLARE_MANAGE_ORIGIN_CERTS"] == "yes"
			local ok, load_err = self:load_certificate(server_name, enabled and service["SERVER_NAME"])
			if not ok then
				self.logger:log(ERR, "error while loading the certificate of " .. server_name .. " : " .. load_err)
				ret_ok, ret_err = false, "error loading certificates"
			end
		end
	end
	return self:ret(ret_ok, ret_err)
end

function cloudflare:ssl_certificate()
	local server_name, err = ssl_server_name()
	if not server_name then
		-- No SNI is normal (ngx.ssl.server_name() returns nil, nil); don't nil-concat.
		if err then
			return self:ret(false, "can't get server_name : " .. err)
		end
		return self:ret(true, "no SNI provided")
	end
	local data
	data, err = self.internalstore:get(cert_key(server_name), true)
	if not data and err ~= "not found" then
		return self:ret(
			false,
			"error while getting plugin_cloudflare_" .. server_name .. " from internalstore : " .. err
		)
	elseif data then
		return self:ret(true, "certificate/key data found", data)
	end
	return self:ret(true, "cloudflare is not used")
end

-- Read files that a job cached or, when one can't be read, what was last read of them. A scheduler that
-- starts without its disk, as with BunkerWeb's Kubernetes manifests, sends an empty cache first and the
-- files again only once its jobs are done. Returns nil, without an error, when there was never any.
function cloudflare:read_cached(files, server_names)
	-- On each reload, BunkerWeb clears the keys that start with "plugin".
	local key = "cloudflare_last_" .. files[1]
	local ok, data = read_files(files)
	if not ok then
		local last = self.internalstore:get(key)
		if last then
			self.logger:log(WARN, "keeping what was last read : " .. data)
			return cjson.decode(last)
		end
		local file, _, errno = open(files[1], "r")
		if file then
			file:close()
		end
		return nil, errno ~= ENOENT and data or nil
	end
	if server_names then
		data[3] = {}
		for name in server_names:gmatch("%S+") do
			data[3][name:lower()] = true
		end
	end
	local err
	ok, err = self.internalstore:set(key, cjson.encode(data))
	if not ok then
		self.logger:log(WARN, "can't keep a copy of " .. files[1] .. " : " .. err)
	end
	return data
end

-- Load the origin certificate cached for a service. Having none is no error: a service that only
-- uses the filtering never gets one, although managing the certificates is the default.
function cloudflare:load_certificate(service, server_names)
	local cache_dir = "/var/cache/bunkerweb/cloudflare/" .. service
	local cert = cache_dir .. "/origin_cert.pem"
	if not server_names then
		return self.internalstore:delete("cloudflare_last_" .. cert)
	end
	local data, err = self:read_cached({ cert, cache_dir .. "/private.key" }, server_names)
	if err then
		return false, "error while reading files : " .. err
	elseif not data then
		return true
	end
	return self:load_data(data, server_names)
end

function cloudflare:load_data(data, server_name)
	-- Load certificate
	local cert_chain, err = parse_pem_cert(data[1])
	if not cert_chain then
		return false, "error while parsing pem cert : " .. err
	end
	-- Load key
	local priv_key
	priv_key, err = parse_pem_priv_key(data[2])
	if not priv_key then
		return false, "error while parsing pem priv key : " .. err
	end
	-- Cache parsed cert/key in the internalstore (worker-local, like the letsencrypt
	-- core plugin) so private keys never reach the API-exposed datastore.
	for key in server_name:gmatch("%S+") do
		if not data[3] or data[3][key:lower()] then
			local ok
			ok, err = self.internalstore:set(cert_key(key), { cert_chain, priv_key }, nil, true)
			if not ok then
				return false, "error while setting data into internalstore : " .. err
			end
		end
	end
	return true
end

-- Compute (and cache) the trust verdict for an address: "ipv4"/"ipv6"/"additional"
-- when trusted, "ko" when not. Returns nil, err on failure (callers fail open).
function cloudflare:peer_trust(addr)
	local ok, cached = self:is_in_cache(addr)
	if not ok then
		self.logger:log(ERR, "error while checking cache : " .. cached)
	elseif classify_cache(cached) ~= "miss" then
		return cached
	end
	if not self.trusted_ips then
		return nil, "trusted_ips is nil"
	end
	local trusted, kind_or_err = match_trusted(self.trusted_ips, addr, ipmatcher_new)
	if trusted == nil then
		return nil, kind_or_err
	end
	local verdict = kind_or_err -- "ipv4"/"ipv6"/"additional" or "ko"
	local err
	ok, err = self:add_to_cache(addr, verdict)
	if not ok then
		self.logger:log(ERR, "error while adding element to cache : " .. err)
	end
	return verdict
end

-- The same for the TCP peer of the request, nil when it can't be told: the callers then let it through,
-- so that neither an unreadable list nor an internal error denies Cloudflare's visitors.
function cloudflare:trust_verdict()
	if trusted_list_empty(self.trusted_ips) then
		self.logger:log(WARN, "cloudflare trusted IP list is incomplete, can't check the address")
		return nil
	end
	local peer = var.realip_remote_addr
	local verdict, err = self:peer_trust(peer)
	if verdict == nil then
		self.logger:log(ERR, "error while checking if " .. tostring(peer) .. " is trusted : " .. tostring(err))
	end
	return verdict
end

local function record_failure(self, metric, peer, reason, enforce)
	self:set_metric("counters", metric, 1)
	self:set_metric("tables", metric, failure(self.ctx.bw, peer, reason, enforce, get_security_mode(self.ctx)))
end

local function deny_untrusted(self, peer)
	local reason = peer .. " is not trusted"
	record_failure(self, "failed_cloudflare_trust", peer, reason, true)
	return self:ret(true, reason, get_deny_status())
end

function cloudflare:access()
	-- Check if access is needed
	if not self:is_needed() then
		return self:ret(true, "cloudflare not activated")
	end

	-- The address first: a client outside Cloudflare has no valid certificate either, and would pass
	-- for a visitor turned away by a wrong setting at Cloudflare.
	local peer = var.realip_remote_addr
	local deny = self.variables["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] == "yes"
	local verdict = deny and self:trust_verdict()
	if verdict == "ko" then
		return deny_untrusted(self, peer)
	end

	-- Authenticated Origin Pulls (mTLS) — HTTP only. The connection only verifies when it
	-- came through Cloudflare's network presenting its origin-pull client certificate.
	-- Skipped when the core mTLS plugin owns the handshake (USE_MTLS=yes) — otherwise
	-- $ssl_client_verify reflects *its* CA, not Cloudflare's, which would mis-judge here
	-- (matches the gating in confs/server-http/cloudflare-ssl.conf). USE_MTLS is the core
	-- mTLS plugin's own setting, so it's NOT in self.variables — read it request-scoped.
	if
		self.variables["CLOUDFLARE_AUTHENTICATED_ORIGIN_PULLS"] == "yes"
		and (get_variable("USE_MTLS", true, self.ctx)) ~= "yes"
	then
		local verify = var.ssl_client_verify
		local state = self.datastore:get("plugin_cloudflare_aop_zones", true)
		local cert = state and var.ssl_client_raw_cert
		local host = self.variables["CLOUDFLARE_AOP_CA_URL"] ~= SHARED_CA_URL and var.host or nil
		if not aop_allowed(self.variables["CLOUDFLARE_AOP_SCOPE"], state, var.server_name, verify, cert, host) then
			-- The variable has no value over plain HTTP, which can't carry a certificate at all:
			-- letting it through would make port 80 a way around the check.
			local reason = "connection did not present a valid Cloudflare client certificate ("
				.. (verify and "ssl_client_verify=" .. verify or "plain HTTP")
				.. ")"
			if verify == "SUCCESS" then
				reason = "the shared Cloudflare client certificate is no longer accepted for this service"
			end
			local enforce = self.variables["CLOUDFLARE_AOP_MODE"] == "enforce"
			if not enforce then
				reason = "Authenticated Origin Pulls: " .. reason .. ", log mode, request allowed"
			end
			record_failure(self, "failed_cloudflare_aop", peer, reason, enforce)
			if enforce then
				return self:ret(true, reason, get_deny_status())
			end
			self.logger:log(WARN, reason)
		end
	end

	if verdict and verdict ~= "ko" then
		return self:ret(true, peer .. " is trusted (type : " .. verdict .. ")")
	end
	return self:ret(true, "cloudflare access checks passed")
end

function cloudflare:preread()
	-- Check if access is needed
	if not self:is_needed() then
		return self:ret(true, "cloudflare not activated")
	end
	-- Stream only enforces the IP trust check (no headers / no mTLS in preread).
	if self.variables["CLOUDFLARE_DENY_NON_TRUSTED_IPS"] ~= "yes" then
		return self:ret(true, "cloudflare trust check not needed")
	end
	local peer = var.realip_remote_addr
	local verdict = self:trust_verdict()
	if verdict == "ko" then
		-- BunkerWeb 1.6.20 does not collect stream metrics. The denial appears in the log.
		return deny_untrusted(self, peer)
	end
	if not verdict then
		return self:ret(true, "cloudflare trust check not possible, allowing")
	end
	return self:ret(true, peer .. " is trusted (type : " .. verdict .. ")")
end

function cloudflare:is_in_cache(ele)
	local ok, data = self.cachestore_local:get(cache_key(self.ranges_id, ele))
	if not ok then
		return false, data
	end
	return true, data
end

function cloudflare:add_to_cache(ele, value)
	local ok, err = self.cachestore_local:set(cache_key(self.ranges_id, ele), value, 86400)
	if not ok then
		return false, err
	end
	return true
end

function cloudflare:api()
	if self.ctx.bw.uri == "/cloudflare/ping" and self.ctx.bw.request_method == "POST" then
		local check, err = has_variable("USE_CLOUDFLARE", "yes")
		if check == nil then
			return self:ret(
				true,
				"error while checking variable USE_CLOUDFLARE (" .. err .. ")",
				HTTP_INTERNAL_SERVER_ERROR
			)
		end
		if not check then
			return self:ret(true, "Cloudflare plugin not enabled", HTTP_SERVICE_UNAVAILABLE)
		end
		-- Report how many trusted Cloudflare ranges are loaded (proves the download
		-- job ran and the lists made it into the datastore).
		local data = self.datastore:get("plugin_cloudflare_trusted_ips", true)
		local n4 = (data and data.ipv4) and #data.ipv4 or 0
		local n6 = (data and data.ipv6) and #data.ipv6 or 0
		return self:ret(
			true,
			"cloudflare is up (trusted ranges: " .. tostring(n4) .. " IPv4, " .. tostring(n6) .. " IPv6)",
			HTTP_OK
		)
	end
	return self:ret(false, "success")
end

return cloudflare
