-- Pure string helpers extracted from authentik.lua so they can be unit-tested
-- with busted outside the OpenResty runtime. No ngx/resty dependencies — see
-- spec/authentik_helpers_spec.lua.
local char = string.char
local concat = table.concat
local find = string.find
local gmatch = string.gmatch
local gsub = string.gsub
local len = string.len
local lower = string.lower
local match = string.match
local sort = table.sort
local sub = string.sub

local _M = {}

function _M.starts_with(s, prefix)
	if not s or not prefix or prefix == "" then
		return false
	end
	return sub(s, 1, len(prefix)) == prefix
end

function _M.rstrip_slash(s)
	if not s or s == "" then
		return s
	end
	while sub(s, -1) == "/" do
		s = sub(s, 1, -2)
	end
	return s
end

-- Split a space/comma separated header list into an array of names.
function _M.split_headers(s)
	local t = {}
	if not s then
		return t
	end
	for name in gmatch(s, "[^%s,]+") do
		t[#t + 1] = name
	end
	return t
end

-- Identity headers, in the dashed form Authentik uses and in the underscored form some
-- upstreams read as the same header (X_authentik_username).
function _M.is_identity_header(name)
	return type(name) == "string" and match(lower(name), "^x[-_]authentik[-_]") ~= nil
end

-- The Host header, port included, as long as it names the site nginx serves (host, without a
-- port). nginx picks the site from an absolute request target (GET http://a/) and ignores
-- "Host: b": asking Authentik about b would let a user of b into a.
function _M.site_host(http_host, host)
	local name = gsub(gsub(lower(http_host or ""), ":%d*$", ""), "%.$", "")
	return name == host and http_host or host
end

-- Per-location rules --------------------------------------------------------------------
--
-- A rule is an AUTHENTIK_LOCATION_URL / AUTHENTIK_LOCATION_PROTECT pair. The URL follows the
-- REVERSE_PROXY_URL syntax and the choice between rules follows nginx's own location
-- priorities, so the same value covers the same URIs on both sides. Whenever the answer is
-- in doubt, the request stays protected.
--
-- regex_match is ngx.re.match, passed in to keep this module free of ngx.

local KINDS = { ["="] = "exact", ["^~"] = "priority", ["~"] = "regex", ["~*"] = "regex" }

function _M.parse_location(url)
	local trimmed = match(url, "^%s*(.-)%s*$")
	local modifier, value = match(trimmed, "^(%S+)%s+(.+)$")
	local kind = KINDS[modifier or ""]
	if not kind then
		value = trimmed
		if find(value, "^[~=]") or find(value, "^%^~") then
			return nil, "a modifier needs a space and a value after it"
		end
		kind = (sub(value, 1, 1) == "^" or sub(value, -1) == "$") and "regex" or "prefix"
	end
	value = match(value, '^"(.*)"$') or match(value, "^'(.*)'$") or value
	-- URIs are compared once decoded and normalised: written any other way, a rule would
	-- never match and would silently protect nothing.
	if find(value, "%%%x%x") or (kind ~= "regex" and _M.normalize_uri(value) ~= value) then
		return nil, "write the path decoded, from its first /, without //, /../ or query string"
	end
	return { kind = kind, value = value, options = modifier == "~*" and "i" or "", url = url }
end

-- The rules of one service, ordered by number. A service inherits every global value it does
-- not set itself. Anything but an explicit "no" protects.
function _M.collect_entries(vars, global_vars)
	local function value_of(name)
		local value = vars[name]
		if value == nil then
			value = global_vars[name]
		end
		return value
	end
	local seen, suffixes = {}, {}
	for _, source in ipairs({ vars, global_vars }) do
		for name in pairs(source) do
			local suffix = match(name, "^AUTHENTIK_LOCATION_URL(_?%d*)$")
			if suffix and not seen[suffix] then
				seen[suffix] = true
				suffixes[#suffixes + 1] = suffix
			end
		end
	end
	local function number_of(suffix)
		return tonumber(match(suffix, "%d+")) or 0
	end
	sort(suffixes, function(a, b)
		return number_of(a) < number_of(b)
	end)
	local entries = {}
	for _, suffix in ipairs(suffixes) do
		local url = value_of("AUTHENTIK_LOCATION_URL" .. suffix)
		if url ~= "" then
			local protect_name = "AUTHENTIK_LOCATION_PROTECT" .. suffix
			local exempt = value_of(protect_name) == "no"
			-- BunkerWeb merges the global values into the service ones. When a service gives its
			-- own URL to the number of a global exemption, nothing tells whether it asked for the
			-- "no" or inherited it: protect.
			local ambiguous = exempt
				and global_vars[protect_name] == "no"
				and url ~= global_vars["AUTHENTIK_LOCATION_URL" .. suffix]
			entries[#entries + 1] = { url = url, protect = not exempt or ambiguous, ambiguous = ambiguous or nil }
		end
	end
	return entries
end

-- One bad rule marks the whole set invalid: skipping it alone could expose the very URI it
-- was written to protect.
function _M.build_ruleset(entries, regex_match)
	local rules, by_location = {}, {}
	for _, entry in ipairs(entries) do
		local rule, err = _M.parse_location(entry.url)
		if rule and rule.kind == "regex" then
			local _
			_, err = regex_match("", rule.value, rule.options)
		end
		if err then
			return { rules = {}, invalid = entry.url, err = err }
		end
		rule.protect = entry.protect
		-- The same location written twice is one rule, which protects if either does.
		local location = rule.kind .. rule.options .. " " .. rule.value
		local twin = by_location[location]
		if not twin then
			by_location[location] = rule
			rules[#rules + 1] = rule
		elseif rule.protect and not twin.protect then
			twin.protect, twin.url = true, rule.url
		end
	end
	return { rules = rules }
end

local function decode(s)
	return (gsub(s, "%%(%x%x)", function(hex)
		return char(tonumber(hex, 16))
	end))
end

-- A path nginx and the upstream may not resolve to the same place: Tomcat reads /a/..;/b as
-- /b and /a;/b as /a/b, IIS reads a backslash as a slash, and a leftover %XX may be decoded
-- a second time. A control character escapes the "." of a protecting regex, and \192 or \193
-- only occur in overlong UTF-8, which old servers read as ASCII. nginx merges a leading "//",
-- after which a URL parser expects a host: //a/b is /b on a. An exemption granted on nginx's
-- reading would then open another URI.
function _M.is_suspicious_path(request_uri)
	local path = decode(match(request_uri, "^[^?]*"))
	return find(path, "^//") ~= nil
		or find(path, "/..", 1, true) ~= nil
		or find(path, "[\\;%c\192\193]") ~= nil
		or find(path, "%%%x%x") ~= nil
end

local DEFAULT_OUTPOST_PATH = "/outpost.goauthentik.io"

function _M.outpost_path(setting)
	local path = _M.rstrip_slash(setting)
	return path ~= nil and path ~= "" and path or DEFAULT_OUTPOST_PATH
end

-- The outpost endpoints (start, callback, sign_out, ...) are the login flow itself: no auth
-- check. A suspicious path is not one of them, another location could hand it to an upstream
-- that reads it differently.
function _M.is_outpost_uri(uri, request_uri, outpost_path)
	return (uri == outpost_path or _M.starts_with(uri, outpost_path .. "/")) and not _M.is_suspicious_path(request_uri)
end

-- nginx's $uri for a raw request target, then whether nginx refuses the target (400) for
-- climbing above the root. Real requests use ngx.var.uri; only the dry run of the web UI and
-- the check of the rules need this.
function _M.normalize_uri(raw)
	local path = decode(match(raw, "^[^?#]*"))
	local segments, above_root = {}, false
	for segment in gmatch(path, "[^/]+") do
		if segment == ".." then
			above_root = above_root or #segments == 0
			segments[#segments] = nil
		elseif segment ~= "." then
			segments[#segments + 1] = segment
		end
	end
	local uri = "/" .. concat(segments, "/")
	if #segments > 0 and (sub(path, -1) == "/" or find(path, "/%.%.?$")) then
		uri = uri .. "/"
	end
	return uri, above_root
end

-- The other targets nginx answers with a 400: a % that starts no %XX, and %00.
local function is_malformed(raw)
	local path = match(raw, "^[^?#]*")
	return find(path, "%00", 1, true) ~= nil or find(gsub(path, "%%%x%x", ""), "%", 1, true) ~= nil
end

-- Returns whether the request needs Authentik, why, and the URL of the rule that decided.
function _M.decide(ruleset, uri, request_uri, regex_match)
	if ruleset.invalid then
		return true, "invalid_rule", ruleset.invalid
	end
	local exact, prefix, priority
	for _, rule in ipairs(ruleset.rules) do
		if rule.kind == "exact" then
			if uri == rule.value then
				exact = rule
			end
		elseif rule.kind ~= "regex" and _M.starts_with(uri, rule.value) then
			if not prefix or #rule.value > #prefix.value then
				prefix, priority = rule, rule.kind == "priority"
			elseif #rule.value == #prefix.value then
				-- "/a" and "^~ /a": the one that protects wins.
				prefix, priority = prefix.protect and prefix or rule, true
			end
		end
	end
	local chosen = exact or (priority and prefix)
	if not chosen then
		for _, rule in ipairs(ruleset.rules) do
			if rule.kind == "regex" then
				local found, err = regex_match(uri, rule.value, rule.options)
				if err then
					return true, "regex_error", rule.url
				end
				if found then
					chosen = rule
					break
				end
			end
		end
		chosen = chosen or prefix
	end
	if not chosen then
		return true, "no_rule"
	end
	if not chosen.protect and _M.is_suspicious_path(request_uri) then
		return true, "suspicious", chosen.url
	end
	return chosen.protect, "rule", chosen.url
end

local MAX_ITEMS = 100
local MAX_LENGTH = 2048

local function is_short_string(value)
	return type(value) == "string" and #value <= MAX_LENGTH
end

-- Answer the web UI's "what would these rules do to these URIs?" with the code that handles
-- real requests. The payload comes from outside: check every value before using it.
function _M.dry_run(payload, regex_match)
	if type(payload) ~= "table" or type(payload.rules) ~= "table" or type(payload.uris) ~= "table" then
		return nil, "rules and uris must be lists"
	end
	if payload.outpost_path ~= nil and not is_short_string(payload.outpost_path) then
		return nil, "outpost_path must be a string of at most " .. MAX_LENGTH .. " bytes"
	end
	if #payload.uris == 0 then
		return nil, "at least one URI is required"
	end
	if #payload.rules > MAX_ITEMS or #payload.uris > MAX_ITEMS then
		return nil, "at most " .. MAX_ITEMS .. " rules and " .. MAX_ITEMS .. " URIs are allowed"
	end
	local entries = {}
	for _, rule in ipairs(payload.rules) do
		if type(rule) ~= "table" or not is_short_string(rule.url) or type(rule.protect) ~= "boolean" then
			return nil, "a rule needs a url of at most " .. MAX_LENGTH .. " bytes and a boolean protect"
		end
		if rule.url ~= "" then
			entries[#entries + 1] = { url = rule.url, protect = rule.protect }
		end
	end
	local ruleset = _M.build_ruleset(entries, regex_match)
	local outpost_path = _M.outpost_path(payload.outpost_path)
	local results = {}
	for _, uri in ipairs(payload.uris) do
		if not is_short_string(uri) or sub(uri, 1, 1) ~= "/" then
			return nil, "a URI must start with / and hold at most " .. MAX_LENGTH .. " bytes"
		end
		local protect, reason, url
		local path, above_root = _M.normalize_uri(uri)
		if above_root or is_malformed(uri) then
			protect, reason = true, "refused"
		elseif _M.is_outpost_uri(path, uri, outpost_path) then
			protect, reason = false, "outpost"
		else
			protect, reason, url = _M.decide(ruleset, path, uri, regex_match)
		end
		results[#results + 1] = { uri = uri, protect = protect, reason = reason, url = url }
	end
	return results
end

return _M
