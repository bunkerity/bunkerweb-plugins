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
	local modifier, value = match(url, "^(%S+) (.+)$")
	local kind = KINDS[modifier or ""]
	if not kind then
		value = url
		kind = (sub(url, 1, 1) == "^" or sub(url, -1) == "$") and "regex" or "prefix"
	end
	value = match(value, '^"(.*)"$') or match(value, "^'(.*)'$") or value
	if kind ~= "regex" and not match(value, "^/[^?#]*$") then
		return nil, "a path must start with / and carry no query string"
	end
	return { kind = kind, value = value, options = modifier == "~*" and "i" or "", url = url }
end

-- The rules of one service, ordered by number. A service inherits every global value it does
-- not set itself, and drops an inherited rule by setting its URL to an empty value.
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
			entries[#entries + 1] = { url = url, protect = value_of("AUTHENTIK_LOCATION_PROTECT" .. suffix) ~= "no" }
		end
	end
	return entries
end

-- One bad rule marks the whole set invalid: skipping it alone could expose the very URI it
-- was written to protect.
function _M.build_ruleset(entries, regex_match)
	local rules = {}
	for _, entry in ipairs(entries) do
		local rule, err = _M.parse_location(entry.url)
		if rule and rule.kind == "regex" then
			local _
			_, err = regex_match("", rule.value, rule.options)
		end
		if err then
			return { rules = {}, invalid = entry.url }
		end
		rule.protect = entry.protect
		rules[#rules + 1] = rule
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
-- a second time. An exemption granted on nginx's reading would then open another URI.
function _M.is_suspicious_path(request_uri)
	local path = decode(match(request_uri, "^[^?]*"))
	return find(path, "/..", 1, true) ~= nil or find(path, "[\\;]") ~= nil or find(path, "%%%x%x") ~= nil
end

-- nginx's $uri for a raw request target. Real requests use ngx.var.uri; only the dry run of
-- the web UI needs this.
function _M.normalize_uri(raw)
	local path = decode(match(raw, "^[^?#]*"))
	local segments = {}
	for segment in gmatch(path, "[^/]+") do
		if segment == ".." then
			segments[#segments] = nil
		elseif segment ~= "." then
			segments[#segments + 1] = segment
		end
	end
	local uri = "/" .. concat(segments, "/")
	if #segments > 0 and (sub(path, -1) == "/" or find(path, "/%.%.?$")) then
		uri = uri .. "/"
	end
	return uri
end

local function stricter(current, rule)
	return current and current.protect and current or rule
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
				exact = stricter(exact, rule)
			end
		elseif rule.kind ~= "regex" and _M.starts_with(uri, rule.value) then
			if not prefix or #rule.value > #prefix.value then
				prefix, priority = rule, rule.kind == "priority"
			elseif #rule.value == #prefix.value then
				prefix, priority = stricter(prefix, rule), priority or rule.kind == "priority"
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

return _M
