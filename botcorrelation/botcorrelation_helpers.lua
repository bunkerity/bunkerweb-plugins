local M = {}

local function path_of(uri)
	return (uri or ""):match("^[^?]*") or ""
end

function M.session(uri)
	local path = path_of(uri)
	local first
	for name, value in path:gmatch(";([%w_%-]+)=([^;/]+)") do
		name = name:lower()
		if name == "jsessionid" or name:match("^jsessionid_[%w_%-]+$") then
			if not first and #value <= 256 and value:match("^[%w%.%-_]+$") then
				first = name .. "=" .. value
			end
		end
	end
	return first
end

function M.app(path)
	path = path:gsub("^/apps_ext/", "/")
	return path:match("^/([^/;]+)") or ""
end

function M.context(uri, referer)
	local path = path_of(uri)
	local sid = M.session(uri)
	local refpath = (referer or ""):match("^https?://[^/]+(/.*)$")
	if not sid and refpath and M.app(path) == M.app(refpath) then
		sid = M.session(refpath)
	end
	local resource = path:lower():match("%.([%w]+)$")
	return sid,
		M.app(path),
		resource == "js"
			or resource == "css"
			or resource == "png"
			or resource == "jpg"
			or resource == "svg"
			or resource == "woff2"
end

function M.update(state, ip, now, window, resource, cap)
	state = state or { ips = {}, resources = {} }
	local n, r = 0, 0
	for k, seen in pairs(state.ips) do
		if seen <= now - window then
			state.ips[k] = nil
		else
			n = n + 1
		end
	end
	for k, seen in pairs(state.resources) do
		if seen <= now - window then
			state.resources[k] = nil
		else
			r = r + 1
		end
	end
	if state.ips[ip] or n < cap then
		if not state.ips[ip] then
			n = n + 1
		end
		state.ips[ip] = now
	end
	if resource and (state.resources[ip] or r < cap) then
		if not state.resources[ip] then
			r = r + 1
		end
		state.resources[ip] = now
	end
	return state, n, r
end

function M.score_session(n, r, min_ips, weight)
	local score, reasons = 0, {}
	if n >= min_ips then
		score = score + weight + 50
		reasons[#reasons + 1] = "distributed_user_agent_shared_session"
	end
	if r >= min_ips then
		score = score + 30
		reasons[#reasons + 1] = "distributed_resources"
	end
	return score, table.concat(reasons, ",")
end

-- Cross-UA evidence is intentionally report-only.
function M.update_cross(state, ip, ua, now, window, cap)
	state = state or { ips = {}, resources = {}, uas = {} }
	local n
	state, n = M.update(state, ip, now, window, false, cap)
	local u = 0
	for k, seen in pairs(state.uas) do
		if seen <= now - window then
			state.uas[k] = nil
		else
			u = u + 1
		end
	end
	if state.uas[ua] or u < cap then
		if not state.uas[ua] then
			u = u + 1
		end
		state.uas[ua] = now
	end
	return state, n, u
end

return M
