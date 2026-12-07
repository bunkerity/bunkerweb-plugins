local M = {}

-- Bounded rolling counters. The oldest partial bucket is discarded, so
-- request counts are conservative rather than including expired requests.
function M.update(state, ip, now, window, cap, repeats)
	state = state or { ips = {}, buckets = {} }
	local cutoff = now - window
	local width = math.max(1, math.ceil(window / 60))
	local bucket = tostring(math.floor(now / width) * width)
	local requests, distinct, repeated = 0, 0, 0
	for key, count in pairs(state.buckets) do
		if tonumber(key) <= cutoff then
			state.buckets[key] = nil
		else
			requests = requests + count
		end
	end
	state.buckets[bucket] = (state.buckets[bucket] or 0) + 1
	requests = requests + 1

	for key, times in pairs(state.ips) do
		while times[1] and times[1] <= cutoff do
			table.remove(times, 1)
		end
		if #times == 0 then
			state.ips[key] = nil
		else
			distinct = distinct + 1
		end
	end
	if state.ips[ip] or distinct < cap then
		if not state.ips[ip] then
			state.ips[ip] = {}
			distinct = distinct + 1
		end
		local times = state.ips[ip]
		times[#times + 1] = now
		if #times > repeats then
			table.remove(times, 1)
		end
	end
	for _, times in pairs(state.ips) do
		if #times >= repeats then
			repeated = repeated + 1
		end
	end
	return state,
		{
			requests = requests,
			ips = distinct,
			repeated = repeated,
			client_repeated = state.ips[ip] ~= nil and #state.ips[ip] >= repeats,
		}
end

function M.qualifies(stats, min_ips, min_requests)
	return stats ~= nil and stats.ips >= min_ips and stats.requests >= min_requests
end

-- A common user agent and high traffic alone never authorize a denial.
function M.blockable(group, route, min_ips, min_requests)
	return M.qualifies(group, min_ips, min_requests)
		and M.qualifies(route, min_ips, min_requests)
		and route.repeated >= min_ips
		and route.client_repeated
end

-- Generic first path segment; ignore matrix parameters without inspecting their names.
function M.application(path)
	if not path or #path > 4096 then
		return nil
	end
	path = path:gsub("^/apps_ext/", "/")
	local segment = path:match("^/+([^/]+)") or ""
	return (segment:gsub(";.*$", ""))
end

function M.rotation(stats, min_ips, min_requests, min_ratio)
	return M.qualifies(stats, min_ips, min_requests) and stats.ips * 100 >= min_ratio * stats.requests
end

-- Only static resource requests with an HTTP(S) referer in the same application.
-- Strip query, fragment and matrix parameters generically; never inspect session IDs.
function M.resource_referer(path, referer)
	if not path or not referer or #referer > 8192 or #path > 4096 then
		return nil
	end
	local extension = path:lower():match("%.([a-z0-9]+)$")
	if extension ~= "js" and extension ~= "css" then
		return nil
	end
	local authority, refpath = referer:match("^https?://([^/%?#]+)(/[^?#]*)")
	if not authority or not refpath then
		return nil
	end
	refpath = refpath:gsub(";[^/]*", "")
	refpath = refpath:gsub("^/apps_ext/", "/")
	local app = M.application(path)
	if not app or app == "" or M.application(refpath) ~= app then
		return nil
	end
	return authority:lower() .. refpath
end

function M.rotation_blockable(stats, confirmation, min_ips, min_requests, min_ratio, confirm_ips)
	return M.rotation(stats, min_ips, min_requests, min_ratio)
		and M.rotation(confirmation, confirm_ips, confirm_ips, min_ratio)
end

return M
