-- Telemetry deliberately uses a separate bounded zone from security evidence.
local M = {}
local ngx = ngx
local tick = 0
local clock = os.clock
local fields = {
	"seen",
	"analyzed",
	"suspicious",
	"block_eligible",
	"blocked",
	"skipped",
	"lock_contentions",
	"storage_errors",
	"samples",
	"cpu_us",
}
local function clamp(v, default, min, max)
	return math.max(min, math.min(max, math.floor(tonumber(v) or default)))
end
local function prefix(service)
	return "v31:" .. service .. ":"
end
local function incr(dict, key, value)
	if value == 0 then
		return
	end
	if not dict:incr(key, value) then
		dict:safe_add(key, 0)
		dict:incr(key, value)
	end
end
function M.begin(sample)
	local n = clamp(sample, 10, 0, 1000)
	if n == 0 then
		return nil
	end
	tick = tick + 1
	if tick % n == 0 then
		return clock()
	end
end
function M.finish(service, started, analyzed, suspicious, eligible, blocked, contention, storage)
	local elapsed = started and math.max(0, math.floor((clock() - started) * 1000000 + 0.5))
	local dict = ngx.shared.botcorrelation_monitor
	if not dict then
		return
	end
	local p = prefix(service)
	incr(dict, p .. "seen", 1)
	incr(dict, p .. "analyzed", analyzed and 1 or 0)
	incr(dict, p .. "suspicious", suspicious and 1 or 0)
	incr(dict, p .. "block_eligible", eligible and 1 or 0)
	incr(dict, p .. "blocked", blocked and 1 or 0)
	incr(dict, p .. "skipped", analyzed and 0 or 1)
	incr(dict, p .. "lock_contentions", contention)
	incr(dict, p .. "storage_errors", storage)
	if elapsed and analyzed then
		incr(dict, p .. "samples", 1)
		incr(dict, p .. "cpu_us", elapsed)
		-- One writer per worker id in normal operation. Max is approximate during reload overlap.
		local key = p .. "max:" .. ngx.worker.id()
		if elapsed > (dict:get(key) or 0) then
			dict:safe_set(key, elapsed)
		end
	end
end
local function services(variables)
	local result = {}
	local global = variables.global or {}
	for name in (global.SERVER_NAME or ""):gmatch("%S+") do
		local v = variables[name] or {}
		local function get(k)
			if v[k] ~= nil then
				return v[k]
			end
			return global[k]
		end
		local interval = clamp(get("BOT_CORRELATION_HEARTBEAT"), 60, 0, 3600)
		if get("USE_BOT_CORRELATION") == "yes" and interval > 0 then
			result[name] = { interval = math.max(10, interval), mode = get("BOT_CORRELATION_MODE") or "detect" }
		end
		if global.MULTISITE ~= "yes" then
			break
		end
	end
	return result
end
function M.emit(config)
	local dict, state = ngx.shared.botcorrelation_monitor, ngx.shared.botcorrelation_state
	if not dict or not state then
		return
	end
	for name, cfg in pairs(config) do
		local p = prefix(name)
		if dict:safe_add(p .. "heartbeat", true, cfg.interval) then
			local v = {}
			for _, field in ipairs(fields) do
				v[field] = dict:get(p .. field) or 0
			end
			local max = 0
			for i = 0, ngx.worker.count() - 1 do
				max = math.max(max, dict:get(p .. "max:" .. i) or 0)
			end
			local avg = v.samples > 0 and string.format("%.1f", v.cpu_us / v.samples) or "n/a"
			local cap, free = state:capacity(), state:free_space()
			ngx.log(
				ngx.NOTICE,
				string.format(
					"[BOTCORRELATION] heartbeat=true service=%s mode=%s seen=%d analyzed=%d suspicious=%d "
						.. "block_eligible=%d blocked=%d skipped=%d perf_samples=%d avg_cpu_us=%s max_cpu_us=%d "
						.. "storage_capacity_bytes=%d storage_free_page_bytes=%d lock_contentions=%d storage_errors=%d",
					name,
					cfg.mode,
					v.seen,
					v.analyzed,
					v.suspicious,
					v.block_eligible,
					v.blocked,
					v.skipped,
					v.samples,
					avg,
					max,
					cap,
					free,
					v.lock_contentions,
					v.storage_errors
				)
			)
		end
	end
end
function M.start(variables)
	local config = services(variables)
	if not next(config) then
		return true
	end
	local function callback(premature)
		if premature or ngx.worker.exiting() then
			return
		end
		M.emit(config)
	end
	return ngx.timer.every(5, callback)
end
return M
