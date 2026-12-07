local class = require("middleclass")
local engine = require("botcorrelation/botcorrelation_helpers")
local json = require("cjson.safe")
local monitor = require("botcorrelation/monitor")
local plugin = require("bunkerweb.plugin")
local random = require("resty.random")
local utils = require("bunkerweb.utils")
local bot = class("botcorrelation", plugin)
local ngx = ngx

function bot:initialize(ctx)
	plugin.initialize(self, "botcorrelation", ctx)
end

local function number(v, default, low, high)
	return math.max(low, math.min(high, math.floor(tonumber(v) or default)))
end

local function digest(secret, ...)
	local parts = { ... }
	for i, part in ipairs(parts) do
		parts[i] = #part .. ":" .. part
	end
	return ngx.encode_base64(ngx.hmac_sha1(secret, table.concat(parts)), true)
end

local function secret_for(dict)
	local secret = dict:get("secret")
	if secret then
		return secret
	end
	local fresh = random.bytes(32, true)
	if not fresh then
		return nil
	end
	dict:safe_add("secret", fresh)
	return dict:get("secret")
end

-- No yielding while holding the lock. Failed writes never authorize a denial.
local function record(dict, key, ip, now, window, repeats)
	local lock = "lock:" .. key
	local locked, lock_err = dict:safe_add(lock, true, 1)
	if not locked then
		return nil, lock_err == "exists" and "contention" or "storage"
	end
	local ok, stats = pcall(function()
		local state = json.decode(dict:get(key) or "null")
		if type(state) ~= "table" then
			state = nil
		end
		local updated, result = engine.update(state, ip, now, window, 64, repeats)
		local encoded = json.encode(updated)
		if not encoded or not dict:safe_set(key, encoded, window) then
			return nil
		end
		return result
	end)
	dict:delete(lock)
	if ok and stats then
		return stats
	end
	return nil, "storage"
end

function bot:enabled()
	return not self.is_loading
		and self.ctx
		and self.ctx.bw
		and self.ctx.bw.server_name ~= "_"
		and self.variables.USE_BOT_CORRELATION == "yes"
		and not utils.is_whitelisted(self.ctx)
end

function bot:config()
	local v = self.variables
	return {
		window = number(v.BOT_CORRELATION_WINDOW, 10, 5, 600),
		min_ips = number(v.BOT_CORRELATION_MIN_IPS, 5, 3, 64),
		min_requests = number(v.BOT_CORRELATION_MIN_REQUESTS, 100, 1, 1000000),
		repeats = number(v.BOT_CORRELATION_MIN_REPEATS, 3, 2, 10),
		rotation_window = number(v.BOT_CORRELATION_ROTATION_WINDOW, 10, 5, 600),
		rotation_ips = number(v.BOT_CORRELATION_ROTATION_MIN_IPS, 12, 3, 64),
		rotation_requests = number(v.BOT_CORRELATION_ROTATION_MIN_REQUESTS, 15, 1, 1000000),
		rotation_ratio = number(v.BOT_CORRELATION_ROTATION_MIN_IP_RATIO, 85, 1, 100),
		rotation_confirm_ips = number(v.BOT_CORRELATION_ROTATION_CONFIRM_IPS, 5, 3, 64),
		slow = number(v.BOT_CORRELATION_SLOW_WINDOW, 600, 60, 3600),
		slow_ips = number(v.BOT_CORRELATION_SLOW_MIN_IPS, 10, 3, 64),
		slow_requests = number(v.BOT_CORRELATION_SLOW_MIN_REQUESTS, 1000, 1, 1000000),
	}
end

function bot:request_data()
	local dict = ngx.shared.botcorrelation_state
	local ua = ngx.var.http_user_agent
	local ip = self.ctx.bw.remote_addr
	if not dict or not ua or ua == "" or #ua > 1024 or not ip then
		return nil
	end
	local secret = secret_for(dict)
	if not secret then
		return nil
	end
	local service = self.ctx.bw.server_name
	local path = ngx.var.uri
	local method = ngx.req.get_method()
	local app = self.variables.BOT_CORRELATION_OBSERVE_ROTATION == "yes" and engine.application(path) or nil
	local confirmation
	if app and self.variables.BOT_CORRELATION_BLOCK_ROTATION == "yes" then
		local referer = engine.resource_referer(path, ngx.var.http_referer)
		if referer then
			confirmation = digest(secret, "v42-confirm", service, ua, app, referer)
		end
	end
	return {
		dict = dict,
		ip = digest(secret, "ip", ip),
		group = digest(secret, "v4-group", service, ua),
		rotation = app and digest(secret, "v41-rotation", service, ua, app) or nil,
		application = app and app:gsub("[%c]", "?"):sub(1, 128) or nil,
		confirmation = confirmation,
		route = path and #path <= 4096 and digest(secret, "v4-route", service, ua, method, path) or nil,
		ua = ua:gsub("[%c]", "?"):sub(1, 256),
	}
end

local function report_event(self, d, key, stats, window, reason)
	if d.dict:safe_add("report:" .. key, true, window) then
		self.logger:log(
			ngx.WARN,
			string.format(
				"reason=%s ips=%d requests=%d window=%ds user_agent=%s",
				reason,
				stats.ips,
				stats.requests,
				window,
				d.ua
			)
		)
	end
end

-- BunkerWeb calls init_workers in each worker. One worker schedules heartbeats.
function bot:init_workers()
	if self.is_loading or ngx.worker.id() ~= 0 then
		return self:ret(true, "monitor skipped")
	end
	local variables, err = self.internalstore:get("variables", true)
	if not variables then
		return self:ret(false, err or "monitor configuration unavailable")
	end
	local ok, timer_err = monitor.start(variables)
	if not ok then
		return self:ret(false, timer_err)
	end
	return self:ret(true, "monitor initialized")
end

function bot:access()
	if not self:enabled() then
		return self:ret(true, "disabled or whitelisted")
	end
	local cfg = self:config()
	local service = self.ctx.bw.server_name
	local started = monitor.begin(self.variables.BOT_CORRELATION_PERF_SAMPLE)
	local d = self:request_data()
	if not d then
		monitor.finish(service, started, false, false, false, false, 0, 0)
		return self:ret(true, "no correlation data")
	end
	local contention, storage = 0, 0
	local now = ngx.now()
	local function observe(key, window, repeats)
		local stats, err = record(d.dict, key, d.ip, now, window, repeats or cfg.repeats)
		if err == "contention" then
			contention = contention + 1
		elseif err then
			storage = storage + 1
		end
		return stats
	end
	local suffix = ":" .. cfg.window .. ":" .. cfg.repeats
	local group_key = d.group .. suffix
	local group = observe(group_key, cfg.window)
	local route
	if d.route then
		route = observe(d.route .. suffix, cfg.window)
	end
	local suspicious = engine.qualifies(group, cfg.min_ips, cfg.min_requests)
	if suspicious then
		report_event(self, d, group_key, group, cfg.window, "distributed_user_agent_burst")
	end
	if self.variables.BOT_CORRELATION_OBSERVE_SLOW == "yes" and cfg.slow > cfg.window then
		local key = d.group .. ":slow:" .. cfg.slow .. ":" .. cfg.repeats
		local slow = observe(key, cfg.slow)
		if engine.qualifies(slow, cfg.slow_ips, cfg.slow_requests) then
			suspicious = true
			report_event(self, d, key, slow, cfg.slow, "distributed_user_agent_sustained")
		end
	end
	local rotation_evidence, confirmation_evidence
	-- Corroboration is scoped to resource requests sharing an exact referring page.
	if d.rotation then
		local key = d.rotation .. ":" .. cfg.rotation_window
		local stats = observe(key, cfg.rotation_window, 2)
		if d.confirmation then
			local confirmation_key = d.confirmation .. ":" .. cfg.rotation_window
			confirmation_evidence = observe(confirmation_key, cfg.rotation_window, 2)
		end
		rotation_evidence = stats
		if engine.rotation(stats, cfg.rotation_ips, cfg.rotation_requests, cfg.rotation_ratio) then
			suspicious = true
			if d.dict:safe_add("report:" .. key, true, cfg.rotation_window) then
				self.logger:log(
					ngx.WARN,
					string.format(
						"reason=distributed_ip_rotation_observation application=%s ips=%d requests=%d"
							.. " ip_ratio=%.1f window=%ds user_agent=%s",
						d.application,
						stats.ips,
						stats.requests,
						100 * stats.ips / stats.requests,
						cfg.rotation_window,
						d.ua
					)
				)
			end
		end
	end
	local rotation_eligible = self.variables.BOT_CORRELATION_BLOCK_ROTATION == "yes"
		and engine.rotation_blockable(
			rotation_evidence,
			confirmation_evidence,
			cfg.rotation_ips,
			cfg.rotation_requests,
			cfg.rotation_ratio,
			cfg.rotation_confirm_ips
		)
	local route_eligible = engine.blockable(group, route, cfg.min_ips, cfg.min_requests)
	local eligible = (route_eligible or rotation_eligible) and utils.get_security_mode(self.ctx) == "block"
	local blocked = eligible and self.variables.BOT_CORRELATION_MODE == "block"
	monitor.finish(service, started, group ~= nil, suspicious, eligible, blocked, contention, storage)
	if eligible and rotation_eligible and not route_eligible then
		local reason = blocked and "blocked=true" or "shadow_would_block=true"
		local key = "decision:" .. d.confirmation .. ":" .. cfg.rotation_window .. ":" .. reason
		if d.dict:safe_add(key, true, cfg.rotation_window) then
			self.logger:log(
				ngx.WARN,
				string.format(
					"%s reason=distributed_ip_rotation application=%s ips=%d requests=%d"
						.. " confirmed_ips=%d user_agent=%s",
					reason,
					d.application,
					rotation_evidence.ips,
					rotation_evidence.requests,
					confirmation_evidence.ips,
					d.ua
				)
			)
		end
	elseif eligible then
		local reason = blocked and "blocked=true" or "shadow_would_block=true"
		local key = "decision:" .. d.route .. suffix .. ":" .. reason
		if d.dict:safe_add(key, true, cfg.window) then
			self.logger:log(
				ngx.WARN,
				string.format(
					"%s ips=%d requests=%d repeated_ips=%d user_agent=%s",
					reason,
					route.ips,
					route.requests,
					route.repeated,
					d.ua
				)
			)
		end
	end
	if blocked and rotation_eligible and not route_eligible then
		return self:ret(
			true,
			"distributed IP rotation",
			429,
			nil,
			{
				requests = rotation_evidence.requests,
				unique_ips = rotation_evidence.ips,
				confirmed_ips = confirmation_evidence.ips,
				reason = "distributed_ip_rotation",
			}
		)
	end
	if blocked then
		return self:ret(
			true,
			"distributed bot correlation",
			429,
			nil,
			{ requests = route.requests, unique_ips = route.ips, repeated_ips = route.repeated }
		)
	end
	return self:ret(true, "correlation checked")
end

return bot
