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

-- No yielding while holding the lock.
-- Contention or exhausted capacity intentionally drops evidence, never blocks traffic.
local function record(dict, key, ip, window, resource, ua)
	local lock = "lock:" .. key
	local locked, lock_err = dict:safe_add(lock, true, 1)
	if not locked then
		return nil, nil, lock_err == "exists" and "contention" or "storage"
	end
	local ok, n, r = pcall(function()
		local state = json.decode(dict:get(key) or "null")
		if type(state) ~= "table" then
			state = nil
		end
		local updated, count, resources
		if ua then
			updated, count, resources = engine.update_cross(state, ip, ua, ngx.now(), window, 64)
		else
			updated, count, resources = engine.update(state, ip, ngx.now(), window, resource, 64)
		end
		local encoded = json.encode(updated)
		if not encoded or not dict:safe_set(key, encoded, window) then
			return nil
		end
		return count, resources
	end)
	dict:delete(lock)
	if ok and n then
		return n, r
	end
	return nil, nil, "storage"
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
		window = number(v.BOT_CORRELATION_WINDOW, 60, 5, 600),
		min_ips = number(v.BOT_CORRELATION_MIN_IPS, 5, 3, 64),
		weight = number(v.BOT_CORRELATION_USER_AGENT_WEIGHT, 60, 0, 100),
		report = number(v.BOT_CORRELATION_REPORT_SCORE, 50, 1, 250),
		block = number(v.BOT_CORRELATION_BLOCK_SCORE, 100, 1, 250),
		ttl = number(v.BOT_CORRELATION_BLOCK_TIME, 600, 5, 3600),
		slow = number(v.BOT_CORRELATION_SLOW_WINDOW, 600, 60, 3600),
		heartbeat = number(v.BOT_CORRELATION_HEARTBEAT, 60, 0, 3600),
	}
end

function bot:request_data()
	local dict = ngx.shared.botcorrelation_state
	local ua = ngx.var.http_user_agent
	local uri = ngx.var.request_uri
	local ip = self.ctx.bw.remote_addr
	if not dict or not ua or ua == "" or #ua > 1024 or not uri or #uri > 8192 or not ip then
		return nil
	end
	local secret = secret_for(dict)
	if not secret then
		return nil
	end
	local service = self.ctx.bw.server_name
	local sid, app, resource = engine.context(uri, ngx.var.http_referer)
	local ref = ngx.var.http_referer
	local normalized = (ngx.var.uri or "/"):gsub(";[^/]*", "")
	return {
		dict = dict,
		ip = digest(secret, "ip", ip),
		session = sid and digest(secret, "session", service, ua, app, sid),
		referer = not sid and resource and ref and #ref <= 4096 and ref:match("^https?://") and digest(
			secret,
			"referer",
			service,
			ua,
			ref
		) or nil,
		cross = sid and digest(secret, "v3-cross", service, app, sid),
		slow = sid and digest(secret, "v3-slow", service, ua, app, sid),
		ua_key = digest(secret, "ua", ua),
		service = service,
		path = normalized:gsub("[%c]", "?"):sub(1, 256),
		ua = ua:gsub("[%c]", "?"):sub(1, 256),
		resource = resource,
	}
end

function bot:report_event(d, key, score, reasons, ips, cfg)
	if score < cfg.report then
		return
	end
	if d.dict:safe_add("report:" .. key, true, cfg.window) then
		self.logger:log(ngx.WARN, string.format("score=%d ips=%d reasons=%s user_agent=%s", score, ips, reasons, d.ua))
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
	local function observe(...)
		local count, resources, err = record(...)
		if err == "contention" then
			contention = contention + 1
		elseif err then
			storage = storage + 1
		end
		return count, resources
	end
	local score, reasons, n = 0, "", 0
	local blockable, observed = false, false
	if d.session then
		local r
		n, r = observe(d.dict, d.session, d.ip, cfg.window, d.resource)
		if n then
			score, reasons = engine.score_session(n, r, cfg.min_ips, cfg.weight)
			blockable = n >= cfg.min_ips and r >= cfg.min_ips
			self:report_event(d, d.session, score, reasons, n, cfg)
			if blockable and score >= cfg.block then
				d.dict:safe_add("verdict:" .. d.session, score, cfg.ttl)
			end
		else
			n = 0
		end
		local verdict = d.dict:get("verdict:" .. d.session)
		if verdict and verdict >= cfg.block then
			blockable = true
			if verdict > score then
				score, reasons = verdict, "confirmed_session_group"
			end
		end
	end
	if d.referer and self.variables.BOT_CORRELATION_OBSERVE_REFERERS == "yes" then
		local count = observe(d.dict, d.referer, d.ip, cfg.window, true)
		if count and count >= cfg.min_ips then
			observed = cfg.weight + 30 >= cfg.report
			self:report_event(d, d.referer, cfg.weight + 30, "distributed_referer_observation", count, cfg)
		end
	end
	if d.slow and self.variables.BOT_CORRELATION_OBSERVE_SLOW == "yes" and cfg.slow > cfg.window then
		local count = observe(d.dict, d.slow, d.ip, cfg.slow, false)
		if count and count >= cfg.min_ips and score < cfg.report and cfg.weight + 50 >= cfg.report then
			observed = true
			self:report_event(d, d.slow, cfg.weight + 50, "slow_shared_session_observation", count, cfg)
		end
	end
	if d.cross and self.variables.BOT_CORRELATION_OBSERVE_CROSS_UA == "yes" then
		local count, agents = observe(d.dict, d.cross, d.ip, math.max(cfg.slow, cfg.window), false, d.ua_key)
		if count and agents and count >= cfg.min_ips and agents >= 2 and cfg.report <= 50 then
			observed = true
			self:report_event(d, d.cross, 50, "cross_user_agent_session_observation", count, cfg)
		end
	end
	local eligible = blockable and score >= cfg.block and utils.get_security_mode(self.ctx) == "block"
	local blocked = eligible and self.variables.BOT_CORRELATION_MODE == "block"
	monitor.finish(service, started, true, score >= cfg.report or observed, eligible, blocked, contention, storage)
	if eligible and self.variables.BOT_CORRELATION_MODE == "detect" then
		self.logger:log(
			ngx.WARN,
			string.format(
				"shadow_would_block=true score=%d reasons=%s path=%s user_agent=%s",
				score,
				reasons,
				d.path,
				d.ua
			)
		)
	end
	if blocked then
		-- Core access handler sets the native report reason for HTTP 429; metrics:log persists it.
		-- Do not mark allowed observations as denied or write duplicate reports.
		self.logger:log(
			ngx.WARN,
			string.format(
				"blocked=true score=%d ips=%d reasons=%s path=%s user_agent=%s",
				score,
				n,
				reasons,
				d.path,
				d.ua
			)
		)
		return self:ret(
			true,
			"distributed bot correlation",
			429,
			nil,
			{ score = score, reasons = reasons, unique_ips = n, user_agent = d.ua }
		)
	end
	return self:ret(true, "correlation checked")
end

return bot
