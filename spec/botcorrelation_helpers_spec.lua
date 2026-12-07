-- luacheck: std min+busted
local e = require("botcorrelation/botcorrelation_helpers")

describe("botcorrelation v4 helpers", function()
	it("detects distributed bursts without application identifiers", function()
		local state, stats
		for i = 1, 100 do
			state, stats = e.update(state, tostring(i % 5), 100, 10, 64, 3)
		end
		assert.equals(100, stats.requests)
		assert.equals(5, stats.ips)
		assert.equals(5, stats.repeated)
		assert.is_true(e.qualifies(stats, 5, 100))
		assert.is_true(e.blockable(stats, stats, 5, 100))
	end)

	it("does not block popular routes visited once per client", function()
		local state, stats
		for i = 1, 100 do
			state, stats = e.update(state, tostring(i), 100, 10, 64, 3)
		end
		assert.is_true(e.qualifies(stats, 5, 100))
		assert.equals(64, stats.ips)
		assert.equals(0, stats.repeated)
		assert.is_false(e.blockable(stats, stats, 5, 100))
	end)

	it("does not block a single heavy client or an unrelated route", function()
		local state, stats
		for _ = 1, 100 do
			state, stats = e.update(state, "one", 100, 10, 64, 3)
		end
		assert.is_false(e.qualifies(stats, 5, 100))
		assert.is_false(e.blockable(stats, stats, 5, 100))
		local group = { ips = 5, requests = 100, repeated = 5, client_repeated = true }
		assert.is_false(e.blockable(group, stats, 5, 100))
		assert.is_false(e.blockable(group, nil, 5, 100))
	end)

	it("expires old requests and repeat evidence", function()
		local state, stats
		for i = 1, 100 do
			state, stats = e.update(state, tostring(i % 5), 100, 10, 64, 3)
		end
		assert.equals(100, stats.requests)
		local _
		_, stats = e.update(state, "new", 110, 10, 64, 3)
		assert.equals(1, stats.requests)
		assert.equals(1, stats.ips)
		assert.equals(0, stats.repeated)
	end)

	it("does not block a new client in an otherwise suspicious group", function()
		local state, stats
		for i = 1, 100 do
			state, stats = e.update(state, tostring(i % 5), 100, 10, 64, 3)
		end
		assert.is_true(stats.client_repeated)
		local _
		_, stats = e.update(state, "new", 101, 10, 64, 3)
		assert.is_false(stats.client_repeated)
		assert.is_false(e.blockable(stats, stats, 5, 100))
	end)

	it("bounds per-client timestamps and rolling buckets", function()
		local state, stats
		for i = 1, 1000 do
			state, stats = e.update(state, "one", i, 600, 64, 3)
		end
		assert.equals(3, #state.ips.one)
		assert.is_true(stats.requests <= 600)
		local buckets = 0
		for _ in pairs(state.buckets) do
			buckets = buckets + 1
		end
		assert.is_true(buckets <= 61)
	end)

	it("groups generic application paths without session dependence", function()
		assert.equals("example", e.application("/apps_ext/example/path"))
		assert.equals("example", e.application("/example;param=abc/path"))
		assert.equals("", e.application("/"))
		assert.is_nil(e.application(nil))
		assert.is_nil(e.application(string.rep("x", 4097)))
	end)

	it("observes highly distributed bursts without authorizing denial", function()
		local state, stats
		for i = 1, 14 do
			state, stats = e.update(state, tostring(i), 100, 10, 64, 2)
			assert.is_false(e.rotation(stats, 12, 15, 85))
		end
		state, stats = e.update(state, "15", 101, 10, 64, 2)
		assert.is_true(e.rotation(stats, 12, 15, 85))
		assert.is_false(e.blockable(stats, stats, 5, 100))
		for _ = 1, 10 do
			state, stats = e.update(state, "15", 102, 10, 64, 2)
		end
		assert.is_false(e.rotation(stats, 12, 15, 85))
		local _
		_, stats = e.update(state, "16", 112, 10, 64, 2)
		assert.equals(1, stats.ips)
		assert.equals(1, stats.requests)
		assert.is_false(e.rotation(stats, 12, 15, 85))
		assert.is_false(e.rotation(nil, 12, 15, 85))
	end)

	it("preserves the previous blocking predicate for repeated route bursts", function()
		local state, stats
		for i = 1, 5 do
			for _ = 1, 20 do
				state, stats = e.update(state, tostring(i), 200, 10, 64, 3)
			end
		end
		assert.is_true(e.blockable(stats, stats, 5, 100))
		assert.is_false(e.rotation(stats, 12, 15, 85))
	end)

	it("requires resource corroboration before blocking IP rotation", function()
		local stats = { ips = 15, requests = 15 }
		assert.is_false(e.rotation_blockable(stats, nil, 12, 15, 85, 5))
		assert.is_false(e.rotation_blockable(stats, { ips = 4, requests = 4 }, 12, 15, 85, 5))
		assert.is_false(e.rotation_blockable(stats, { ips = 5, requests = 10 }, 12, 15, 85, 5))
		assert.is_true(e.rotation_blockable(stats, { ips = 5, requests = 5 }, 12, 15, 85, 5))
		assert.is_false(e.rotation_blockable({ ips = 10, requests = 15 }, stats, 12, 15, 85, 5))
	end)

	it("only corroborates resources with a same-application referring page", function()
		local page = "https://example.org/apps_ext/calendar/page;param=value?0#fragment"
		assert.equals("example.org/calendar/page", e.resource_referer("/calendar/a.js", page))
		assert.equals("example.org/calendar/page", e.resource_referer("/calendar/a.css", page))
		assert.is_nil(e.resource_referer("/calendar/page", page))
		assert.is_nil(e.resource_referer("/other/a.js", page))
		assert.is_nil(e.resource_referer("/calendar/a.js", nil))
		assert.is_nil(e.resource_referer("/calendar/a.js", "not-a-url"))
	end)

	it("expires resource corroboration in the rolling window", function()
		local state, stats
		for i = 1, 5 do
			state, stats = e.update(state, tostring(i), 100, 10, 64, 2)
		end
		local group = { ips = 15, requests = 15 }
		assert.is_true(e.rotation_blockable(group, stats, 12, 15, 85, 5))
		local _
		_, stats = e.update(state, "new", 110, 10, 64, 2)
		assert.is_false(e.rotation_blockable(group, stats, 12, 15, 85, 5))
	end)
end)
