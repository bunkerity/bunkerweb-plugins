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
end)
