-- luacheck: std min+busted
local e = require("botcorrelation/botcorrelation_helpers")

describe("botcorrelation helpers", function()
	it("uses only the first URL session token and matches the application", function()
		local sid, app, resource = e.context("/example/;jsessionid=A;jsessionid=B?0", "")
		assert.equals("jsessionid=A", sid)
		assert.equals("example", app)
		assert.is_false(resource)
		assert.equals(sid, e.context("/example/a.js", "https://example.org/apps_ext/example/;jsessionid=A"))
		assert.is_nil(e.context("/other/a.js", "https://example.org/example/;jsessionid=A"))
		assert.is_nil(e.session("/example/?x=;jsessionid=A"))
	end)

	it("scores distinct IPs and distributed resources, with sliding expiry", function()
		local state, n, r
		for i = 1, 5 do
			state, n, r = e.update(state, tostring(i), 100, 60, true, 64)
		end
		assert.equals(5, n)
		assert.equals(5, r)
		assert.equals(140, e.score_session(n, r, 5, 60))
		state, n, r = e.update(state, "1", 101, 60, true, 64)
		assert.equals(5, n)
		assert.equals(5, r)
		local _
		_, n, r = e.update(state, "6", 161, 60, false, 64)
		assert.equals(1, n)
		assert.equals(0, r)
		assert.equals(0, e.score_session(n, r, 5, 60))
		assert.is_nil(e.score_404)
	end)

	it("tracks changing user agents without combining counts indefinitely", function()
		local state, n, u
		for i = 1, 5 do
			state, n, u = e.update_cross(state, tostring(i), i % 2 == 0 and "UA1" or "UA2", 100, 600, 64)
		end
		assert.equals(5, n)
		assert.equals(2, u)
		local _
		_, n, u = e.update_cross(state, "6", "UA3", 701, 600, 64)
		assert.equals(1, n)
		assert.equals(1, u)
	end)

	it("bounds evidence and keeps independent visitors separate", function()
		local state, n, r
		for i = 1, 100 do
			state, n, r = e.update(state, tostring(i), 162, 60, true, 64)
		end
		assert.equals(64, n)
		assert.equals(64, r)
		for i = 1, 1000 do
			local _, a, b = e.update(nil, tostring(i), 100, 60, true, 64)
			assert.equals(0, e.score_session(a, b, 5, 60))
		end
	end)
end)
